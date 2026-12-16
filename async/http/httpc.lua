local internal = require "http.internal"
local socket = require "http.sockethelper"

local string = string
local table = table
local pcall = pcall
local error = error
local pairs = pairs

local httpc = {}

local default_port <const> = {
	http = 80,
	https = 443,
}

-- ========== 连接池 ==========

-- 连接池：按 "protocol://host:port" 缓存可复用的连接
local pool = {}

-- 生成连接池的 key
local function pool_key(protocol, host, port)
	return string.format("%s://%s:%s", protocol, host, port)
end

-- 从连接池中取出一个可用连接，返回 fd, interface, host 或 nil
local function get_connection(key)
	local conns = pool[key]
	if not conns then
		return nil
	end
	while #conns > 0 do
		local entry <const> = table.remove(conns)
		-- 检查连接是否仍然有效（未被关闭）
		if not entry.interface.finish then
			return entry.fd, entry.interface, entry.host
		end
	end
	pool[key] = nil
	return nil
end

-- 将连接归还到连接池
local function put_connection(key, fd, interface, host)
	if not pool[key] then
		pool[key] = {}
	end
	local conns <const> = pool[key]
	conns[#conns + 1] = { fd = fd, interface = interface, host = host }
end

-- 判断响应头是否允许 keep-alive（HTTP/1.1 默认 keep-alive，除非显式 close）
local function is_keepalive(recvheader)
	local conn <const> = recvheader and recvheader["connection"]
	if conn then
		return conn:lower() ~= "close"
	end
	-- HTTP/1.1 默认 keep-alive
	return true
end

-- 清空连接池（关闭所有缓存连接）
function httpc.clear_pool()
	for key, conns in pairs(pool) do
		for _, entry in pairs(conns) do
			pcall(socket.close, entry.fd)
			if entry.interface.close then
				pcall(entry.interface.close)
			end
		end
	end
	pool = {}
end

-- ========== 连接管理 ==========

-- 解析 host 字符串，返回 hostaddr, port, is_ipv6
-- hostaddr: 用于 socket 连接的地址（IPv6 不带 []）
-- is_ipv6: 是否为 IPv6 地址
local function hostname_port(host)
	if host:find ".*:.*:" then
		-- 包含 2 个以上 ":"，视为 ipv6 地址
		local ipv6, port = host:match "^%[(.-)%]:(%d+)$"
		if ipv6 then
			return ipv6, port, true
		else
			return host, nil, true
		end
	end
	local hostname, port = host:match "(.-):(%d+)$"
	if hostname then
		return hostname, port
	end
	return host
end

-- 返回 protocol, hostaddr, port, host
-- hostaddr: 用于 socket 连接的地址（IPv6 不带 []）
-- host: 用于 HTTP Host 头的地址（IPv6 带 []，按 RFC 3986）
local function check_protocol(host)
	local protocol, hostname = host:match "^(%a+)://(.*)"
	if protocol then
		protocol = string.lower(protocol)
	else
		protocol = "http"
		hostname = host
	end
	local hostaddr, port, is_ipv6 = hostname_port(hostname)
	port = port or default_port[protocol] or error("Invalid protocol: " .. protocol)
	-- RFC 3986: IPv6 地址在 URI 中需要用 [] 括起来
	local httphost
	if is_ipv6 then
		httphost = string.format("[%s]", hostaddr)
	else
		httphost = hostaddr
	end
	return protocol, hostaddr, port, httphost
end

local SSLCTX_CLIENT = nil
local function gen_interface(protocol, fd, hostname)
	if protocol == "http" then
		return {
			init = nil,
			close = nil,
			read = socket.readfunc(fd),
			write = socket.writefunc(fd),
			readall = function()
				return socket.readall(fd)
			end,
		}
	elseif protocol == "https" then
		local tls <const> = require "http.tlshelper"
		SSLCTX_CLIENT = SSLCTX_CLIENT or tls.newctx()
		local tls_ctx <const> = tls.newtls("client", SSLCTX_CLIENT, hostname)
		return {
			init = tls.init_requestfunc(fd, tls_ctx),
			close = tls.closefunc(tls_ctx),
			read = tls.readfunc(fd, tls_ctx),
			write = tls.writefunc(fd, tls_ctx),
			readall = tls.readallfunc(fd, tls_ctx),
		}
	else
		error(string.format("Invalid protocol: %s", protocol))
	end
end

local function connect(host, timeout)
	local protocol, hostaddr, port, httphost = check_protocol(host)
	-- 只有域名才设置 TLS SNI hostname，IPv6 地址不应设置
	local hostname
	if hostaddr:find "^[^:]-%D$" and not hostaddr:find(":") then
		hostname = hostaddr
	end

	local fd <const> = socket.connect(hostaddr, port, timeout)
	if not fd then
		error(string.format("%s connect error host:%s, port:%s, timeout:%s", protocol, hostaddr, port, timeout))
	end
	local interface <const> = gen_interface(protocol, fd, hostname)
	if interface.init then
		interface.init(hostaddr)
	end
	return fd, interface, httphost
end

local function close_interface(interface, fd)
	interface.finish = true
	socket.close(fd)
	if interface.close then
		interface.close()
		interface.close = nil
	end
end

-- 获取连接：优先从连接池取，取不到则新建
-- 返回 fd, interface, host, key, from_pool
local function acquire_connection(hostname, timeout)
	local protocol, hostaddr, port = check_protocol(hostname)
	local key <const> = pool_key(protocol, hostaddr, port)

	-- 尝试从连接池获取
	local fd, interface, cached_host = get_connection(key)
	if fd then
		return fd, interface, cached_host, key, true
	end

	-- 新建连接
	local host
	fd, interface, host = connect(hostname, timeout)
	return fd, interface, host, key, false
end

-- 将连接归还到池或关闭
local function release_connection(key, fd, interface, host, recvheader)
	if is_keepalive(recvheader) then
		put_connection(key, fd, interface, host)
	else
		close_interface(interface, fd)
	end
end

-- 确保 header 中包含 Connection: keep-alive
local function ensure_keepalive(header)
	header = header or {}
	if not header["Connection"] then
		header["Connection"] = "keep-alive"
	end
	return header
end

-- ========== 请求方法 ==========

-- 通用请求（带连接池重试）
-- action(fd, interface, host) 执行实际请求逻辑，返回成功标志和结果
-- 当池连接失败时，自动新建连接重试一次
local function do_request(hostname, action)
	local fd, interface, host, key, from_pool = acquire_connection(hostname, httpc.timeout)
	local ok, result = action(fd, interface, host)
	if ok then
		release_connection(key, fd, interface, host, result.recvheader)
		return result
	end

	close_interface(interface, fd)

	-- 池连接可能已被服务端关闭，用新连接重试一次
	if not from_pool then
		error(result)
	end

	fd, interface, host = connect(hostname, httpc.timeout)
	ok, result = action(fd, interface, host)
	if ok then
		release_connection(key, fd, interface, host, result.recvheader)
		return result
	end

	close_interface(interface, fd)
	error(result)
end

function httpc.request(method, hostname, url, recvheader, header, content)
	header = ensure_keepalive(header)
	local result <const> = do_request(hostname, function(fd, interface, host)
		local ok, statuscode, body, resp_header = pcall(internal.request, interface, method, host, url, recvheader,
			header, content)
		if ok then
			ok, body = pcall(internal.response, interface, statuscode, body, resp_header)
		end
		if ok then
			return true, { statuscode = statuscode, body = body, recvheader = recvheader }
		end
		return false, body or statuscode
	end)
	return result.statuscode, result.body
end

-- 流式响应：返回 stream 对象，通过 stream 逐块读取响应体
function httpc.request_stream_response(method, hostname, url, recvheader, header, content)
	header = ensure_keepalive(header)
	local fd, interface, host, key, from_pool = acquire_connection(hostname, httpc.timeout)
	local ok, statuscode, body, resp_header = pcall(internal.request, interface, method, host, url, recvheader, header,
		content)
	if not ok then
		close_interface(interface, fd)
		-- 池连接可能已被服务端关闭，用新连接重试一次
		if from_pool then
			fd, interface, host = connect(hostname, httpc.timeout)
			ok, statuscode, body, resp_header = pcall(internal.request, interface, method, host, url, recvheader, header,
				content)
			if not ok then
				close_interface(interface, fd)
				error(statuscode)
			end
		else
			error(statuscode)
		end
	end
	interface.finish = true -- don't shutdown fd in timeout
	local function close_fd()
		close_interface(interface, fd)
	end
	local stream <const> = internal.response_stream(interface, statuscode, body, resp_header)
	stream._onclose = close_fd
	return stream
end

-- 流式请求体：返回 writer 对象，通过 writer:write(chunk) 逐块写入请求体，writer:finish() 结束并获取响应
-- content_length: 请求体总大小（字节），用于设置 Content-Length 头
function httpc.request_stream_body(method, hostname, url, recvheader, header, content_length)
	header = ensure_keepalive(header)
	local fd, interface, host, key, from_pool = acquire_connection(hostname, httpc.timeout)
	local ok, writer = pcall(internal.request_stream_body, interface, method, host, url, recvheader, header,
		content_length)
	if not ok then
		close_interface(interface, fd)
		-- 池连接可能已被服务端关闭，用新连接重试一次
		if from_pool then
			fd, interface, host = connect(hostname, httpc.timeout)
			ok, writer = pcall(internal.request_stream_body, interface, method, host, url, recvheader, header,
				content_length)
			if not ok then
				close_interface(interface, fd)
				error(writer)
			end
		else
			error(writer)
		end
	end

	-- 包装 writer，添加错误处理和连接管理
	local stream_writer <const> = {}

	function stream_writer:write(chunk)
		local ok, err = pcall(writer.write, writer, chunk)
		if not ok then
			close_interface(interface, fd)
			error(err)
		end
	end

	function stream_writer:finish()
		local ok, statuscode, body, resp_header = pcall(writer.finish, writer)
		if ok then
			ok, body = pcall(internal.response, interface, statuscode, body, resp_header)
		end
		if ok then
			release_connection(key, fd, interface, host, recvheader)
			return statuscode, body
		else
			close_interface(interface, fd)
			error(body or statuscode)
		end
	end

	function stream_writer:close()
		close_interface(interface, fd)
	end

	return stream_writer
end

return httpc
