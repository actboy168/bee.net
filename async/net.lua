local ltask = require "ltask"
local socket = require "bee.socket"
local async = require "bee.async"

local asfd = assert(async.create(512))

local SUCCESS <const> = async.SUCCESS
local OP_READ <const> = async.OP_READ
local OP_WRITE <const> = async.OP_WRITE
local OP_ACCEPT <const> = async.OP_ACCEPT
local OP_CONNECT <const> = async.OP_CONNECT

local kRbSize <const> = 64 * 1024
local kWbSize <const> = 64 * 1024

local status = {}
local handle = {}

local function create_handle(fd)
    local h = handle[fd]
    if h then
        return h
    end
    h = #handle + 1
    handle[h] = fd
    handle[fd] = h
    return h
end

local function close_stream(s)
    if s.closed then
        return
    end
    s.closed = true
    if s.wait_read then
        for i, token in ipairs(s.wait_read) do
            ltask.wakeup(token)
            s.wait_read[i] = nil
        end
    end
    if s.wait_readline then
        for i, token in ipairs(s.wait_readline) do
            ltask.wakeup(token)
            s.wait_readline[i] = nil
        end
    end
    if s.wb then
        if s.wait_write then
            for _, token in ipairs(s.wait_write) do
                ltask.wakeup(token)
            end
            s.wait_write = {}
        end
        s.wb:close()
        s.wb = nil
    end
    if s.wait_close then
        for _, token in ipairs(s.wait_close) do
            ltask.wakeup(token)
        end
        s.wait_close = nil
    end
    asfd:cancel(s.fd)
    s.fd:close()
end

local function stream_submit_read(s)
    if s.closed or s.rb_in_flight then
        return
    end
    if asfd:submit_read(s.rb, s.fd, s) then
        s.rb_in_flight = true
    end
end

local function stream_on_read(s, bytes)
    s.rb_in_flight = false
    if not bytes or bytes == 0 then
        close_stream(s)
        return
    end
    if s.wait_read then
        local i = 1
        while i <= #s.wait_read do
            local token = s.wait_read[i]
            local n = token[1]
            local data = s.rb:read(n)
            if not data then
                break
            end
            table.remove(s.wait_read, i)
            ltask.wakeup(token, data)
        end
    end
    if s.wait_readline then
        local i = 1
        while i <= #s.wait_readline do
            local token = s.wait_readline[i]
            local sep = token[1]
            local line = s.rb:readline(sep)
            if not line then
                break
            end
            table.remove(s.wait_readline, i)
            ltask.wakeup(token, line)
        end
    end
    if not s.closed then
        stream_submit_read(s)
    end
end

local function stream_submit_write(s)
    if s.closed or not s.wb or s.wb_in_flight then
        return
    end
    if s.wb:buffered() == 0 then
        return
    end
    if not asfd:submit_write(s.wb, s.fd, s) then
        close_stream(s)
        return
    end
    s.wb_in_flight = true
end

local function stream_on_write(s)
    s.wb_in_flight = false
    local ww = s.wait_write
    s.wait_write = {}
    for _, token in ipairs(ww) do
        ltask.wakeup(token)
    end
    if s.wb and s.wb:buffered() > 0 then
        stream_submit_write(s)
        return
    end
    if s.wait_close and (not s.wb or s.wb:buffered() == 0) and not s.wb_in_flight then
        close_stream(s)
    end
end

local function create_stream(newfd)
    local s = {
        fd           = newfd,
        rb           = async.readbuf(kRbSize),
        wb           = async.writebuf(kWbSize),
        wait_read    = {},
        wait_readline = {},
        wait_write   = {},
        rb_in_flight = false,
        wb_in_flight = false,
        closed       = false,
    }
    status[newfd] = s
    newfd:option("nodelay", 1)
    newfd:option("rcvbuf", 4 * 1024 * 1024)
    stream_submit_read(s)
    return create_handle(newfd)
end

local S = {}

function S.bind(protocol, ...)
    local fd, err = socket.create(protocol)
    if not fd then
        return nil, err
    end
    asfd:associate(fd)
    local ok
    ok, err = fd:bind(...)
    if not ok then
        fd:close()
        return nil, err
    end
    ok, err = fd:listen()
    if not ok then
        fd:close()
        return nil, err
    end
    local s = {
        fd = fd,
        closed = false,
        is_listener = true,
    }
    status[fd] = s
    return create_handle(fd)
end

function S.connect(protocol, host, port)
    if host and port then
        local ep = socket.endpoint("hostname", host, port)
        if not ep then
            return nil, string.format("resolve hostname failed: %s:%d", host, port)
        end
        local _, _, family = ep:value()
        if family == "inet6" then
            if protocol == "tcp" then
                protocol = "tcp6"
            elseif protocol == "udp" then
                protocol = "udp6"
            end
        end
    end
    local fd, err = socket.create(protocol)
    if not fd then
        return nil, err
    end
    asfd:associate(fd)
    local wait_token = {}
    local ok, cerr = asfd:submit_connect(fd, host, port, wait_token)
    if not ok then
        fd:close()
        return nil, cerr
    end
    local result = ltask.wait(wait_token)
    if not result then
        fd:close()
        return nil, "connect failed"
    end
    return create_stream(fd)
end

function S.listen(h)
    local fd = assert(handle[h], "Invalid fd.")
    local s = status[fd]
    assert(s.is_listener, "Not a listener.")
    local wait_token = {}
    asfd:submit_accept(fd, wait_token)
    local newfd = ltask.wait(wait_token)
    if not newfd then
        return nil, "accept failed"
    end
    local ok, err = newfd:status()
    if not ok then
        newfd:close()
        return nil, err
    end
    return create_stream(newfd)
end

function S.send(h, data)
    local fd = assert(handle[h], "Invalid fd.")
    local s = status[fd]
    if s.closed or not s.wb then
        return
    end
    if data == "" then
        return true
    end
    local full = s.wb:write(data)
    if not s.wb_in_flight then
        stream_submit_write(s)
    end
    if full then
        local token = {}
        s.wait_write[#s.wait_write + 1] = token
        ltask.wait(token)
    end
    return true
end

function S.recv(h, n)
    local fd = assert(handle[h], "Invalid fd.")
    local s = status[fd]
    if not s.rb then
        error "Read not allowed."
        return
    end

    -- readbuf 的容量是 kRbSize，且 rb:read(n) 在缓冲里不足 n 字节时返回 nil（不是短读）。
    -- 于是 n > kRbSize 时它永远返回 nil，挂进 wait_read 等"攒够 n 字节"的等待者也就永远
    -- 不会被唤醒 —— 死锁。HTTP 拉 MB 级响应体时正是这样：recvbody 会一次要 content-length
    -- 那么多字节。超过缓冲容量时分段取。
    if n and n > kRbSize then
        local parts, got = {}, 0
        while got < n do
            local seg = S.recv(h, math.min(n - got, kRbSize))
            if not seg then
                return nil
            end
            parts[#parts + 1] = seg
            got = got + #seg
        end
        return table.concat(parts)
    end

    local data = s.rb:read(n)
    if data then
        stream_submit_read(s)
        return data
    end
    if s.closed then
        return
    end
    local token = { n }
    s.wait_read[#s.wait_read + 1] = token
    stream_submit_read(s)
    return ltask.wait(token)
end

function S.readline(h, sep)
    sep = sep or "\r\n"
    local fd = assert(handle[h], "Invalid fd.")
    local s = status[fd]
    if not s.rb then
        error "Read not allowed."
        return
    end
    local raw = s.rb:readline(sep)
    if raw then
        stream_submit_read(s)
        return raw:sub(1, #raw - #sep)
    end
    if s.closed then
        return
    end
    local token = { sep }
    s.wait_readline[#s.wait_readline + 1] = token
    stream_submit_read(s)
    local result = ltask.wait(token)
    if result then
        return result:sub(1, #result - #sep)
    end
end

function S.close(h)
    local fd = handle[h]
    if fd then
        local s = status[fd]
        if not s.closed then
            if s.wb and (s.wb:buffered() > 0 or s.wb_in_flight) then
                local token = {}
                if s.wait_close then
                    s.wait_close[#s.wait_close + 1] = token
                else
                    s.wait_close = { token }
                end
                ltask.wait(token)
            else
                close_stream(s)
            end
        end
        handle[h] = nil
        handle[fd] = nil
        status[fd] = nil
    end
end

function S.is_closed(h)
    local fd = handle[h]
    if fd then
        return status[fd].closed
    end
    return true
end

local fd_mt = {}
fd_mt.__index = fd_mt

function fd_mt:accept(...)
    local fd, err = ltask.call("listen", self.fd, ...)
    if not fd then
        return nil, err
    end
    return setmetatable({ fd = fd }, fd_mt)
end

function fd_mt:send(...)
    return ltask.call("send", self.fd, ...)
end

function fd_mt:recv(...)
    return ltask.call("recv", self.fd, ...)
end

function fd_mt:close(...)
    return ltask.call("close", self.fd, ...)
end

function fd_mt:is_closed(...)
    return ltask.call("is_closed", self.fd, ...)
end

local net = {}

local function handle_event(op, udata, st, data)
    if op == OP_READ then
        stream_on_read(udata, st == SUCCESS and data or nil)
    elseif op == OP_WRITE then
        if st == SUCCESS then
            stream_on_write(udata)
        else
            close_stream(udata)
        end
    elseif op == OP_ACCEPT then
        ltask.wakeup(udata, st == SUCCESS and data or nil)
    elseif op == OP_CONNECT then
        ltask.wakeup(udata, st == SUCCESS and true or nil)
    end
end

-- 处理所有就绪的消息/唤醒队列与 I/O 完成事件，直到没有立即工作
local function pump()
    while true do
        local progress = false
        while ltask.has_pending() do
            ltask.schedule()
            progress = true
        end
        for op, udata, st, data in asfd:poll() do
            handle_event(op, udata, st, data)
            progress = true
        end
        if not progress then
            break
        end
    end
end

function net.wait(timeout)
    pump()
    if ltask.has_pending() then
        return
    end
    -- 阻塞等待下一批 I/O 完成事件（或超时）
    for op, udata, st, data in asfd:wait(timeout) do
        handle_event(op, udata, st, data)
    end
    pump()
end

function net.listen(...)
    local fd, err = ltask.call("bind", ...)
    if not fd then
        return nil, err
    end
    return setmetatable({ fd = fd }, fd_mt)
end

function net.connect(...)
    local fd, err = ltask.call("connect", ...)
    if not fd then
        return nil, err
    end
    return setmetatable({ fd = fd }, fd_mt)
end

net.fork = ltask.fork
net.schedule = ltask.schedule
net.yield = ltask.yield

ltask.dispatch(S)

return net
