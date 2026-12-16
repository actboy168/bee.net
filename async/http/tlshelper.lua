local socket = require "http.sockethelper"
local c = require "tls"

local tlshelper = {}

function tlshelper.init_requestfunc(fd, tls_ctx)
    local readfunc = socket.readfunc(fd)
    local writefunc = socket.writefunc(fd)
    return function (hostname)
        -- bee.net 的 tls 模块在 newtls 时已通过第3个参数设置了 SNI hostname
        local ds1 = tls_ctx:handshake()
        writefunc(ds1)
        while not tls_ctx:finished() do
            local ds2 = readfunc()
            local ok, ds3 = pcall(tls_ctx.handshake, tls_ctx, ds2)
            if not ok then
                -- 握手失败，检查是否收到了明文数据（防火墙劫持等）
                -- TLS record 第一字节是 content type，合法值：
                --   20 = change_cipher_spec
                --   21 = alert
                --   22 = handshake（ServerHello）
                --   23 = application_data
                -- 不在此范围说明服务端返回的是明文（HTTP/HTML 等）
                local first = ds2:byte(1)
                if not first or first < 20 or first > 23 then
                    local rest = socket.readall(fd)
                    error("TLS handshake failed: server returned plain text:\n" .. ds2 .. rest)
                end
                error(ds3)  -- 真正的 TLS 错误，继续向上抛
            end
            if ds3 then
                writefunc(ds3)
        end
    end
end
end


function tlshelper.init_responsefunc(fd, tls_ctx)
    local readfunc = socket.readfunc(fd)
    local writefunc = socket.writefunc(fd)
    return function ()
        while not tls_ctx:finished() do
            local ds1 = readfunc()
            local ds2 = tls_ctx:handshake(ds1)
            if ds2 then
                writefunc(ds2)
            end
        end
        local ds3 = tls_ctx:write()
        writefunc(ds3)
    end
end

function tlshelper.closefunc(tls_ctx)
    return function ()
        tls_ctx:close()
    end
end

function tlshelper.readfunc(fd, tls_ctx)
    local function readfunc()
        readfunc = socket.readfunc(fd)
        return ""
    end
    local read_buff = ""
    return function (sz)
        if not sz then
            local s = ""
            if #read_buff == 0 then
                local ds = readfunc()
                s = tls_ctx:read(ds)
            end
            s = read_buff .. s
            read_buff = ""
            return s
        else
            while #read_buff < sz do
                local ds = readfunc()
                local s = tls_ctx:read(ds)
                read_buff = read_buff .. s
            end
            local  s = string.sub(read_buff, 1, sz)
            read_buff = string.sub(read_buff, sz+1, #read_buff)
            return s
        end
    end
end

function tlshelper.writefunc(fd, tls_ctx)
    local writefunc = socket.writefunc(fd)
    return function (s)
        local ds = tls_ctx:write(s)
        return writefunc(ds)
    end
end

function tlshelper.readallfunc(fd, tls_ctx)
    return function ()
        local ds = socket.readall(fd)
        local s = tls_ctx:read(ds)
        return s
    end
end

function tlshelper.newctx()
    return c.newctx()
end

function tlshelper.newtls(method, ssl_ctx, hostname)
    return c.newtls(method, ssl_ctx, hostname)
end

return tlshelper