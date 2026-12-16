local script_dir <const> = arg[0]:match("^(.*)[/\\][^/\\]+$") or "."
local ext <const> = package.config:sub(1, 1) == "\\" and "dll" or "so"

package.cpath = string.format("%s/../../bee.lua/build/bin/?.%s;%s/../build/bin/?.%s;", script_dir, ext, script_dir, ext) .. package.cpath
package.path = string.format("%s/?.lua;%s/http/?.lua;", script_dir, script_dir) .. package.path

local net = require "net"
local httpc = require "http.httpc"

net.fork(function()
    local respheader = {}
    local status, body = httpc.request("GET", "https://www.baidu.com", "/", respheader)
    print(status, body)
end)

while net.schedule() do
    net.wait(1)
end
