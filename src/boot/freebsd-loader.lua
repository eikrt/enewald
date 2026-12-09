-- Loaded by FreeBSD's Lua loader after reading the persistent configuration.
local cli = require("cli")
local config = require("config")
local core = require("core")

cli["enewald-trial"] = function(_, generation)
    if generation == nil or not generation:match("^%d+$") then
        print("usage: enewald-trial <generation>")
        return 1
    end
    local path = "/boot/enewald/gen-" .. generation .. "/loader.conf"
    local file = io.open(path, "r")
    if file == nil then
        print("generation " .. generation .. " is unavailable")
        return 1
    end
    io.close(file)

    loader.perform("unload")
    config.selectKernel(nil)
    config.kernel_loaded = nil
    config.reload("/boot/enewald-trial-defaults.conf")
    config.readConf(path, { ["/boot/enewald-trial-defaults.conf"] = true })
    core.boot()
    return 0
end

cli["enewald-rescue"] = function()
    loader.perform("unload")
    config.selectKernel(nil)
    config.kernel_loaded = nil
    config.reload("/boot/enewald-trial-defaults.conf")
    config.readConf("/boot/enewald-legacy.conf", { ["/boot/enewald-trial-defaults.conf"] = true })
    config.readConf("/boot/loader.conf.local", { ["/boot/enewald-trial-defaults.conf"] = true })
    core.boot()
    return 0
end
