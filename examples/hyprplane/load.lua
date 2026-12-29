-- The user service grants access only to a verified snapshot for this session.
local plugin_state = os.getenv("HOME") .. "/.local/state/hyprplane-builds/"
local approval = io.open(plugin_state .. "session", "r")
if approval then
    local session, snapshot = approval:read("*l", "*l")
    approval:close()
    if session and session == os.getenv("HYPRLAND_INSTANCE_SIGNATURE")
        and snapshot and snapshot:match("^[%w_%.%+%-]+/%x+/libhyprplane%.so$")
        and not snapshot:find("..", 1, true) then
        pcall(hl.plugin.load, plugin_state .. snapshot)
    end
end
