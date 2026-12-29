# Hyprplane login verification

This optional example assumes a trusted user account, a Lua Hyprland
configuration and the [Hyprplane recipe](../rebuild.d/hyprplane.toml).
It uses a private copy of each verified build so an update can replace
the install path while the current session keeps its old plugin.

1. Install `check.py` as `~/.local/bin/hyprplane-check` with mode `0700`.
2. Add this line to `~/.config/dotdoctor/rebuild.d/hyprplane.toml`.

   ```toml
   post_install = ["~/.local/bin/hyprplane-check", "--stage"]
   ```

3. Replace the unconditional plugin load in your compositor configuration
   with [load.lua](load.lua). Keep plugin-specific setup inside
   `if hl.plugin.hyprplane then ... end` and configure fallback gestures.
4. Run `hyprplane-check --notify` once per login after Hyprland has started.
   Use an existing user service with the new `HYPRLAND_INSTANCE_SIGNATURE`
   and `WAYLAND_DISPLAY` imported, or run it from your session startup script.
   Do not run it on every configuration reload.
5. Run `dotdoctor --rebuild hyprplane` for the first build.

The hook checks the installed file against the artifact digest, installed
ABI and embedded Hyprland commit. It writes a pending record under
`~/.local/state/hyprplane-builds/`. At login the helper checks the running
ABI and installed file again. A match authorizes the snapshot for this
session and triggers a configuration reload if the plugin is absent.
A failed check keeps fallback gestures available. Inspect the service log
and `hyprctl configerrors` if loading fails.

Keep recipes, projects and the user state directory trusted. The digest
detects changed files and does not authenticate the author of a build.
