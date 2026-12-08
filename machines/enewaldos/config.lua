-- enewaldOS with enewald on it and no Nix: base.lua (FreeBSD, OpenRC and
-- enewald, as an installed system: a GPT disk image) with a demo user and
-- flags. This directory is the machine's whole config: the image ships it (image.config), with the enewald.lock it was
-- built with, as a git checkout at /etc/enewald/config. enewald itself is not
-- built from source here: it is the binary pinned for aarch64-freebsd in
-- enewald.lock (`enewald pin-seed`), fetched from the lock's cache.
--
--   enewald build machines/enewaldos/config.lua --set "ssh_key=$(cat ~/.ssh/id_ed25519.pub)" -o r
--   enewald publish $(nix-store -q --references r | grep -- -system-)
--   ENEWALD_BOOT=disk MEM=8G r/bin/run-enewald-vm
-- On the machine: edit /etc/enewald/config, then `enewald switch [--set web=true]`.
--
-- A new enewald for the machine (from the repo root):
--   enewald build enewald.lua --system aarch64-linux --target aarch64-freebsd -o e
--   enewald publish $(readlink e) --name enewald-seed
--   enewald pin-seed $(readlink e) --system aarch64-freebsd
return std.system {
  imports = { "base" },

  options = {
    hostname = std.option{ type = std.types.string, default = "enewald" },
    ssh_key = std.option{ type = std.types.string, default = "",
      doc = "Public key allowed to log in as root and as the user" },
    user = std.option{ type = std.types.string, default = "enewald",
      doc = "Name of the user (in wheel, so it may `su`); empty for none" },
    user_password = std.option{ type = std.types.string,
      -- `openssl passwd -6 enewald`: a demo password for a local VM. ssh never
      -- accepts passwords; set your own hash for anything else.
      default = "$6$enewaldos$MQ5Xh4BiNVpzo1MESgRNKFXean79FbPSs73ffIPTq8wgHv5hWipAgKv4mupXkxaY0w9ra3yq3SbkXcizCOIoC/",
      doc = "crypt(3) hash of the user's password (e.g. `openssl passwd -6`)" },
    root_password = std.option{ type = std.types.string, default = "",
      doc = "crypt(3) hash of root's password; empty: no password (console only)" },
    web = std.option{ type = std.types.bool, default = false,
      doc = "Serve /var/www with lighttpd on port 80" },
  },

  image = function(flags)
    local keys = flags.ssh_key ~= "" and { flags.ssh_key } or {}
    return {
      hostname = flags.hostname,
      -- as modules/web.lua
      services = flags.web and { lighttpd = { port = 80, root = "/var/www", listing = true } } or nil,
      authorized_keys = keys,
      root_password = flags.root_password,
      users = flags.user ~= "" and {
        [flags.user] = {
          uid = 1000,
          groups = { "wheel", "operator", "staff" },
          description = "enewaldOS user",
          password = flags.user_password,
          authorized_keys = keys,
        },
      } or {},
      -- the user may `enewald switch` this machine (doas, no password)
      switch_users = flags.user ~= "" and { flags.user } or {},
    }
  end,

  smokeIgnore = { ["*"] = {} },
}
