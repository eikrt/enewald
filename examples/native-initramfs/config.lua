return std.system {
  repositories = { "enewald" },
  platform = { system = "aarch64-linux" },
  options = {},
  packages = function()
    return { busybox = enewald.busybox, hello = enewald.hello }
  end,
  image = function()
    return { type = "initramfs", kernel = enewald["linux-kernel"] }
  end,
}
