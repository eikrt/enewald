-- installer: Web server (lighttpd on port 80, serving /var/www)
return std.module {
  image = {
    services = { lighttpd = { port = 80, root = "/var/www", listing = true } },
  },
}
