local version = "2.12.3"

return std.package {
  pname = "hello",
  version = version,
  src = std.fetchurl {
    url = "mirror://gnu/hello/hello-" .. version .. ".tar.gz",
    hash = "sha256-DV9gFUOC/uELEUocNOeF2LH0kgc64tOm97FHaHs2aqA=",
  },
  buildSystem = "autotools",
  doCheck = true,
  configureFlags = { "--disable-nls" },
  meta = {
    description = "GNU Hello",
    homepage = "https://www.gnu.org/software/hello/",
    license = "GPL-3.0-or-later",
    mainProgram = "hello",
  },
}
