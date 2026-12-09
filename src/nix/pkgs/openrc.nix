# OpenRC, packaged by enewald (not in nixpkgs). Built for FreeBSD hosts here,
# but the meson build also selects the Linux/NetBSD variants by host OS.
#
# Runtime paths: OpenRC reads /etc/init.d, /etc/conf.d, /etc/runlevels and
# /etc/rc.conf at run time, so sysconfdir is /etc. Those files are installed
# under $out/etc and the image copies them into the root's /etc. Binaries and
# rc helpers (/lib/rc) are referenced by their store paths.
{
  lib,
  stdenv,
  fetchFromGitHub,
  meson,
  ninja,
  pkg-config,
  freebsd ? null,
  libcap ? null,
}:
stdenv.mkDerivation (finalAttrs: {
  pname = "openrc";
  version = "0.64.4";

  src = fetchFromGitHub {
    owner = "OpenRC";
    repo = "openrc";
    rev = finalAttrs.version;
    hash = "sha256-wgNC93DwjdJe0uBw8esD5r/cRfR5bxoXhBfO1ajGdOw=";
  };

  # On BSD, OpenRC keeps service state in $libexecdir/rc/init.d, which is in the
  # read-only store here. Use /run/openrc (as on Linux); init.sh mounts a tmpfs
  # on it, so the image only has to provide the empty directory.
  postPatch = ''
    substituteInPlace src/librc/rc.h.in \
      --replace-fail '#define RC_SVCDIR               RC_LIBEXECDIR "/init.d"' \
                     '#define RC_SVCDIR               "/run/openrc"'
    substituteInPlace sh/init.sh.BSD.in \
      --replace-fail ': ''${RC_SVCDIR:=@LIBEXECDIR@/init.d}' ': ''${RC_SVCDIR:=/run/openrc}'
  '';

  nativeBuildInputs = [ meson ninja pkg-config ];
  buildInputs = lib.optionals stdenv.hostPlatform.isFreeBSD [ freebsd.libkvm freebsd.libutil ]
    ++ lib.optionals stdenv.hostPlatform.isLinux [ libcap ];

  mesonFlags = [
    "--sysconfdir=/etc"
    "-Dpam=false"
    "-Daudit=disabled"
    "-Dselinux=disabled"
    "-Dbash-completions=false"
    "-Dzsh-completions=false"
    "-Dpkgconfig=false"
    "-Dbranding=\"enewaldOS\""
  ];

  # Install absolute /etc paths under a staging root, then fold them into $out.
  installPhase = ''
    runHook preInstall
    DESTDIR=$PWD/stage meson install --no-rebuild
    mkdir -p $out
    cp -a stage/$out/. $out/
    cp -a stage/etc $out/etc
    runHook postInstall
  '';

  meta = {
    description = "Dependency-based init/service manager (used by enewaldOS)";
    homepage = "https://github.com/OpenRC/openrc";
    license = lib.licenses.bsd2;
    platforms = lib.platforms.linux ++ lib.platforms.freebsd ++ lib.platforms.netbsd;
  };
})
