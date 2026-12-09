# Nix side of the Lua→Nix bridge.
#
# `spec` is JSON produced by the Lua evaluator:
#   { nixpkgs = { <args for import nixpkgs> };
#     packages = { <name> = <ref>; };
#     replace  = { <nixpkgs attr> = <ref>; };     # system-wide replacements
#     modes    = { <nixpkgs attr> = "graft" | "rebuild"; };  # decided by the ABI check
#     useFlags = { <flag> = { value = <any>; args = [ "explicitArgName" ]; keys = [ "aliasKey" ];
#                             switch = bool; }; };   # switch: drives withFoo/fooSupport (bool value)
#     useFlagsDeep = bool;     # flags for every callPackage'd package, not just listed ones
#     baseDeep = { <attr> = { <callPackage arg> = value; }; };   # first-class packages'
#                              # typed flags, system-wide (baseFlags = "deep")
#     platform = { system = "aarch64-linux"; cross = "s390x" | "<triple>";
#                  gcc = { arch = "armv8.2-a"; tune = "..."; }; }; }   # gcc: from march/mtune flags
#   <ref> = { path = [ "python3Packages" "requests" ];
#             ops = [ { kind = "override"; args = { ... }; } ... ]; }
#         or { recipe = { pname, version, src, buildSystem, ... }; ops = [ ... ]; }
# Inside args, { __pkg = <ref>; } is another package reference and
# { __path = "/abs"; } is a file from the config tree (std.path).
#
# phase = "replacements": per replacement, the old and new derivations and output
#   paths, so the host can build both and compare their ABI.
# phase = "packages": per package, { drv, out, name }. Replacements in "rebuild"
#   mode go into a nixpkgs overlay (full rebuild cascade). Replacements in "graft"
#   mode rewrite references in the unmodified (substitutable) package closures.
# (Keys are drv/out, not drvPath/outPath: builtins.toJSON turns any attrset with
# an `outPath` into that string.)
# phase = "image": the bootable image described by `spec.image`, built from
#   every listed package (see image/freebsd-iso.nix).
#
# `enewaldNix` is a JSON map of our own Nix files (name -> source), embedded in
# the binary; they're materialized with builtins.toFile.
{ spec, nixpkgsPath ? "", phase ? "packages", enewaldNix ? "{}" }:
let
  s = builtins.fromJSON spec;
  ourNixSrc = builtins.fromJSON enewaldNix;
  ourNix = name: builtins.toFile name (ourNixSrc.${name} or (throw "enewald: missing embedded ${name}"));
  # Enewald packages and the FreeBSD bootstrap scope used by the cross stdenv.
  enewaldOverlay = final: prev: {
    enewald = final.callPackage (ourNix "enewald.nix") { };

    # Per-arch fixes for nixpkgs' FreeBSD packages, applied only on that host
    # arch so other arches keep their upstream hashes (and cache hits).
    # (`freebsd` is always present: making the overlay's attribute names depend
    # on prev.stdenv recurses through the cross compiler's libc.)
    freebsd =
      let
        freebsd = if s ? freebsdBootstrap then
          final.callPackage (/. + s.freebsdBootstrap.path) { inherit (prev) freebsd; }
        else prev.freebsd;
        hp = prev.stdenv.hostPlatform;
        prefix = prev.stdenv.cc.targetPrefix;
        cppFixed = toString (prev.buildPackages.writeShellScript "${prefix}cpp-fixed"
          ''exec ${prefix}cc -E "$@"'');
        # Like cpp, treat every input as C: rpcgen preprocesses .x files, which
        # `cc -E` alone would pass to the linker. (Only the riscv fix uses it,
        # so x86_64's libthr keeps its hash.)
        cppFixedC = toString (prev.buildPackages.writeShellScript "${prefix}cpp-fixed-c"
          ''exec ${prefix}cc -E -x c "$@"'');
        fixes = p:
          lib.optionalAttrs hp.isx86 {
            # The clang cross wrapper's <target>-cpp preprocesses for the build
            # machine, so libthr's x86-only CFLAGS (-mno-mmx, ...) make it fail
            # inside a pipe: the version script comes out empty and x86_64
            # libthr (also on cache.nixos.org) exports no pthread_* symbols, so
            # anything threaded fails to link (coreutils, libxml2, openrc).
            # Preprocess with `cc -E` (a script: the BSD setup hook
            # word-splits $CPP into makeFlags).
            libthr = p.libthr.overrideAttrs (old: {
              env = (old.env or { }) // { CPP = cppFixed; };
            });
          }
          // lib.optionalAttrs hp.isRiscV {
            # Same cpp bug, but systemic: riscv's -mabi=lp64d is in every
            # package's CFLAGS, so every library's version script is empty
            # (libutil exports 0 symbols, libc's libgcc_s users fail to link).
            # Fix it for every FreeBSD package (attrs.env is merged last).
            # (a functor: callers also use mkDerivation's attributes)
            mkDerivation = p.mkDerivation // {
              __functor = _: args: p.mkDerivation (args // {
                env = { CPP = cppFixedC; } // (args.env or { });
              });
            };
            # riscv's crt1_c.c includes libc_private.h, which includes
            # lib/libsys/libsys.h; the filtered source leaves libsys out.
            csu = p.csu.overrideAttrs (old: {
              preBuild = (old.preBuild or "") + ''
                mkdir -p $BSDSRCDIR/lib/libsys
                cp ${p.source}/lib/libsys/libsys.h ${p.source}/lib/libsys/_libsys.h $BSDSRCDIR/lib/libsys/
              '';
            });
            # libm's ld128 code (128-bit long double: riscv, like arm64) includes
            # tgamma128.c from arm-optimized-routines, which nixpkgs only adds on ARM.
            msun = p.msun.overrideAttrs (old: {
              preBuild = (old.preBuild or "") + ''
                mkdir -p $BSDSRCDIR/contrib/arm-optimized-routines
                cp -r ${p.source}/contrib/arm-optimized-routines/math $BSDSRCDIR/contrib/arm-optimized-routines/
                chmod -R u+w $BSDSRCDIR/contrib/arm-optimized-routines
              '';
            });
          };
      in
      if !(hp.isFreeBSD && (hp.isx86 || hp.isRiscV)) then freebsd
      else freebsd.overrideScope (_: p: fixes p);
  };
  # attributes the overlay adds (not compared against plain nixpkgs)
  enewaldAdds = [ "enewald" ];
  np = if nixpkgsPath == "" then <nixpkgs> else nixpkgsPath;
  platform = s.platform or { };
  # `cross` is a lib.systems.examples name (s390x, riscv64, m68k, ...) or a triple.
  crossFor = c:
    let examples = (import (np + "/lib")).systems.examples; in
    if examples ? ${c} then examples.${c} else { config = c; };
  # baseFlags = "deep": each first-class package overridden system-wide.
  # Fetchers keep nixpkgs' own versions of what they link: fetchgit's git
  # links curl, and a gnutls curl needs p11-kit, whose source comes through
  # fetchgit (a cycle). Their outputs are fixed, so nothing downstream changes.
  baseOverlays = if (s.baseDeep or { }) == { } then [ ] else [
    (final: prev: builtins.mapAttrs
      (attr: args: if prev ? ${attr} then prev.${attr}.override args
                   else throw "enewald: baseFlags: nixpkgs has no attribute '${attr}'")
      s.baseDeep
    // {
      gitMinimal = prev.gitMinimal.override
        (builtins.mapAttrs (n: _: prev.${n}) (builtins.intersectAttrs { curl = 0; python3 = 0; } s.baseDeep));
    })
  ];
  # config/overlays pinned so ~/.config/nixpkgs and NIXPKGS_CONFIG can't leak in.
  argsFor = tuned: { config = { }; } // (s.nixpkgs or { }) // { overlays = [ enewaldOverlay ] ++ baseOverlays; }
    // (if platform ? system then { localSystem = { inherit (platform) system; } // hostGcc tuned false { }; } else { })
    // (if platform ? cross then { crossSystem = let c = crossFor platform.cross; in c // hostGcc tuned true c; } else { });
  nixpkgsArgs = argsFor true;
  # march/mtune flags: gcc.arch/gcc.tune of the platform the packages run on
  # (the cross target, else the native system: then the whole bootstrap rebuilds).
  # Merged over the example's own gcc settings, if it has any.
  hostGcc = tuned: isCross: base:
    if !tuned || (platform.gcc or { }) == { } || isCross != (platform ? cross) then { }
    else { gcc = (base.gcc or { }) // platform.gcc; };
  replace = s.replace or { };
  modes = s.modes or { };
  useFlags = s.useFlags or null;

  # --- typed flags -> nixpkgs package arguments -------------------------------
  # withFoo / enableFoo / useFoo / fooSupport      ->  key "foo"
  # withoutFoo / disableFoo / noFoo                ->  key "foo", value negated
  switchOf = a:
    let
      inv = builtins.match "(without|disable|no)([A-Z0-9].*)" a;
      pos = builtins.match "(with|enable|use)([A-Z0-9].*)" a;
      sup = builtins.match "(.+)Support" a;
    in
    if inv != null then { k = lib.toLower (builtins.elemAt inv 1); neg = true; }
    else if pos != null then { k = lib.toLower (builtins.elemAt pos 1); neg = false; }
    else if sup != null then { k = lib.toLower (builtins.elemAt sup 0); neg = false; }
    else null;
  switchKey = a: let sw = switchOf a; in if sw == null then null else sw.k;
  flagNames = if useFlags == null then [ ] else builtins.attrNames useFlags;
  # key -> flag: each flag's own name plus its alias keys (curated groups).
  keyFlag = lib.foldl' (acc: f: acc // lib.genAttrs
    (lib.optionals (useFlags.${f}.switch or true) ([ (lib.toLower f) ] ++ (useFlags.${f}.keys or [ ]))) (_: f)) { } flagNames;
  explicitArg = lib.foldl' (acc: f: acc // lib.genAttrs (useFlags.${f}.args or [ ]) (_: f)) { } flagNames;
  # arg -> { flag, value } for an argument a flag drives, or null.
  argFlag = a:
    if explicitArg ? ${a} then { flag = explicitArg.${a}; value = useFlags.${explicitArg.${a}}.value; }
    else
      let sw = switchOf a; in
      if sw == null || !(keyFlag ? ${sw.k}) then null
      else let f = keyFlag.${sw.k}; v = useFlags.${f}.value; in { flag = f; value = if sw.neg then !v else v; };
  flagsForArgs = fa: lib.filterAttrs (_: x: x != null) (lib.mapAttrs (a: _: argFlag a) fa);
  # arg -> { flag, value }, for every argument of p's callPackage function that a flag drives
  flagArgsOf = p: if useFlags == null || !(p ? override) then { } else flagsForArgs (lib.functionArgs p.override);
  # Same mapping for a not-yet-called package function (or path to one): arg -> value.
  flagArgsFn = fn:
    let f = if builtins.isFunction fn || (builtins.isAttrs fn && fn ? __functor) then fn else import fn; in
    lib.mapAttrs (_: x: x.value) (flagsForArgs (lib.functionArgs f));
  withFlags = p:
    let fa = flagArgsOf p; in
    if fa == { } then p else p.override (lib.mapAttrs (_: x: x.value) fa);
  flagReport = r: p0:
    let
      fa = flagArgsOf p0;
      args = if p0 ? override then builtins.attrNames (lib.functionArgs p0.override) else [ ];
    in {
      applied = fa;
      unmapped = builtins.filter (a: switchKey a != null && !(fa ? ${a})) args;
    };

  # Plain nixpkgs: what the binary cache has.
  plain = import np nixpkgsArgs;
  # nixpkgs exactly as published (no enewald overlay): what cache.nixos.org has.
  # (without march/mtune too: a tuned build is never on the cache)
  upstreamPkgs = import np (argsFor false // { overlays = [ ]; });
  lib = plain.lib;
  # With useFlagsDeep, flags reach every package built through callPackage (deps
  # included), Gentoo-style. Explicit callPackage args in nixpkgs still win.
  deepOverlay = final: prev: {
    callPackage = fn: args: prev.callPackage fn (flagArgsFn fn // args);
  };
  deep = (s.useFlagsDeep or false) && useFlags != null;
  base = if deep then import np (nixpkgsArgs // { overlays = nixpkgsArgs.overlays ++ [ deepOverlay ]; }) else plain;

  # Resolve a ref against a package set (so overlays can resolve against `prev`).
  mkPkgIn = pkgs:
    let
      resolvePkg = r:
        let p = mkPkg r; in
        if r ? recipe && pkgs.stdenv.buildPlatform != pkgs.stdenv.hostPlatform then
          p // { __spliced.buildHost = mkPkgIn pkgs.buildPackages r; }
        else p;

      resolve = v:
        if builtins.isAttrs v then
          if v ? __pkg then resolvePkg v.__pkg
          else if v ? __tree then
            # The tracked files, listed by the host (`git ls-files`), so no
            # builtins.fetchGit is needed. Same store path as gitTracked.
            let root = /. + v.__path; in
            lib.fileset.toSource { inherit root; fileset = lib.fileset.unions (map (f: root + "/${f}") v.__files); }
          else if v ? __path then builtins.path { path = /. + v.__path; name = baseNameOf v.__path; }
          else lib.mapAttrs (_: resolve) v
        else if builtins.isList v then map resolve v
        else v;

      # Lists are appended, attribute sets (e.g. `env`) merged one level deep,
      # anything else replaced.
      append = old: args:
        lib.mapAttrs
          (k: v:
            let o = old.${k} or null; in
            if builtins.isList v && builtins.isList o then o ++ v
            else if builtins.isAttrs v && builtins.isAttrs o && !(lib.isDerivation v) then o // v
            else v)
          args;

      applyOp = p: op:
        let args = resolve op.args; in
        if op.kind == "override" then
          (if p ? override then p.override args
           else throw "enewald: ${p.name or "package"} has no .override (not built with callPackage)")
        else if op.kind == "overrideAttrs" then p.overrideAttrs args
        else if op.kind == "appendAttrs" then p.overrideAttrs (old: append old args)
        else throw "enewald: unknown op '${op.kind}'";

      mkRecipe = r:
        if r ? seed then throw "enewald: std.seed is only supported by the native initramfs builder" else
        if r ? freebsdBootstrap then pkgs.freebsd.${r.freebsdBootstrap} else
        if r ? hostTool then (if r.hostTool == "cc" then pkgs.stdenv.cc else pkgs.${r.hostTool}) else
        let
          meta = if r ? meta && r.meta != [ ] then r.meta else { };
          bs = r.buildSystem or "autotools";
          bsNativeInputs =
            if bs == "cmake" then [ pkgs.buildPackages.cmake ]
            else if bs == "meson" then [ pkgs.buildPackages.meson pkgs.buildPackages.ninja ]
            else [ ];
          mkSrc = src:
            if (src.fetcher or null) == "gitlab" then pkgs.fetchFromGitLab (builtins.removeAttrs src [ "fetcher" ])
            else if (src.fetcher or null) == "codeberg" then pkgs.fetchFromCodeberg (builtins.removeAttrs src [ "fetcher" ])
            else if src ? owner then pkgs.fetchFromGitHub src
            else pkgs.fetchurl src;
          mkPatch = p:
            if builtins.isAttrs p && (p.fetcher or null) == "fetchpatch" then pkgs.fetchpatch (builtins.removeAttrs p [ "fetcher" ])
            else if builtins.isAttrs p && p ? url && !(p ? __path) then pkgs.fetchurl p
            else resolve p;
          defaultDontConfigure =
            bs == "make" && !(r ? configureFlags || r ? configurePhase || r ? preConfigure);
          buildRecipe = attrs:
            if bs != "freebsd" then pkgs.stdenv.mkDerivation attrs else
            # Use the bootstrap's BSD make hooks with the recipe's source.
            let
              fbsd = pkgs.freebsd;
              opts = r.freebsd;
              path = opts.component;
              extraPaths = opts.extraPaths or [ ];
              filterSource = fbsd.filterSource.override { source = attrs.src; };
            in
            fbsd.mkDerivation (builtins.removeAttrs attrs [ "nativeBuildInputs" ] // {
              inherit path extraPaths;
              src = filterSource { inherit (attrs) pname; inherit path extraPaths; };
              extraNativeBuildInputs = attrs.nativeBuildInputs;
              buildInputs = fbsd.compatIfNeeded ++ attrs.buildInputs;
              noLibc = opts.noLibc or false;
              alwaysKeepStatic = opts.keepStatic or true;
              makeFlags = [ "STRIP=-s" "BINMODE=555" ]
                ++ lib.optional (path == "sbin/ifconfig") "MK_PIE=no"
                ++ lib.optionals (path == "usr.sbin/syslogd") [ "MK_FTP=no" "MK_LPR=no" "MK_PPP=no" ]
                ++ (attrs.makeFlags or [ ]);
            }
            // lib.optionalAttrs (opts ? outputs) { inherit (opts) outputs; }
            // lib.optionalAttrs (opts.skipIncludes or false) { skipIncludesPhase = true; }
            // lib.optionalAttrs (opts.noLibc or false) {
              buildInputs = [ fbsd.include fbsd.libcMinimal fbsd.libgcc ] ++ attrs.buildInputs;
              preBuild = ''
                export NIX_CFLAGS_COMPILE="$NIX_CFLAGS_COMPILE -B${fbsd.csu}/lib"
              '' + (attrs.preBuild or "");
            });
        in
        buildRecipe ({
          inherit (r) pname version;
          src = mkSrc r.src;
          strictDeps = true;
          doCheck = r.doCheck or false;
          configureFlags = r.configureFlags or [ ];
          buildInputs = map resolve (r.buildInputs or [ ]);
          nativeBuildInputs = bsNativeInputs ++ map (dep: mkPkgIn pkgs.buildPackages dep.__pkg) (r.nativeBuildInputs or [ ]);
          meta = meta // lib.optionalAttrs (meta ? license) {
            # one SPDX id or a list (all apply); an entry "A OR B" is a choice
            # (free if any option is). Ids nixpkgs' table lacks are looked up
            # in `extraLicenses` (reviewed by hand); anything else unknown gets
            # nixpkgs' warning and counts as unfree.
            license =
              let
                extraLicenses = {
                  # hwdata's data (GPL-2.0-or-later OR XFree86-1.0), whose pnp.ids
                  # wlroots and libdisplay-info compile in
                  "XFree86-1.0" = {
                    shortName = "xfree86"; spdxId = "XFree86-1.0"; fullName = "XFree86 License 1.0";
                    url = "https://spdx.org/licenses/XFree86-1.0.html"; free = true; deprecated = false;
                  };
                  # libxkbcommon's src/atom.c: an HPND-style notice (use, copy,
                  # modify, distribute; keep the notice; no endorsement)
                  "LicenseRef-digital-equipment-corporation" = {
                    shortName = "dec"; fullName = "Digital Equipment Corporation permission notice";
                    url = "https://github.com/xkbcommon/libxkbcommon/blob/master/LICENSE"; free = true; deprecated = false;
                  };
                };
                single = id: extraLicenses.${id} or (lib.getLicenseFromSpdxId id);
                one = expr:
                  let options = lib.splitString " OR " expr; ls = map single options; in
                  if builtins.length options == 1 then single expr
                  else {
                    shortName = lib.concatMapStringsSep " OR " (l: l.shortName or l.spdxId or "?") ls;
                    spdxId = expr;
                    fullName = lib.concatMapStringsSep " or " (l: l.fullName or l.spdxId or "?") ls;
                    free = lib.any (l: l.free or false) ls;
                    redistributable = lib.any (l: l.redistributable or l.free or false) ls;
                    deprecated = false;
                  };
              in
              if builtins.isList meta.license then map one meta.license else one meta.license;
          };
        }
        // lib.optionalAttrs (r ? patches) { patches = map mkPatch r.patches; }
        // lib.optionalAttrs (r ? patchFlags) { inherit (r) patchFlags; }
        // lib.optionalAttrs (r ? propagatedBuildInputs) {
          propagatedBuildInputs = map resolve r.propagatedBuildInputs;
        }
        // lib.optionalAttrs (r ? depsBuildBuild) {
          depsBuildBuild = map (dep: mkPkgIn pkgs.buildPackages dep.__pkg) r.depsBuildBuild;
        }
        // lib.optionalAttrs (r ? sourceRoot) { inherit (r) sourceRoot; }
        // lib.optionalAttrs (r ? configureScript) { inherit (r) configureScript; }
        // lib.optionalAttrs (r ? configurePlatforms) { inherit (r) configurePlatforms; }
        // lib.optionalAttrs (r ? cmakeDir) { inherit (r) cmakeDir; }
        // lib.optionalAttrs (r ? cmakeBuildDir) { inherit (r) cmakeBuildDir; }
        // lib.optionalAttrs (r ? dontUseCmakeBuildDir) { inherit (r) dontUseCmakeBuildDir; }
        // lib.optionalAttrs (r ? cmakeFlags) { inherit (r) cmakeFlags; }
        // lib.optionalAttrs (r ? mesonFlags) { inherit (r) mesonFlags; }
        // lib.optionalAttrs (r ? makeFlags) { inherit (r) makeFlags; }
        // lib.optionalAttrs (r ? buildFlags) { inherit (r) buildFlags; }
        // lib.optionalAttrs (r ? installFlags) { inherit (r) installFlags; }
        // lib.optionalAttrs (r ? installTargets) { inherit (r) installTargets; }
        // lib.optionalAttrs (r ? hardeningDisable) { inherit (r) hardeningDisable; }
        // lib.optionalAttrs (r ? env && r.env != [ ]) { inherit (r) env; }
        // lib.optionalAttrs (r ? dontConfigure || defaultDontConfigure) {
          dontConfigure = r.dontConfigure or defaultDontConfigure;
        }
        // lib.optionalAttrs (r ? dontBuild) { inherit (r) dontBuild; }
        // lib.optionalAttrs (r ? dontStrip) { inherit (r) dontStrip; }
        // lib.optionalAttrs (r ? dontDisableStatic) { inherit (r) dontDisableStatic; }
        // lib.optionalAttrs (r ? dontAddStaticConfigureFlags) { inherit (r) dontAddStaticConfigureFlags; }
        // lib.optionalAttrs (r ? enableParallelBuilding) { inherit (r) enableParallelBuilding; }
        // lib.optionalAttrs (r ? enableParallelInstalling) { inherit (r) enableParallelInstalling; }
        // lib.optionalAttrs (r ? postPatch) { inherit (r) postPatch; }
        // lib.optionalAttrs (r ? preConfigure) { inherit (r) preConfigure; }
        // lib.optionalAttrs (r ? configurePhase) { inherit (r) configurePhase; }
        // lib.optionalAttrs (r ? postConfigure) { inherit (r) postConfigure; }
        // lib.optionalAttrs (r ? preBuild) { inherit (r) preBuild; }
        // lib.optionalAttrs (r ? buildPhase) { inherit (r) buildPhase; }
        // lib.optionalAttrs (r ? postBuild) { inherit (r) postBuild; }
        // lib.optionalAttrs (r ? preCheck) { inherit (r) preCheck; }
        // lib.optionalAttrs (r ? checkPhase) { inherit (r) checkPhase; }
        // lib.optionalAttrs (r ? postCheck) { inherit (r) postCheck; }
        // lib.optionalAttrs (r ? preInstall) { inherit (r) preInstall; }
        // lib.optionalAttrs (r ? installPhase) { inherit (r) installPhase; }
        // lib.optionalAttrs (r ? postInstall) { inherit (r) postInstall; }
        // lib.optionalAttrs (r ? preFixup) { inherit (r) preFixup; }
        // lib.optionalAttrs (r ? postFixup) { inherit (r) postFixup; });

      # Flags are applied to imported packages first, so explicit ops win over them.
      mkPkg = r:
        builtins.foldl' applyOp
          (if r ? recipe then mkRecipe r.recipe else withFlags (attrOf pkgs r)) r.ops;
    in mkPkg;

  attrOf = pkgs: r:
    let attr = lib.concatStringsSep "." r.path; in
    lib.attrByPath r.path (throw "enewald: nixpkgs has no attribute '${attr}'") pkgs;

  # Outputs that matter at run time; static archives are linked into dependents
  # and can't be grafted.
  graftOutputs = p: builtins.filter (o: o != "static") (p.outputs or [ "out" ]);
  outputPaths = p: lib.genAttrs (p.outputs or [ "out" ]) (o: p.${o}.outPath);

  oldOf = name:
    if base ? ${name} then base.${name} else throw "enewald: replace.${name}: nixpkgs has no attribute '${name}'";
  newOf = name: mkPkgIn base replace.${name};

  # --- rebuild mode: overlay, everything depending on the attr rebuilds ---------
  rebuildNames = builtins.filter (n: (modes.${n} or "rebuild") == "rebuild") (builtins.attrNames replace);
  graftNames = builtins.filter (n: (modes.${n} or "rebuild") == "graft") (builtins.attrNames replace);
  pkgs =
    if rebuildNames == [ ] then base
    else import np (nixpkgsArgs // {
      overlays = nixpkgsArgs.overlays ++ lib.optional deep deepOverlay
        ++ [ (final: prev: lib.genAttrs rebuildNames (n: mkPkgIn prev replace.${n})) ];
    });

  # --- graft mode ------------------------------------------------------------
  # The host plans grafts from the real reference graph (src/graft.rs) and passes
  # `graftPlan = { <affected store path> = { refs = { <ref> = { replace = <old
  # output> } | { graft = <affected path> }; }; }; }`. Each affected path becomes
  # one input-addressed derivation that copies it with references rewritten
  # (same-length store names), so there is no import-from-derivation and the
  # evaluation stays cacheable. Mach-O binaries are re-signed (arm64 macOS kills
  # binaries whose ad-hoc signature no longer matches the rewritten bytes).
  graftPlan = s.graftPlan or { };
  # old output path -> new output (derivation), for graft-mode replacements.
  # When the store names differ in length (another version string), the
  # target is an alias: a store path as long as the old one, a symlink to the
  # new output. References are rewritten in place to it and resolve through
  # it; it references the new output, so closures carry both.
  # Same naming rule as src/store.rs (fit_name).
  fitName = len: name:
    let
      n = builtins.stringLength name;
      cut = n - len;
      chars = lib.stringToCharacters name;
      isDigit = c: builtins.match "[0-9]" c != null;
      at = lib.findFirst (i: builtins.elemAt chars (i - 1) == "-" && isDigit (builtins.elemAt chars i)) null (lib.range 1 (n - 1));
      v = if at == null then null else at - 1;
    in
    if n <= len then name + lib.concatStrings (lib.genList (_: "_") (len - n))
    else if v != null && v > cut then builtins.substring 0 (v - cut) name + builtins.substring v n name
    else builtins.substring 0 len name;
  storeName = p: builtins.substring 33 1000 (baseNameOf (builtins.unsafeDiscardStringContext p));
  aliasFor = oldPath: new:
    if builtins.stringLength (storeName oldPath) == builtins.stringLength (storeName new.outPath) then new
    else base.runCommandLocal (fitName (builtins.stringLength (storeName oldPath)) (storeName new.outPath)) { } "ln -s ${new} $out";
  replaceTable = lib.foldl' (acc: n:
    let old = oldOf n; new = newOf n; in
    acc // lib.listToAttrs (map (o: let p = builtins.unsafeDiscardStringContext old.${o}.outPath; in { name = p; value = aliasFor p new.${o}; })
      (builtins.filter (o: new ? ${o}) (graftOutputs old))))
    { } graftNames;
  grafts = lib.mapAttrs mkGraft graftPlan;
  mkGraft = old: e:
    let
      isDarwin = base.stdenv.hostPlatform.isDarwin;
      target = t:
        if t ? replace then
          (replaceTable.${t.replace} or (throw "enewald: graft plan replaces ${t.replace}, which is not a graft-mode output"))
        else grafts.${t.graft};
      pairs = [ { from = old; to = placeholder "out"; } ]
        ++ lib.mapAttrsToList (ref: t: { from = ref; to = target t; }) e.refs;
    in
    base.runCommandLocal (builtins.substring 33 1000 (baseNameOf old)) {
      nativeBuildInputs = [ base.nix.out ] ++ lib.optional isDarwin base.darwin.autoSignDarwinBinariesHook;
    } ''
      add() {
        local o n
        o="$(basename "$1")"; n="$(basename "$2")"
        if [ ''${#o} -ne ''${#n} ]; then echo "cannot rewrite $o to $n: length differs" >&2; exit 1; fi
        echo "s|$o|$n|g" >> rewrite.sed
      }
      ${lib.concatMapStringsSep "\n" (p: "add ${lib.escapeShellArg p.from} ${lib.escapeShellArg (toString p.to)}") pairs}
      nix-store --dump ${builtins.storePath old} | sed -f rewrite.sed | nix-store --restore $out
      ${lib.optionalString isDarwin "signDarwinBinariesIn $out"}
    '';
  graft = p: grafts.${builtins.unsafeDiscardStringContext p.outPath} or p;

  info = p: { drv = p.drvPath; out = p.outPath; inherit (p) name; };
  pkgInfo = p: info p // { outputs = outputPaths p; };
in
if phase == "replacements" then
  lib.mapAttrs (n: _: { old = pkgInfo (oldOf n); new = pkgInfo (newOf n); }) replace
else if phase == "packages" then
  lib.mapAttrs
    (_: r: info (graft (mkPkgIn pkgs r))
      # same .drv as nixpkgs => binary cache hit (not for packages enewald adds)
      // { upstream = if r ? recipe || builtins.any (a: builtins.elem a enewaldAdds) r.path then null else (attrOf upstreamPkgs r).drvPath; }
      // lib.optionalAttrs (useFlags != null && !(r ? recipe)) { flags = flagReport r (attrOf pkgs r); })
    s.packages
else if phase == "image" then
  let
    img = (s.image or (throw "enewald: the config has no `image`"))
      // lib.optionalAttrs (s ? purityInputs) {
        purityInputs = s.purityInputs // { configStorePath = builtins.storePath s.purityInputs.configStorePath; };
      };
    installedLinux = (img.backend or null) == "linux";
    linux = !installedLinux && (img.kernel or "GENERIC") == "linux";
    linuxBuilder = ourNix (if img.type == "selfhost" then "selfhost.nix" else "linux-builder.nix");
    imagePackages = lib.mapAttrs (_: r: graft (mkPkgIn pkgs r)) s.packages
      # image.enewald: "locked" is the binary pinned in enewald.lock, which
      # the host made valid and checked (main.rs: resolve_locked_seed)
      // lib.optionalAttrs (img ? enewald) {
        enewald =
          if s.packages ? enewald then throw "enewald: image.enewald and packages.enewald: give enewald one way"
          else if img.enewald == "locked" then { outPath = builtins.storePath (img.enewaldPath or (throw "enewald: image.enewald = \"locked\" but no binary was resolved")); }
          else graft (mkPkgIn pkgs img.enewald.__pkg);
      };
    grubNix = ourNix "grub.nix";
    result = if installedLinux then import (ourNix "linux-installed.nix") {
      inherit pkgs lib grubNix;
      image = img;
      priority = s.priority or { };
      packages = imagePackages;
      enewaldPkgs = lib.mapAttrs (_: r: graft (mkPkgIn pkgs r)) (s.imagePkgs or { });
    } else if linux then import linuxBuilder {
      inherit pkgs lib enewaldOverlay;
      image = img;
      resolveGuestPkg = guestPkgs: r: mkPkgIn guestPkgs r;
    } else import (ourNix "freebsd-iso.nix") {
      inherit pkgs lib grubNix;
      stage1C = ourNix "freebsd-stage1.c";
      image = img;
      priority = s.priority or { };
      enewaldPkgs = lib.mapAttrs (_: r: graft (mkPkgIn pkgs r)) (s.imagePkgs or { });
      packages = imagePackages;
      # package references inside the image (a jail's packages)
      resolvePkg = r: graft (mkPkgIn pkgs r);
      # image.linux: plain nixpkgs for the same CPU running Linux (native on a
      # Linux build host of that CPU, so cache.nixos.org has it), run by the
      # FreeBSD kernel's Linuxulator. No enewald overlay, no flags: upstream
      # hashes.
      resolveLinuxPkg = cpu: r: mkPkgIn (import np {
        config = (s.nixpkgs or { }).config or { };
        overlays = [ ];
        localSystem = { system = "${cpu}-linux"; };
      }) r;
    };
  in { image = info result; } // lib.optionalAttrs (builtins.isAttrs (result.system or null)) { system = info result.system; }
else if phase == "platform" then
  let hp = pkgs.stdenv.hostPlatform; in {
    build = pkgs.stdenv.buildPlatform.system;
    host = hp.config;
    inherit (hp) isBigEndian is64bit;
    libc = hp.libc;
    cross = pkgs.stdenv.buildPlatform != hp;
    canExecute = hp.emulatorAvailable pkgs.buildPackages;
  }
else if phase == "smoke" then
  # Per package, a derivation on the build platform that runs each ELF binary
  # in bin/ with --version / --help under the host platform's emulator (QEMU
  # user mode for cross targets, plain exec natively). It never fails; it records
  # the results as JSON: { binaries, ok, results = { <bin> = bool; }; }.
  let
    hp = pkgs.stdenv.hostPlatform;
    emu = hp.emulator pkgs.buildPackages;
    smoke = name: p: pkgs.buildPackages.runCommand "smoke-${name}" { } ''
      n=0; ok=0; res=""
      if [ -d ${p}/bin ]; then
        for b in ${p}/bin/*; do
          [ -f "$b" ] && [ -x "$b" ] || continue
          [ "$(head -c4 "$b" | od -An -tx1 | tr -d ' \n')" = 7f454c46 ] || continue
          n=$((n + 1))
          if timeout 20 ${emu} "$b" --version </dev/null >/dev/null 2>&1 \
             || timeout 20 ${emu} "$b" --help </dev/null >/dev/null 2>&1; then
            r=true; ok=$((ok + 1))
          else r=false; fi
          res="$res''${res:+,}\"$(basename "$b")\":$r"
          [ $n -ge 40 ] && break
        done
      fi
      echo "{\"binaries\":$n,\"ok\":$ok,\"results\":{$res}}" > $out
    '';
  in
  if !(hp.emulatorAvailable pkgs.buildPackages) then { }
  else lib.mapAttrs (n: r: info (smoke n (graft (mkPkgIn pkgs r)))) s.packages
else if phase == "harvest" then
  # Every top-level package's feature switches, grouped by flag key:
  # { <key> = { packages = n; args = { <argName> = n; }; }; }
  let
    argsOf = n:
      let r = builtins.tryEval (let p = base.${n}; in
        if builtins.isAttrs p && p ? override && lib.isDerivation p
        then builtins.attrNames (lib.functionArgs p.override) else null);
      in if r.success then r.value else null;
    scanned = builtins.filter (x: x.args != null)
      (map (n: { inherit n; args = argsOf n; }) (builtins.attrNames base));
    pairs = lib.concatMap
      (x: builtins.filter (p: p.k != null) (map (a: { inherit (x) n; inherit a; k = switchKey a; }) x.args))
      scanned;
    countBy = f: xs: lib.mapAttrs (_: builtins.length) (builtins.groupBy f xs);
  in {
    packages = builtins.length scanned;
    withSwitches = builtins.length (lib.unique (map (p: p.n) pairs));
    keys = lib.mapAttrs
      (_: ps: { packages = builtins.length (lib.unique (map (p: p.n) ps)); args = countBy (p: p.a) ps; })
      (builtins.groupBy (p: p.k) pairs);
  }
else throw "enewald: unknown phase '${phase}'"
