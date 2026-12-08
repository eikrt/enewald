//! FreeBSD sandbox mounts and jail lifecycle. The helper stays outside the jail.
use super::build::{SANDBOX_GID, SANDBOX_UID, exec_builder};
use anyhow::{Context, Result, bail};
use serde_json::Value as Json;
use std::ffi::{CStr, CString, OsStr};
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::ptr;

const DEVFS_RULESET: libc::c_int = 14; // freebsd-iso.nix

fn cstr(value: impl AsRef<OsStr>) -> Result<CString> {
    Ok(CString::new(value.as_ref().as_bytes())?)
}

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn jail_set(args: &[libc::iovec], flags: libc::c_int) -> Result<libc::c_int> {
    let mut message = [0u8; 256];
    let mut iovecs = args.to_vec();
    iovecs.push(iov(c"errmsg".to_bytes_with_nul()));
    iovecs.push(libc::iovec {
        iov_base: message.as_mut_ptr().cast(),
        iov_len: message.len(),
    });
    match check(unsafe { libc::jail_set(iovecs.as_mut_ptr(), iovecs.len() as _, flags) }) {
        Ok(jid) => Ok(jid),
        Err(error) if message[0] == 0 => Err(error.into()),
        Err(error) => {
            let end = message.iter().position(|&b| b == 0).unwrap_or(message.len());
            Err(error).context(String::from_utf8_lossy(&message[..end]).into_owned())
        }
    }
}

pub(super) fn linux_available() -> bool {
    unsafe {
        let mut len = 0;
        libc::sysctlbyname(
            c"compat.linux.osrelease".as_ptr(),
            ptr::null_mut(),
            &mut len,
            ptr::null(),
            0,
        ) == 0
    }
}

pub(super) fn chown(path: &Path, uid: u32, gid: u32) -> Result<()> {
    check(unsafe { libc::lchown(cstr(path)?.as_ptr(), uid, gid) })
        .with_context(|| format!("chown {}", path.display()))?;
    Ok(())
}

fn iov(bytes: &[u8]) -> libc::iovec {
    libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    }
}

fn options(values: &[(&str, Option<&OsStr>)]) -> Result<Vec<(CString, Option<CString>)>> {
    values
        .iter()
        .map(|(key, value)| Ok((cstr(key)?, value.map(cstr).transpose()?)))
        .collect()
}

fn option_iov(values: &[(CString, Option<CString>)]) -> Vec<libc::iovec> {
    values
        .iter()
        .flat_map(|(key, value)| {
            [
                iov(key.as_bytes_with_nul()),
                value.as_ref().map_or(
                    libc::iovec {
                        iov_base: ptr::null_mut(),
                        iov_len: 0,
                    },
                    |v| iov(v.as_bytes_with_nul()),
                ),
            ]
        })
        .collect()
}

fn mount(
    kind: &str,
    from: &OsStr,
    dest: &Path,
    flags: libc::c_int,
    extra: &[(&str, Option<&OsStr>)],
) -> Result<()> {
    let mut opts = vec![
        ("fstype", Some(OsStr::new(kind))),
        ("fspath", Some(dest.as_os_str())),
        ("from", Some(from)),
    ];
    opts.extend_from_slice(extra);
    let opts = options(&opts)?;
    let mut args = option_iov(&opts);
    check(unsafe { libc::nmount(args.as_mut_ptr(), args.len() as _, flags) })
        .with_context(|| format!("mount {kind} on {}", dest.display()))?;
    Ok(())
}

fn mount_dir(root: &Path, path: &str, kind: &str, extra: &[(&str, Option<&OsStr>)]) -> Result<()> {
    let dest = root.join(path);
    fs::create_dir_all(&dest)?;
    mount(kind, OsStr::new(kind), &dest, libc::MNT_NOSUID, extra)
}

fn mount_input(src: &Path, dest: &Path) -> Result<()> {
    let kind = fs::symlink_metadata(src)?.file_type();
    if kind.is_symlink() {
        symlink(fs::read_link(src)?, dest)?;
        return Ok(());
    }
    if kind.is_dir() {
        fs::create_dir(dest)?;
    } else {
        fs::File::create(dest)?;
    }
    mount(
        "nullfs",
        src.as_os_str(),
        dest,
        libc::MNT_RDONLY | libc::MNT_NOSUID,
        &[],
    )
}

fn jail_name(root: &Path) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "enewald-build-{:x}",
        Sha256::digest(root.as_os_str().as_bytes())
    )
}

fn create_jail(root: &Path, network: bool) -> Result<libc::c_int> {
    let name = jail_name(root);
    let ip = if network {
        libc::JAIL_SYS_INHERIT
    } else {
        libc::JAIL_SYS_DISABLE
    };
    let opts = options(&[
        ("name", Some(OsStr::new(&name))),
        ("path", Some(root.as_os_str())),
        ("host.hostname", Some(OsStr::new("localhost"))),
        ("persist", None),
        ("allow.noset_hostname", None),
        ("allow.noreserved_ports", None),
        ("allow.nounprivileged_proc_debug", None),
        ("allow.suser", None),
    ])?;
    let mut args = option_iov(&opts);
    // The worker needs superuser privileges just long enough to drop credentials.
    let limits = [
        (c"host", libc::JAIL_SYS_NEW),
        (c"ip4", ip),
        (c"ip6", ip),
        (c"enforce_statfs", 2),
        (c"children.max", 0),
        (c"devfs_ruleset", DEVFS_RULESET),
    ];
    for (name, value) in &limits {
        args.push(iov(name.to_bytes_with_nul()));
        args.push(libc::iovec {
            iov_base: ptr::from_ref(value).cast_mut().cast(),
            iov_len: size_of::<i32>(),
        });
    }
    jail_set(&args, libc::JAIL_CREATE).context("creating build jail")
}

fn remove_jail(root: &Path) -> Result<()> {
    let name = jail_name(root);
    // jail_get takes writable buffers even for keys used to look up the jail.
    let mut name = cstr(name)?.into_bytes_with_nul();
    let mut args = [
        iov(c"name".to_bytes_with_nul()),
        libc::iovec {
            iov_base: name.as_mut_ptr().cast(),
            iov_len: name.len(),
        },
    ];
    let jid = match check(unsafe { libc::jail_get(args.as_mut_ptr(), args.len() as _, 0) }) {
        Ok(jid) => jid,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
        Err(e) => return Err(e).context("looking up build jail"),
    };
    match check(unsafe { libc::jail_remove(jid) }) {
        Ok(_) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()), // already dying after jail_remove
        Err(e) => Err(e).context("removing build jail"),
    }
}

fn unmount_under(root: &Path) -> Result<()> {
    // getmntinfo's buffer is shared within the process.
    static MOUNTS: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let mut paths = {
        let _lock = MOUNTS.lock().unwrap();
        let mut mounts = ptr::null_mut();
        let count = unsafe { libc::getmntinfo(&mut mounts, libc::MNT_NOWAIT) };
        if count <= 0 {
            return Err(io::Error::last_os_error()).context("listing sandbox mounts");
        }
        unsafe { std::slice::from_raw_parts(mounts, count as usize) }
            .iter()
            .filter_map(|m| {
                let name = unsafe { CStr::from_ptr(m.f_mntonname.as_ptr()) };
                let path = Path::new(OsStr::from_bytes(name.to_bytes()));
                path.starts_with(root).then(|| path.to_owned())
            })
            .collect::<Vec<_>>()
    };
    paths.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    let mut result = Ok(());
    for path in paths {
        let name = cstr(&path)?;
        if let Err(e) = check(unsafe { libc::unmount(name.as_ptr(), 0) })
            .or_else(|_| check(unsafe { libc::unmount(name.as_ptr(), libc::MNT_FORCE) }))
        {
            result = Err(e).with_context(|| format!("unmount {}", path.display()));
        }
    }
    result
}

pub(super) fn cleanup(root: &Path, mount_root: &Path) -> Result<()> {
    let jail = remove_jail(root);
    let mounts = unmount_under(mount_root);
    jail.and(mounts)
}

pub(super) fn sandbox(spec_file: &Path) -> Result<i32> {
    let spec: Json = serde_json::from_slice(&fs::read(spec_file)?)?;
    let root = PathBuf::from(spec["chroot"].as_str().context("spec: chroot")?);
    let result = run(&root, &spec);
    let cleaned = cleanup(&root, &root);
    let status = result?;
    cleaned?;
    Ok(status)
}

fn run(root: &Path, spec: &Json) -> Result<i32> {
    let store = root.join("nix/store");
    for input in spec["inputs"].as_array().context("spec: inputs")? {
        let path = input[0].as_str().context("spec: input path")?;
        super::parse_store_path(path)?;
        let src = Path::new(input[1].as_str().context("spec: input source")?);
        let name = Path::new(path).file_name().context("spec: input store name")?;
        mount_input(src, &store.join(name))?;
    }
    // devfs provides device nodes but cannot host an ordinary shm directory.
    mount_dir(
        root,
        "dev/.devices",
        "devfs",
        &[("ruleset", Some(OsStr::new(&DEVFS_RULESET.to_string())))],
    )?;
    for entry in fs::read_dir(root.join("dev/.devices"))? {
        let name = entry?.file_name();
        if ![
            "null", "zero", "crypto", "random", "urandom", "ptmx", "pts", "fd", "stdin", "stdout",
            "stderr",
        ]
        .iter()
        .any(|allowed| name == OsStr::new(allowed))
        {
            bail!("unexpected device {name:?}; load devfs ruleset {DEVFS_RULESET} before building");
        }
    }
    for name in ["null", "zero", "random", "urandom", "ptmx", "pts"] {
        symlink(
            Path::new(".devices").join(name),
            root.join("dev").join(name),
        )?;
    }
    for (name, fd) in [("stdin", "fd/0"), ("stdout", "fd/1"), ("stderr", "fd/2")] {
        symlink(fd, root.join("dev").join(name))?;
    }
    let linux = spec["system"]
        .as_str()
        .context("spec: system")?
        .ends_with("-linux");
    let fd_opts = [("linrdlnk", None)];
    mount_dir(
        root,
        "dev/fd",
        "fdescfs",
        if linux { &fd_opts } else { &[] },
    )?;
    mount_dir(
        root,
        "dev/shm",
        "tmpfs",
        &[("mode", Some(OsStr::new("1777")))],
    )?;
    if linux {
        mount_dir(root, "proc", "linprocfs", &[])?;
        mount_dir(root, "sys", "linsysfs", &[])?;
        let shell = spec["shell"].as_str().context(
            "Linux builds on FreeBSD need static Linux BusyBox (set ENEWALD_SANDBOX_SHELL)",
        )?;
        fs::create_dir(root.join("bin"))?;
        mount_input(&Path::new(shell).canonicalize()?, &root.join("bin/sh"))?;
    }

    // Some stdenv hooks use /tmp even when TMPDIR is set to /build.
    let tmp = root.join("tmp");
    fs::create_dir(&tmp)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o1777))?;
    chown(&root.join("build"), SANDBOX_UID, SANDBOX_GID)?;
    chown(&store, 0, SANDBOX_GID)?;
    fs::set_permissions(&store, fs::Permissions::from_mode(0o1775))?;

    let jid = create_jail(root, spec["network"].as_bool().context("spec: network")?)?;
    let pid = check(unsafe { libc::fork() }).context("forking build jail worker")?;
    if pid == 0 {
        let result = (|| {
            check(unsafe { libc::jail_attach(jid) }).context("attaching to build jail")?;
            std::env::set_current_dir("/build")?;
            check(unsafe { libc::setgroups(1, &SANDBOX_GID) }).context("setgroups")?;
            check(unsafe { libc::setgid(SANDBOX_GID) }).context("setgid")?;
            check(unsafe { libc::setuid(SANDBOX_UID) }).context("setuid")?;
            check(unsafe { libc::raise(libc::SIGSTOP) }).context("pausing before builder exec")?;
            if linux {
                exec_linux_builder(spec)
            } else {
                exec_builder(spec)
            }
        })();
        eprintln!("enewald sandbox worker: {:#}", result.unwrap_err());
        unsafe { libc::_exit(101) }
    }
    let status = wait_worker(pid, libc::WUNTRACED)?;
    let status = if libc::WIFSTOPPED(status) {
        let mut jid = jid;
        let args = [
            iov(c"jid".to_bytes_with_nul()),
            libc::iovec {
                iov_base: ptr::from_mut(&mut jid).cast(),
                iov_len: size_of::<libc::c_int>(),
            },
            iov(c"allow.nosuser".to_bytes_with_nul()),
            libc::iovec {
                iov_base: ptr::null_mut(),
                iov_len: 0,
            },
        ];
        jail_set(&args, libc::JAIL_UPDATE)
            .context("disabling superuser privileges in build jail")?;
        check(unsafe { libc::kill(pid, libc::SIGCONT) }).context("resuming build jail worker")?;
        wait_worker(pid, 0)?
    } else {
        status
    };
    Ok(if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        128 + libc::WTERMSIG(status)
    })
}

fn exec_linux_builder(spec: &Json) -> Result<i32> {
    // FreeBSD can still mark the first exec after setuid as secure in the
    // Linux ELF auxiliary vector. glibc would then strip variables such as
    // TMPDIR. Static BusyBox starts the real builder with its complete
    // environment after that first exec has cleared the flag.
    let mut args = vec![c"busybox".to_owned(), c"env".to_owned(), c"-i".to_owned(), c"--".to_owned()];
    for (name, value) in spec["env"].as_object().context("spec: env")? {
        args.push(cstr(format!("{}={}", name, value.as_str().unwrap_or_default()))?);
    }
    args.push(cstr(spec["builder"].as_str().context("spec: builder")?)?);
    for arg in spec["args"].as_array().context("spec: args")? {
        args.push(cstr(arg.as_str().unwrap_or_default())?);
    }
    let argv: Vec<_> = args.iter().map(|arg| arg.as_ptr()).chain([ptr::null()]).collect();
    let env = [ptr::null()];
    check(unsafe { libc::execve(c"/bin/sh".as_ptr(), argv.as_ptr(), env.as_ptr()) })
        .context("starting the Linux builder through BusyBox")
}

fn wait_worker(pid: libc::pid_t, flags: libc::c_int) -> Result<libc::c_int> {
    let mut status = 0;
    loop {
        match check(unsafe { libc::waitpid(pid, &mut status, flags) }) {
            Ok(_) => return Ok(status),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("waiting for build jail worker"),
        }
    }
}
