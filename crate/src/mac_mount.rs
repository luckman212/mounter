//! macOS auto-mount lifecycle. Keep accepting SMB traffic until unmount
//! completes, so the kernel can flush data and close handles normally.
use crate::cli::{MountInfo, parse_source, try_unmount};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn request_stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

pub fn install() -> io::Result<()> {
    for signal in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: the handler has the signal ABI and only sets a lock-free flag.
        if unsafe { libc::signal(signal, request_stop as *const () as libc::sighandler_t) }
            == libc::SIG_ERR
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn field(raw: &[libc::c_char]) -> Option<String> {
    let len = raw.iter().position(|b| *b == 0)?;
    String::from_utf8(raw[..len].iter().map(|b| *b as u8).collect()).ok()
}

/// MNT_NOWAIT reads the cached table without contacting offline shares.
/// Reject truncated snapshots: absence must never be inferred from a partial list.
pub fn mounts() -> io::Result<Vec<MountInfo>> {
    let mut capacity = 64usize;
    loop {
        let mut entries = Vec::<libc::statfs>::with_capacity(capacity);
        let bytes = (capacity * size_of::<libc::statfs>())
            .try_into()
            .map_err(|_| io::Error::other("mount table too large"))?;
        // SAFETY: the kernel initializes at most capacity records in our buffer.
        let n = unsafe { libc::getfsstat(entries.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Err(io::Error::other("empty mount table"));
        }
        if n as usize >= capacity {
            if capacity >= 16384 {
                return Err(io::Error::other("mount table exceeded limit"));
            }
            capacity *= 2;
            continue;
        }
        // SAFETY: getfsstat succeeded and n is strictly below capacity.
        unsafe {
            entries.set_len(n as usize);
        }
        return Ok(entries
            .iter()
            .filter_map(|entry| {
                if field(&entry.f_fstypename)? != "smbfs" {
                    return None;
                }
                parse_source(&field(&entry.f_mntfromname)?, &field(&entry.f_mntonname)?)
            })
            .collect());
    }
}

fn owned<'a>(mounts: &'a [MountInfo], user: &str, port: u16) -> Option<&'a MountInfo> {
    mounts.iter().find(|m| m.user == user && m.port == port)
}

/// Runs on the mount helper thread after mount_smbfs succeeds.
pub fn supervise(user: &str, port: u16) {
    let mut observed = false;
    let mut missing = false;
    let mut ticks = 0;
    loop {
        let stop = STOP.swap(false, Ordering::Relaxed);
        if stop || ticks == 0 {
            match mounts() {
                Ok(entries) => match owned(&entries, user, port) {
                    Some(info) => {
                        observed = true;
                        missing = false;
                        if stop && try_unmount(info) {
                            std::process::exit(0);
                        }
                    }
                    None if observed && (stop || missing) => {
                        // Finder eject or a separate unmount command.
                        std::process::exit(0);
                    }
                    None => {
                        missing = observed;
                        if stop {
                            eprintln!("Cannot verify this mount. Server left running.");
                        }
                    }
                },
                Err(e) => {
                    if stop {
                        eprintln!("Cannot check mount table: {e}. Server left running.");
                    }
                }
            }
        }
        ticks = (ticks + 1) % 10;
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// An anonymous pipe is held only by the server. EOF survives a crash or
/// SIGKILL and cannot be confused with PID reuse. No tokens in argv.
pub fn start_guard(user: &str, port: u16) -> io::Result<std::process::Child> {
    use std::io::Write;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    let mut child = Command::new(std::env::current_exe()?)
        .arg("--mount-guard")
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let pipe = child
        .stdin
        .as_mut()
        .ok_or_else(|| io::Error::other("guard pipe missing"))?;
    writeln!(pipe, "{user} {port}")?;
    Ok(child)
}

pub fn guard() -> io::Result<()> {
    use std::io::{BufRead, Read};
    let mut input = io::stdin().lock();
    let mut header = String::new();
    (&mut input).take(64).read_line(&mut header)?;
    let Some((user, port)) = header.trim_end().split_once(' ') else {
        return Ok(());
    };
    let Ok(port) = port.parse::<u16>() else {
        return Ok(());
    };
    // Do nothing while the server is alive. Exit immediately on a clean
    // shutdown where the mount has already gone away.
    if input.read(&mut [0])? != 0 {
        return Ok(());
    }
    cleanup(user, port, mounts, try_unmount, std::thread::sleep);
    Ok(())
}

fn cleanup(
    user: &str,
    port: u16,
    mut snapshot: impl FnMut() -> io::Result<Vec<MountInfo>>,
    mut detach: impl FnMut(&MountInfo) -> bool,
    mut sleep: impl FnMut(Duration),
) {
    // A busy volume may be released once Finder observes the dead socket.
    // Never force an unmount or blindly retry a path after it was reused.
    for delay in [0, 1, 2, 4, 8, 15, 30] {
        sleep(Duration::from_secs(delay));
        let Ok(entries) = snapshot() else {
            continue;
        };
        let Some(info) = owned(&entries, user, port) else {
            return;
        };
        if detach(info) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_select_a_different_mount_after_port_reuse() {
        let user = "mounter-0123456789abcdef0123456789abcdef";
        let m = parse_source(
            &format!("//{user}@localhost:55383/docker4"),
            "/private/tmp/d4_3",
        )
        .unwrap();
        let entries = [m];
        assert!(owned(&entries, user, 55383).is_some());
        assert!(owned(&entries, user, 55384).is_none());
        assert!(owned(&entries, "mounter-other", 55383).is_none());
    }
    #[test]
    fn native_mount_snapshot() {
        mounts().unwrap();
    }

    #[test]
    fn guard_rechecks_identity_and_stops_after_port_reuse() {
        let user = "mounter-0123456789abcdef0123456789abcdef";
        let mut rounds = 0;
        let mut attempts = 0;
        cleanup(
            user,
            55383,
            || {
                rounds += 1;
                let who = if rounds <= 2 {
                    user
                } else {
                    "mounter-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                };
                Ok(vec![
                    parse_source(
                        &format!("//{who}@localhost:55383/docker4"),
                        "/private/tmp/d4_3",
                    )
                    .unwrap(),
                ])
            },
            |_| {
                attempts += 1;
                false
            },
            |_| {},
        );
        assert_eq!((rounds, attempts), (3, 2));
    }

    #[test]
    fn guard_handles_missing_or_busy_mount() {
        let user = "mounter-0123456789abcdef0123456789abcdef";
        cleanup(
            user,
            55383,
            || Ok(vec![]),
            |_| panic!("already gone"),
            |_| {},
        );
        let mut attempts = 0;
        cleanup(
            user,
            55383,
            || {
                Ok(vec![
                    parse_source(
                        &format!("//{user}@localhost:55383/docker4"),
                        "/private/tmp/d4_3",
                    )
                    .unwrap(),
                ])
            },
            |_| {
                attempts += 1;
                attempts == 3
            },
            |_| {},
        );
        assert_eq!(attempts, 3);
    }

    #[test]
    fn signal_handlers_only_request_shutdown() {
        // Install handlers only in an isolated copy of this test process.
        if std::env::var_os("_MOUNTER_SIGNAL_TEST").is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "mac_mount::tests::signal_handlers_only_request_shutdown",
                ])
                .env("_MOUNTER_SIGNAL_TEST", "1")
                .status()
                .unwrap();
            assert!(result.success());
            return;
        }
        install().unwrap();
        for signal in [libc::SIGINT, libc::SIGTERM] {
            // SAFETY: raise targets this thread with an installed handler.
            assert_eq!(unsafe { libc::raise(signal) }, 0);
            assert!(STOP.swap(false, Ordering::Relaxed));
        }
    }
}
