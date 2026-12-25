//! Mount/unmount CLI helpers.

use std::io::Read;
use std::process::Command;

fn is_macos() -> bool {
    cfg!(target_os = "macos")
}

pub(crate) fn generate_smb_user() -> String {
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .unwrap_or_else(|e| {
            eprintln!("Cannot generate SMB user: {e}");
            std::process::exit(1);
        });

    let mut token = String::with_capacity(40);
    token.push_str("mounter-");
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(token, "{b:02x}");
    }
    token
}

pub(crate) fn mount_cmd_hint(port: u16, name: &str, smb_user: &str) -> String {
    if is_macos() {
        format!("mount_smbfs //{smb_user}:@localhost:{port}/{name} <mountpoint>")
    } else {
        format!("gio mount smb://{smb_user}@127.0.0.1:{port}/{name}")
    }
}

/// Spawn the mount command in the background (non-blocking).
/// The mount will complete once the SMB server starts accepting connections.
pub fn spawn_mount(port: u16, name: &str, mount_point: &str, smb_user: &str, daemon: bool) {
    if is_macos()
        && let Err(e) = std::fs::create_dir_all(mount_point)
    {
        eprintln!("Cannot create mount directory: {e}");
        std::process::exit(1);
    }

    let mp = mount_point.to_string();
    let name = name.to_string();
    let smb_user = smb_user.to_string();
    std::thread::spawn(move || {
        let ok = if is_macos() {
            Command::new("mount_smbfs")
                .args([&format!("//{smb_user}:@localhost:{port}/{name}"), &mp])
                .stdout(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else {
            // Linux: gio mount (userspace SMB, no root needed)
            Command::new("gio")
                .args([
                    "mount",
                    &format!("smb://{smb_user}@127.0.0.1:{port}/{name}"),
                ])
                .stdout(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };

        if ok {
            if daemon {
                log::set_max_level(log::LevelFilter::Off);
                println!("READY");
            } else {
                eprintln!("Mounted at {mp}");
            }
            #[cfg(target_os = "macos")]
            crate::mac_mount::supervise(&smb_user, port);
        } else {
            eprintln!("Mount failed for {mp}");
            std::process::exit(1);
        }
    });
}

// ── Subcommands ─────────────────────────────────────────────────────

/// An active mounter mount parsed from `mount` output.
pub(crate) struct MountInfo {
    #[cfg(target_os = "macos")]
    pub(crate) user: String,
    share: String,        // e.g. "myserver"
    pub(crate) port: u16, // localhost port
    path: String,         // mount point, e.g. /Users/x/mnt/myserver
}

/// Match only shares mounted with this application's generated username.
#[cfg(any(test, not(target_os = "macos")))]
fn parse_mount(line: &str) -> Option<MountInfo> {
    let (source, rest) = line.split_once(" on ")?;
    let (path, options) = rest.rsplit_once(" (")?;
    if !path.starts_with('/') || !options.starts_with("smbfs,") {
        return None;
    }
    parse_source(source, path)
}

pub(crate) fn parse_source(source: &str, path: &str) -> Option<MountInfo> {
    if !path.starts_with('/') {
        return None;
    }
    let (user, remote) = source.strip_prefix("//")?.split_once('@')?;
    let token = user.trim_end_matches(':').strip_prefix("mounter-")?;
    if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let (host, volume) = remote.split_once('/')?;
    let (host, port) = host.rsplit_once(':')?;
    let port = port.parse().ok()?;
    if !matches!(host, "localhost" | "127.0.0.1") || port == 0 || volume.is_empty() {
        return None;
    }
    Some(MountInfo {
        #[cfg(target_os = "macos")]
        user: user.trim_end_matches(':').to_owned(),
        share: volume.to_owned(),
        port,
        path: path.to_owned(),
    })
}

#[cfg(target_os = "macos")]
fn find_smb_mounts() -> Vec<MountInfo> {
    crate::mac_mount::mounts().unwrap_or_else(|e| {
        eprintln!("Cannot read mount table: {e}");
        Vec::new()
    })
}

#[cfg(not(target_os = "macos"))]
fn find_smb_mounts() -> Vec<MountInfo> {
    let Ok(output) = Command::new("mount").output() else {
        return vec![];
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(parse_mount)
        .collect()
}

// Auto-mounted servers monitor their own volume and exit after detach.
// Never signal a process by port: it may have been reused after a crash.

fn run_unmount(cmd: &mut Command) -> bool {
    use std::os::unix::process::CommandExt;
    use std::time::{Duration, Instant};
    let Ok(mut child) = cmd.process_group(0).spawn() else {
        return false;
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if start.elapsed() < Duration::from_secs(12) => {
                std::thread::sleep(Duration::from_millis(100))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

pub(crate) fn try_unmount(info: &MountInfo) -> bool {
    eprintln!("Unmounting {} ({})", info.share, info.path);

    let umount = if is_macos() { "/sbin/umount" } else { "umount" };
    if run_unmount(Command::new(umount).arg(&info.path)) {
        eprintln!("  unmounted");
        return true;
    }

    #[cfg(target_os = "macos")]
    {
        // Confirm that the same volume is still there before the fallback.
        let Ok(current) = crate::mac_mount::mounts() else {
            return false;
        };
        if !current
            .iter()
            .any(|m| m.user == info.user && m.port == info.port && m.path == info.path)
        {
            return true;
        }
        if run_unmount(Command::new("/usr/sbin/diskutil").args(["unmount", &info.path])) {
            eprintln!("  unmounted (diskutil)");
            return true;
        }
    }

    eprintln!(
        "  could not unmount {}. Close open files and try again. Server left running.",
        info.path
    );
    false
}

pub fn cmd_unmount(target: &str) -> i32 {
    let mounts = find_smb_mounts();
    if mounts.is_empty() {
        eprintln!("No active mounter mounts found.");
        return 1;
    }

    if target == "all" {
        let mut failures = 0;
        for m in &mounts {
            if !try_unmount(m) {
                failures += 1;
            }
        }
        return if failures > 0 { 1 } else { 0 };
    }

    // Match by share name or mount path
    let matched: Vec<&MountInfo> = mounts
        .iter()
        .filter(|m| {
            m.share == target || m.path == target || m.path.ends_with(&format!("/{target}"))
        })
        .collect();

    if matched.is_empty() {
        eprintln!("No mount matching '{target}'. Active mounts:");
        for m in &mounts {
            eprintln!("  {} → {}", m.share, m.path);
        }
        return 1;
    }

    if matched.len() > 1 {
        eprintln!("Ambiguous mount name. Use an absolute mount path.");
        return 1;
    }
    let mut failures = 0;
    for m in matched {
        if !try_unmount(m) {
            failures += 1;
        }
    }
    if failures > 0 { 1 } else { 0 }
}

pub fn cmd_list() {
    let mounts = find_smb_mounts();
    if mounts.is_empty() {
        println!("No active mounter mounts.");
        return;
    }
    for m in &mounts {
        println!("{:<20} {} (port {})", m.share, m.path, m.port);
    }
}

pub fn parse_remote(spec: &str) -> (Option<String>, String, String) {
    let (target, path) = spec.split_once(':').unwrap_or((spec, ""));
    let (user, host) = target
        .split_once('@')
        .map_or((None, target), |(u, h)| (Some(u.to_owned()), h));
    (user, host.to_owned(), path.to_owned())
}

#[test]
fn mount_selection_requires_a_generated_user_and_preserves_spaces() {
    let line = "//mounter-0123456789abcdef0123456789abcdef@localhost:3456/files on /Users/me/My Files (smbfs, nodev, mounted by me)";
    assert_eq!(parse_mount(line).unwrap().path, "/Users/me/My Files");
    assert!(parse_mount(&line.replace("localhost", "files")).is_none());
    assert!(parse_mount(&line.replace("mounter-", "")).is_none());
}

#[test]
fn remote_path_preserves_at_sign() {
    assert_eq!(
        parse_remote("host:/a@b:c"),
        (None, "host".into(), "/a@b:c".into())
    );
}
