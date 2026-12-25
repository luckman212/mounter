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
        } else {
            eprintln!("Mount failed for {mp}");
            std::process::exit(1);
        }
    });
}

// ── Subcommands ─────────────────────────────────────────────────────

/// An active mounter mount parsed from `mount` output.
struct MountInfo {
    share: String, // e.g. "myserver"
    port: u16,     // localhost port
    path: String,  // mount point, e.g. /Users/x/mnt/myserver
}

/// Match only shares mounted with this application's generated username.
fn parse_mount(line: &str) -> Option<MountInfo> {
    let (source, rest) = line.strip_prefix("//")?.split_once(" on ")?;
    let (path, options) = rest.rsplit_once(" (")?;
    if !path.starts_with('/') || !options.starts_with("smbfs,") {
        return None;
    }
    let (user, remote) = source.split_once('@')?;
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
        share: volume.to_owned(),
        port,
        path: path.to_owned(),
    })
}

fn find_smb_mounts() -> Vec<MountInfo> {
    let Ok(output) = Command::new("mount").output() else {
        return vec![];
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(parse_mount)
        .collect()
}

/// Kill the mounter process listening on the given port.
fn kill_server(port: u16) -> bool {
    let output = match Command::new("lsof")
        .args([
            "-nP",
            "-t",
            "-a",
            "-sTCP:LISTEN",
            &format!("-iTCP@127.0.0.1:{port}"),
        ])
        .output()
    {
        Ok(o) => o,
        Err(_) => return false,
    };
    let pids = String::from_utf8_lossy(&output.stdout);
    let mut killed = false;
    for pid_str in pids.split_whitespace() {
        if let Ok(pid) = pid_str.parse::<u32>() {
            // Verify it's actually mounter before killing
            if let Ok(ps) = Command::new("ps")
                .args(["-p", &pid.to_string(), "-o", "comm="])
                .output()
            {
                let comm = String::from_utf8_lossy(&ps.stdout);
                if pid > 1
                    && std::path::Path::new(comm.trim())
                        .file_name()
                        .is_some_and(|n| n == "mounter")
                    && Command::new("kill")
                        .arg(pid.to_string())
                        .status()
                        .is_ok_and(|s| s.success())
                {
                    eprintln!("  killed server pid {pid}");
                    killed = true;
                }
            }
        }
    }
    killed
}

/// Leave the server running if the OS cannot unmount cleanly.
fn unmount_one(info: &MountInfo) -> bool {
    eprintln!("Unmounting {} ({})", info.share, info.path);

    // Strategy 1: normal umount
    if Command::new("umount")
        .arg(&info.path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        eprintln!("  unmounted");
        if !kill_server(info.port) {
            eprintln!("  Could not confirm server shutdown on port {}", info.port);
            return false;
        }
        return true;
    }

    // Strategy 2: platform-specific
    if is_macos()
        && Command::new("diskutil")
            .args(["unmount", &info.path])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    {
        eprintln!("  unmounted (diskutil)");
        if !kill_server(info.port) {
            eprintln!("  Could not confirm server shutdown on port {}", info.port);
            return false;
        }
        return true;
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
            if !unmount_one(m) {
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
        if !unmount_one(m) {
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
