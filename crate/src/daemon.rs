//! Background launch. Only the mount thread can signal readiness on stdout.

use std::env;
use std::fs::OpenOptions;
use std::io::{self, Read, Seek};
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{self, Command, Stdio};
use std::time::Duration;

pub const DAEMON_MARKER_ENV: &str = "_MOUNTER_DAEMONIZED";

pub fn spawn_daemon(args: &[String]) -> ! {
    if let Err(e) = launch(args) {
        eprintln!("Could not start mounter: {e}");
        process::exit(1);
    }
    process::exit(0);
}

fn launch(args: &[String]) -> io::Result<()> {
    // Keep the startup diagnostics private, even with a shared TMPDIR.
    let path = env::temp_dir().join(crate::cli::generate_smb_user());
    let mut log = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    std::fs::remove_file(path)?;
    let (mut status, notify) = UnixStream::pair()?;
    status.set_read_timeout(Some(Duration::from_secs(45)))?;
    let mut child = Command::new(env::current_exe()?)
        .args(&args[1..])
        .env(DAEMON_MARKER_ENV, "1")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(notify)))
        .stderr(log.try_clone()?)
        .spawn()?;
    let mut buf = [0; 6];
    let result = status.read_exact(&mut buf);
    if result.is_ok() && &buf == b"READY\n" {
        println!("Mounted at {} (background pid {})", args[3], child.id());
        return Ok(());
    }

    // Also stop a stuck mount helper in the daemon's dedicated process group.
    if result.as_ref().is_err_and(|err| {
        matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        )
    }) && child.try_wait()?.is_none()
    {
        let _ = Command::new("kill")
            .args(["-TERM", "--", &format!("-{}", child.id())])
            .status();
        let _ = child.kill();
    }
    if result.is_ok() {
        let _ = child.kill();
    }
    let _ = child.wait();
    log.rewind()?;
    io::copy(&mut log.take(64 * 1024), &mut io::stderr())?;
    if let Err(e) = result
        && e.kind() != io::ErrorKind::UnexpectedEof
    {
        return Err(e);
    }

    Err(io::Error::other("daemon exited before mounting"))
}
