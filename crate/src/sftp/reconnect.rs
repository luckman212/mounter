//! Reconnecting SFTP wrapper with automatic retry.

use super::session::SftpSession;
use super::types::{DirEntry, FileAttr, SftpError, SftpResult};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak, atomic::Ordering};
use std::thread;
use std::time::Duration;

/// A server may recycle the same byte string on the next SSH connection.
pub struct RemoteHandle {
    owner: Weak<SftpSession>,
    bytes: Vec<u8>,
}

impl RemoteHandle {
    pub(crate) fn is_stale(&self) -> bool {
        self.owner.strong_count() == 0
    }
}

pub struct ReconnectingSftp {
    session: Mutex<Option<Arc<SftpSession>>>,
    recovery: OnceLock<thread::Thread>,
    ready: Condvar,
    pub(crate) change_epoch: std::sync::atomic::AtomicU64,
    pub(super) scans: super::watch::Scanner,
    #[cfg(test)]
    local_exe: Option<String>,
    host: String,
    port: u16,
    user: Option<String>,
    identity: Option<String>,
    accept_new_host_key: bool,
}

// The share root is canonical at startup. Do not follow symlinks in
// subsequent requests. SFTP v3 cannot make these checks atomic with open.
fn check_parent(s: &SftpSession, path: &str) -> SftpResult<()> {
    let parent = std::path::Path::new(path)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("/");
    if s.realpath(parent)? != parent {
        return Err(SftpError::Status(3, "noncanonical parent".into()));
    }
    Ok(())
}

pub(super) fn check_file(s: &SftpSession, path: &str, create: bool) -> SftpResult<()> {
    check_parent(s, path)?;
    match s.lstat(path) {
        Ok(a) if matches!(a.perm & 0o170000, 0o100000 | 0o040000) => Ok(()),
        Ok(_) => Err(SftpError::Status(3, "unsupported file type".into())),
        Err(SftpError::Status(2, _)) if create => Ok(()),
        Err(e) => Err(e),
    }
}

impl ReconnectingSftp {
    #[cfg(test)]
    pub fn dummy() -> Self {
        ReconnectingSftp {
            recovery: Default::default(),
            ready: Default::default(),
            change_epoch: Default::default(),
            scans: Default::default(),
            #[cfg(test)]
            local_exe: None,
            session: Mutex::new(Some(Arc::new(SftpSession::dummy()))),
            host: "test".into(),
            port: 22,
            user: None,
            identity: None,
            accept_new_host_key: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn local_server(exe: &str) -> Self {
        let mut client = Self::dummy();
        client.local_exe = Some(exe.to_owned());
        client.session = Mutex::new(Some(Arc::new(
            SftpSession::start(std::process::Command::new(exe)).unwrap(),
        )));
        client
    }

    pub fn connect(
        host: &str,
        port: u16,
        user: Option<&str>,
        identity: Option<&str>,
        accept_new_host_key: bool,
    ) -> SftpResult<Self> {
        let session = SftpSession::connect(host, port, user, identity, accept_new_host_key)?;
        Ok(ReconnectingSftp {
            recovery: Default::default(),
            ready: Default::default(),
            change_epoch: Default::default(),
            scans: Default::default(),
            #[cfg(test)]
            local_exe: None,
            session: Mutex::new(Some(Arc::new(session))),
            host: host.to_string(),
            port,
            user: user.map(|s| s.to_string()),
            identity: identity.map(|s| s.to_string()),
            accept_new_host_key,
        })
    }

    pub(super) fn scanner_command(&self) -> SftpResult<std::process::Command> {
        #[cfg(test)]
        if let Some(exe) = &self.local_exe {
            return Ok(std::process::Command::new(exe));
        }
        let mut cmd = std::process::Command::new("ssh");
        cmd.arg("-oClearAllForwardings=yes");
        cmd.args(super::session::build_ssh_args(
            &self.host,
            self.port,
            self.user.as_deref(),
            self.identity.as_deref(),
            self.accept_new_host_key,
        )?);
        Ok(cmd)
    }

    /// Start after initial SSH validation. No network I/O is performed under
    /// the session lock during reconnects. Weak ownership lets idle mounts exit.
    pub fn start_recovery(self: &Arc<Self>) -> std::io::Result<()> {
        let weak = Arc::downgrade(self);
        let worker = thread::Builder::new()
            .name("sftp-recovery".into())
            .spawn(move || {
                let mut delay = Duration::from_secs(1);
                loop {
                    let Some(client) = weak.upgrade() else {
                        break;
                    };
                    let wait = match client.recover() {
                        Ok(()) => {
                            delay = Duration::from_secs(1);
                            delay
                        }
                        Err(err) => {
                            log::warn!("SSH unavailable: {err}. Retrying in {}s", delay.as_secs());
                            let wait = delay;
                            delay = (delay * 2).min(Duration::from_secs(8));
                            wait
                        }
                    };
                    drop(client);
                    thread::park_timeout(wait);
                }
            })?;
        self.recovery
            .set(worker.thread().clone())
            .map_err(|_| std::io::Error::other("recovery already started"))
    }

    fn recover(&self) -> SftpResult<()> {
        {
            let Ok(mut current) = self.session.try_lock() else {
                return Ok(());
            };
            if let Some(session) = current.as_ref() {
                if !session.exited() {
                    return Ok(());
                }
                *current = None;
                self.change_epoch.fetch_add(1, Ordering::Relaxed);
            }
        }
        log::info!("Reconnecting to {}", self.host);
        let replacement = self.connect_again()?;
        let mut current = self.session.lock().map_err(|_| SftpError::Disconnected)?;
        *current = Some(Arc::new(replacement));
        self.change_epoch.fetch_add(1, Ordering::Relaxed);
        self.ready.notify_all();
        log::info!("SFTP connection restored");
        Ok(())
    }

    fn connect_again(&self) -> SftpResult<SftpSession> {
        #[cfg(test)]
        if let Some(exe) = &self.local_exe {
            return SftpSession::start(std::process::Command::new(exe));
        }
        SftpSession::connect(
            &self.host,
            self.port,
            self.user.as_deref(),
            self.identity.as_deref(),
            self.accept_new_host_key,
        )
    }

    fn disconnected(&self, current: &mut Option<Arc<SftpSession>>) {
        *current = None;
        self.change_epoch.fetch_add(1, Ordering::Relaxed);
        if let Some(worker) = self.recovery.get() {
            worker.unpark();
        }
    }

    fn run<T>(
        &self,
        retry: bool,
        op: impl Fn(&Arc<SftpSession>) -> SftpResult<T>,
    ) -> SftpResult<T> {
        let mut guard = self.session.lock().map_err(|_| SftpError::Disconnected)?;
        let mut retry = retry;
        loop {
            // Once offline, fail subsequent Finder requests immediately.
            // Never queue an SSH handshake per file in a directory.
            if guard.is_none() && self.recovery.get().is_none() {
                *guard = Some(Arc::new(self.connect_again()?));
            }
            let session = guard.as_ref().ok_or(SftpError::Disconnected)?;
            let result = op(session);
            if matches!(
                result,
                Err(SftpError::Disconnected | SftpError::Protocol(_) | SftpError::Io(_))
            ) {
                self.disconnected(&mut guard);
                if retry {
                    retry = false;
                    if self.recovery.get().is_some() {
                        (guard, _) = self
                            .ready
                            .wait_timeout_while(guard, Duration::from_millis(750), |g| g.is_none())
                            .map_err(|_| SftpError::Disconnected)?;
                    }
                    continue;
                }
            }
            return result;
        }
    }

    pub fn realpath(&self, path: &str) -> SftpResult<String> {
        self.run(true, |s| s.realpath(path))
    }
    pub fn lstat(&self, path: &str) -> SftpResult<FileAttr> {
        self.run(true, |s| {
            check_parent(s, path)?;
            s.lstat(path)
        })
    }
    pub fn set_times(&self, path: &str, atime: u32, mtime: u32) -> SftpResult<()> {
        self.run(false, |s| {
            check_file(s, path, false)?;
            s.set_times(path, atime, mtime)
        })
    }
    pub fn set_size(&self, path: &str, size: u64) -> SftpResult<()> {
        self.run(false, |s| {
            check_file(s, path, false)?;
            s.set_size(path, size)
        })
    }
    pub fn readdir(&self, path: &str) -> SftpResult<Vec<DirEntry>> {
        self.run(true, |s| {
            check_file(s, path, false)?;
            s.readdir(path)
        })
    }
    pub fn open(&self, path: &str, flags: u32, mode: u32) -> SftpResult<RemoteHandle> {
        self.run(flags == super::SSH_FXF_READ, |s| {
            check_file(s, path, flags & super::SSH_FXF_CREAT != 0)?;
            Ok(RemoteHandle {
                owner: Arc::downgrade(s),
                bytes: s.open(path, flags, mode)?,
            })
        })
    }

    fn with_handle<T>(
        &self,
        h: &RemoteHandle,
        op: impl FnOnce(&SftpSession, &[u8]) -> SftpResult<T>,
    ) -> SftpResult<T> {
        let mut guard = self.session.lock().map_err(|_| SftpError::Disconnected)?;
        let Some(s) = guard
            .as_ref()
            .filter(|s| std::ptr::eq(Arc::as_ptr(s), h.owner.as_ptr()))
        else {
            return Err(SftpError::Disconnected);
        };
        let result = op(s, &h.bytes);
        if matches!(
            result,
            Err(SftpError::Disconnected | SftpError::Protocol(_) | SftpError::Io(_))
        ) {
            self.disconnected(&mut guard);
        }
        result
    }
    pub fn fsync(&self, h: &RemoteHandle) -> SftpResult<()> {
        self.with_handle(h, SftpSession::fsync)
    }
    pub fn close(&self, h: &RemoteHandle) -> SftpResult<()> {
        self.with_handle(h, SftpSession::close)
    }
    pub fn read(&self, h: &RemoteHandle, offset: u64, len: u32) -> SftpResult<Vec<u8>> {
        self.with_handle(h, |s, b| s.read(b, offset, len))
    }
    pub fn write(&self, h: &RemoteHandle, offset: u64, data: &[u8]) -> SftpResult<()> {
        self.with_handle(h, |s, b| s.write(b, offset, data))
    }

    pub fn mkdir(&self, path: &str, mode: u32) -> SftpResult<()> {
        self.run(false, |s| {
            check_parent(s, path)?;
            s.mkdir(path, mode)
        })
    }

    pub fn rmdir(&self, path: &str) -> SftpResult<()> {
        self.run(false, |s| {
            check_parent(s, path)?;
            s.rmdir(path)
        })
    }

    pub fn remove(&self, path: &str) -> SftpResult<()> {
        self.run(false, |s| {
            check_parent(s, path)?;
            s.remove(path)
        })
    }

    pub fn rename(&self, from: &str, to: &str) -> SftpResult<()> {
        self.run(false, |s| {
            check_parent(s, from)?;
            check_parent(s, to)?;
            s.rename(from, to)
        })
    }
}

#[test]
fn stale_handles_never_touch_the_replacement_session() {
    let client = ReconnectingSftp::dummy();
    let old = RemoteHandle {
        owner: Arc::downgrade(client.session.lock().unwrap().as_ref().unwrap()),
        bytes: vec![0; 4],
    };
    *client.session.lock().unwrap() = Some(Arc::new(SftpSession::dummy()));
    assert!(client.write(&old, 0, b"x").is_err());
    assert!(client.read(&old, 0, 1).is_err());
    assert!(client.close(&old).is_err());
    assert_eq!(
        client
            .session
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .next_id
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

#[cfg(test)]
impl ReconnectingSftp {
    pub(crate) fn hold_for_test(
        &self,
        entered: std::sync::mpsc::Sender<()>,
        done: std::sync::mpsc::Receiver<()>,
    ) {
        let _guard = self.session.lock().unwrap();
        entered.send(()).unwrap();
        let _ = done.recv_timeout(std::time::Duration::from_secs(5));
    }
}

#[test]
#[ignore = "requires a local OpenSSH sftp-server executable"]
fn local_openssh_recovers_after_idle_child_exit() {
    let exe = [
        "/usr/libexec/sftp-server",
        "/usr/lib/openssh/sftp-server",
        "/usr/libexec/openssh/sftp-server",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).is_file())
    .unwrap();
    let client = Arc::new(ReconnectingSftp::local_server(exe));
    let root = client.realpath(".").unwrap();
    client.start_recovery().unwrap();
    for _ in 0..3 {
        let before = client.change_epoch.load(Ordering::Relaxed);
        {
            let guard = client.session.lock().unwrap();
            let mut child = guard.as_ref().unwrap()._child.lock().unwrap();
            child.as_mut().unwrap().kill().unwrap();
            child.as_mut().unwrap().wait().unwrap();
        }
        let start = std::time::Instant::now();
        while client.change_epoch.load(Ordering::Relaxed) < before + 2 {
            assert!(start.elapsed() < Duration::from_secs(5));
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(client.realpath(".").unwrap(), root);
    }
}

#[test]
fn offline_requests_do_not_start_per_file_reconnects() {
    let mut backend = ReconnectingSftp::dummy();
    backend.local_exe = Some("/nonexistent/mounter-sftp-test".into());
    let client = Arc::new(backend);
    *client.session.lock().unwrap() = None;
    client.start_recovery().unwrap();
    let start = std::time::Instant::now();
    for _ in 0..1000 {
        assert!(matches!(
            client.lstat("/test"),
            Err(SftpError::Disconnected)
        ));
    }
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn uncertain_mutation_is_never_replayed() {
    let client = ReconnectingSftp::dummy();
    let calls = std::cell::Cell::new(0);
    let result: SftpResult<()> = client.run(false, |_| {
        calls.set(calls.get() + 1);
        Err(SftpError::Disconnected)
    });
    assert!(result.is_err());
    assert_eq!(calls.get(), 1);
    assert!(client.session.lock().unwrap().is_none());
}
