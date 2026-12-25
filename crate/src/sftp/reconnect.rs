//! Reconnecting SFTP wrapper with automatic retry.

use super::session::SftpSession;
use super::types::{DirEntry, FileAttr, SftpError, SftpResult};
use std::sync::{Arc, Mutex, Weak};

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

    // Serialize session replacement with requests. Only repeat operations
    // that are safe when the previous reply was lost.
    fn run<T>(
        &self,
        retry: bool,
        op: impl Fn(&Arc<SftpSession>) -> SftpResult<T>,
    ) -> SftpResult<T> {
        let mut guard = self.session.lock().map_err(|_| SftpError::Disconnected)?;
        let mut retry = retry;
        loop {
            if guard.is_none() {
                log::info!("Reconnecting to {}", self.host);
                *guard = Some(Arc::new(SftpSession::connect(
                    &self.host,
                    self.port,
                    self.user.as_deref(),
                    self.identity.as_deref(),
                    self.accept_new_host_key,
                )?));
            }
            let result = op(guard.as_ref().unwrap());
            if matches!(
                result,
                Err(SftpError::Disconnected | SftpError::Protocol(_) | SftpError::Io(_))
            ) {
                *guard = None;
                if retry {
                    retry = false;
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
            *guard = None;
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
