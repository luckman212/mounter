//! One lazy, independent SFTP transport per mount. Never acquire the data
//! connection's lock here, even during SSH startup or network failure.
use super::{
    FileAttr, ReconnectingSftp, SftpError, SftpResult, SftpSession, reconnect::check_file,
};
use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
};
use std::time::{Duration, Instant};

pub(crate) const MAX_ENTRIES: usize = 16384;
const MAX_DIRS: usize = 64;
const TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) type Snapshot = BTreeMap<String, FileAttr>;

#[derive(Default)]
pub(super) struct Scanner(Mutex<Option<SyncSender<Job>>>);

struct Job {
    path: String,
    recursive: bool,
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
    reply: SyncSender<SftpResult<Snapshot>>,
}

pub(crate) struct Scan {
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
    result: Receiver<SftpResult<Snapshot>>,
}

impl Drop for Scan {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }
}

impl Scan {
    #[cfg(test)]
    pub(crate) fn completed(value: SftpResult<Snapshot>) -> Self {
        let (tx, result) = mpsc::sync_channel(1);
        tx.send(value).unwrap();
        Self {
            cancelled: Default::default(),
            deadline: Instant::now(),
            result,
        }
    }

    pub(crate) fn result(&self) -> Option<SftpResult<Snapshot>> {
        match self.result.try_recv() {
            Ok(r) => Some(r),
            Err(mpsc::TryRecvError::Empty) if Instant::now() < self.deadline => None,
            Err(_) => Some(Err(SftpError::Disconnected)),
        }
    }
}

impl ReconnectingSftp {
    pub(crate) fn scan(&self, path: &str, recursive: bool) -> SftpResult<Scan> {
        let mut tx = self.scans.0.lock().map_err(|_| SftpError::Disconnected)?;
        if tx.is_none() {
            let (send, recv) = mpsc::sync_channel::<Job>(16);
            let cmd = self.scanner_command()?;
            std::thread::Builder::new()
                .name("directory-watch".into())
                .spawn(move || worker(cmd, recv))?;
            *tx = Some(send);
        }
        let (reply, result) = mpsc::sync_channel(1);
        let scan = Scan {
            cancelled: Arc::new(AtomicBool::new(false)),
            deadline: Instant::now() + TIMEOUT,
            result,
        };
        let job = Job {
            path: path.to_owned(),
            recursive,
            cancelled: scan.cancelled.clone(),
            deadline: scan.deadline,
            reply,
        };
        match tx.as_ref().unwrap().try_send(job) {
            Ok(()) => Ok(scan),
            Err(mpsc::TrySendError::Disconnected(_)) => {
                *tx = None;
                Err(SftpError::Disconnected)
            }
            Err(mpsc::TrySendError::Full(_)) => {
                Err(SftpError::Status(8, "watch queue full".into()))
            }
        }
    }
}

fn worker(cmd: std::process::Command, recv: Receiver<Job>) {
    let mut connection = None;
    let mut retry_after = Instant::now();
    loop {
        let job = match recv.recv_timeout(Duration::from_secs(15)) {
            Ok(job) => job,
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                connection = None;
                continue;
            }
        };
        if job.check().is_err() {
            continue;
        }
        if connection.is_none() && Instant::now() >= retry_after {
            let mut child = std::process::Command::new(cmd.get_program());
            child.args(cmd.get_args());
            match SftpSession::start_with_timeout(child, 10) {
                Ok(s) => connection = Some(s),
                Err(e) => {
                    retry_after = Instant::now() + Duration::from_secs(5);
                    let _ = job.reply.send(Err(e));
                    continue;
                }
            }
        }
        let result = connection
            .as_ref()
            .ok_or(SftpError::Disconnected)
            .and_then(|s| job.run(s));
        if matches!(
            result,
            Err(SftpError::Disconnected | SftpError::Io(_) | SftpError::Protocol(_))
        ) {
            connection = None;
            retry_after = Instant::now() + Duration::from_secs(5);
        }
        let _ = job.reply.send(result);
    }
}

impl Job {
    fn check(&self) -> SftpResult<()> {
        if Instant::now() >= self.deadline {
            // Match Scan::result when the worker observes the deadline first.
            return Err(SftpError::Disconnected);
        }
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(SftpError::Status(4, "directory scan stopped".into()));
        }
        Ok(())
    }

    fn run(&self, s: &SftpSession) -> SftpResult<Snapshot> {
        let mut files = Snapshot::new();
        let mut dirs = vec![(self.path.clone(), String::new())];
        let mut count = 1;
        let mut bytes = 0;
        while let Some((path, prefix)) = dirs.pop() {
            self.check()?;
            check_file(s, &path, false)?;
            self.check()?;
            let entries = s.readdir_checked(&path, || self.check(), MAX_ENTRIES - files.len())?;
            for entry in entries {
                let name = format!("{prefix}{}", entry.name);
                bytes += name.len();
                if bytes > 2 * 1024 * 1024 || name.len() > 4096 {
                    return Err(SftpError::Status(8, "watch exceeds path budget".into()));
                }
                if self.recursive && entry.attrs.perm & 0o170000 == 0o040000 {
                    count += 1;
                    if count > MAX_DIRS {
                        return Err(SftpError::Status(8, "watch exceeds directory limit".into()));
                    }
                    dirs.push((
                        format!("{}/{}", path.trim_end_matches('/'), entry.name),
                        format!("{name}\\"),
                    ));
                }
                files.insert(name, entry.attrs);
            }
        }
        Ok(files)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stalled_watch_cannot_block_cancellation_or_foreground_requests() {
        let s = ReconnectingSftp::dummy();
        // Simulate an SSH scanner that accepts work but never responds.
        let (tx, rx) = mpsc::sync_channel(1);
        *s.scans.0.lock().unwrap() = Some(tx);
        let mut scan = s.scan("/watched", false).unwrap();
        assert!(scan.result().is_none());
        assert!(s.scan("/other", false).is_err());
        let job = rx.try_recv().unwrap();
        assert!(job.check().is_ok());
        scan.deadline = Instant::now();
        assert!(matches!(scan.result(), Some(Err(SftpError::Disconnected))));
        drop(scan);
        assert!(job.check().is_err());
        assert!(job.reply.send(Ok(Snapshot::new())).is_err());
    }
}
