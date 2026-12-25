//! SMB2 one-shot directory notifications. Only the connection thread mutates
//! session state and writes replies. Background scans return immutable data.
use super::SmbSession;
use crate::sftp::{
    FileAttr, SftpError,
    watch::{MAX_ENTRIES, Scan, Snapshot},
};
use crate::smb2::*;
use std::time::{Duration, Instant};

const CHANGE_SIZE: u32 = 0x08;
const CHANGE_LAST_WRITE: u32 = 0x10;
const SUPPORTED_FILTER: u32 = 0x17f;
const FINDER_FILTER: u32 = 0x147;

// Finder watches names, attributes, creation and security, but omits size
// and last-write. Without a completion it may never re-query a changed file.
// Limit this compatibility behavior to the observed local macOS watch.
fn effective_filter(requested: u32, recursive: bool, macos: bool) -> u32 {
    // Finder also requests stream changes (0xd47). Compare only bits
    // that the SFTP snapshot can represent, just as we do for delivery.
    let supported = requested & SUPPORTED_FILTER;
    if macos && !recursive && supported == FINDER_FILTER {
        supported | CHANGE_SIZE | CHANGE_LAST_WRITE
    } else {
        supported
    }
}

const POLL: Duration = Duration::from_secs(2);
const MAX_WATCHES: usize = 64;
const MAX_GROUPS: usize = 16;
const ERROR_BODY: &[u8] = &[9, 0, 0, 0, 0, 0, 0, 0, 0];

#[derive(Default)]
pub(super) struct Notifications {
    next: u64,
    groups: Vec<Group>,
    ready: Vec<Vec<u8>>,
    // A client normally rearms immediately after a one-shot completion.
    recent: std::collections::VecDeque<(String, bool, Instant, Snapshot)>,
}

struct Group {
    path: String,
    recursive: bool,
    due: Instant,
    failures: u8,
    scan: Option<Scan>,
    previous: Option<Snapshot>,
    requests: Vec<Watch>,
}

struct Watch {
    header: Smb2Header,
    id: u64,
    fid: u64,
    filter: u32,
    limit: usize,
}

impl Watch {
    fn frame(&self, status: u32, body: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        self.header.write_response(status, body, &mut frame);
        // The async header reuses the process/tree ID slots for AsyncId.
        frame[20..24].copy_from_slice(
            &(SMB2_FLAGS_SERVER_TO_REDIR | SMB2_FLAGS_ASYNC_COMMAND).to_le_bytes(),
        );
        frame[36..44].copy_from_slice(&self.id.to_le_bytes());
        if status != STATUS_PENDING {
            frame[18..20].fill(0);
        }
        frame
    }

    fn changes(&self, events: &[Event<'_>]) -> Option<Vec<u8>> {
        let mut body = vec![9, 0, 72, 0, 0, 0, 0, 0];
        let mut last = None;
        for event in events.iter().filter(|e| e.mask & self.filter != 0) {
            let name = to_utf16le(event.name);
            let start = body.len().next_multiple_of(4);
            if start + 12 + name.len() > 8 + self.limit {
                return Some(self.frame(STATUS_NOTIFY_ENUM_DIR, ERROR_BODY));
            }
            if let Some(prev) = last {
                body[prev..prev + 4].copy_from_slice(&((start - prev) as u32).to_le_bytes());
            }
            last = Some(start);
            body.resize(start, 0);
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&event.action.to_le_bytes());
            body.extend_from_slice(&(name.len() as u32).to_le_bytes());
            body.extend_from_slice(&name);
        }
        last?;
        let len = (body.len() - 8) as u32;
        body[4..8].copy_from_slice(&len.to_le_bytes());
        Some(self.frame(STATUS_SUCCESS, &body))
    }
}

struct Event<'a> {
    name: &'a str,
    action: u32,
    mask: u32,
}

fn names(a: &FileAttr) -> u32 {
    if a.perm & 0o170000 == 0o040000 { 2 } else { 1 }
}

fn diff<'a>(old: &'a Snapshot, new: &'a Snapshot) -> Vec<Event<'a>> {
    let mut events = Vec::new();
    // SFTP v3 has no reliable inode ID. Represent a rename as remove + add.
    for (name, a) in old {
        if new.get(name).is_none_or(|b| names(a) != names(b)) {
            events.push(Event {
                name,
                action: 2,
                mask: names(a),
            });
        }
    }
    for (name, b) in new {
        let Some(a) = old.get(name).filter(|a| names(a) == names(b)) else {
            events.push(Event {
                name,
                action: 1,
                mask: names(b) | 0x40,
            });
            continue;
        };
        let mut mask = 0;
        if a.size != b.size {
            log::debug!("watch size name={name:?} {} -> {}", a.size, b.size);
            mask |= CHANGE_SIZE | CHANGE_LAST_WRITE;
        }
        if a.mtime != b.mtime {
            mask |= CHANGE_LAST_WRITE;
        }
        if a.atime != b.atime {
            mask |= 32;
        }
        if a.perm != b.perm {
            mask |= 4 | 256;
        }
        if a.uid != b.uid || a.gid != b.gid {
            mask |= 256;
        }
        if mask != 0 {
            events.push(Event {
                name,
                action: 3,
                mask,
            });
        }
    }
    events
}

impl Notifications {
    fn finish(&mut self, matching: impl Fn(&Watch) -> bool, status: u32) {
        for group in &mut self.groups {
            group.requests.retain(|w| {
                if !matching(w) {
                    return true;
                }
                self.ready.push(w.frame(status, ERROR_BODY));
                false
            });
        }
        self.groups.retain(|g| !g.requests.is_empty());
    }

    pub(super) fn close(&mut self, fid: Option<u64>) {
        // Closing a transient file (or reopening the watched directory)
        // must not lose changes between one-shot requests.
        if fid.is_none() {
            self.recent.clear();
        }
        self.finish(|w| fid.is_none_or(|f| w.fid == f), STATUS_NOTIFY_CLEANUP);
    }

    pub(super) fn renamed(&mut self, old: &str, new: &str) {
        self.recent.clear();
        for g in &mut self.groups {
            if let Ok(suffix) = std::path::Path::new(&g.path).strip_prefix(old) {
                let dest = if suffix.as_os_str().is_empty() {
                    new.to_owned()
                } else {
                    format!("{new}/{}", suffix.display())
                };
                g.path = dest;
                g.scan = None;
                g.due = Instant::now();
            }
        }
    }

    pub(super) fn cancel(&mut self, h: &Smb2Header, msg: &[u8]) {
        if msg.len() < 68 || read_u16_le(msg, 64) != 4 {
            return;
        }
        self.finish(
            |w| {
                if h.flags & SMB2_FLAGS_ASYNC_COMMAND != 0 {
                    w.id == read_u64_le(msg, 32)
                } else {
                    w.header.message_id == h.message_id
                }
            },
            STATUS_CANCELLED,
        );
    }
}

impl SmbSession {
    pub(super) fn notify(&mut self, h: &Smb2Header, body: &[u8]) -> Result<Vec<u8>, u32> {
        if !self.notify_enabled {
            return Err(STATUS_NOT_SUPPORTED);
        }
        if body.len() < 32
            || read_u16_le(body, 0) != 32
            || read_u32_le(body, 4) > MAX_SMB_IO
            || read_u16_le(body, 2) & !1 != 0
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let fid = self.resolve_fid(read_u64_le(body, 8));
        let handle = self.handles.get(&fid).ok_or(STATUS_FILE_CLOSED)?;
        if self.resolve_fid(read_u64_le(body, 16)) != fid || h.tree_id != self.tree_id {
            return Err(STATUS_FILE_CLOSED);
        }
        if !handle.is_dir || handle.is_pipe {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if !handle.can_list {
            return Err(STATUS_ACCESS_DENIED);
        }
        let recursive = read_u16_le(body, 2) == 1;
        let state = &mut self.notifications;
        if state
            .groups
            .iter()
            .flat_map(|g| &g.requests)
            .any(|w| w.header.message_id == h.message_id)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if state.groups.iter().map(|g| g.requests.len()).sum::<usize>() >= MAX_WATCHES {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let index = match state
            .groups
            .iter()
            .position(|g| g.path == handle.path && g.recursive == recursive)
        {
            Some(i) => i,
            None => {
                if state.groups.len() >= MAX_GROUPS {
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                // Seed from Finder's last listing to catch changes before the first poll.
                state
                    .recent
                    .retain(|(_, _, t, _)| t.elapsed() < Duration::from_secs(30));
                let previous = if let Some(i) = state
                    .recent
                    .iter()
                    .position(|(p, r, _, _)| p == &handle.path && *r == recursive)
                {
                    state.recent.remove(i).map(|(_, _, _, snapshot)| snapshot)
                } else if recursive {
                    None
                } else {
                    self.dir_cache
                        .get(&handle.path)
                        .filter(|entries| entries.len() <= MAX_ENTRIES)
                        .map(|entries| {
                            entries
                                .iter()
                                .map(|e| (e.name.clone(), e.attrs.clone()))
                                .collect()
                        })
                };
                state.groups.push(Group {
                    path: handle.path.clone(),
                    recursive,
                    due: Instant::now(),
                    failures: 0,
                    scan: None,
                    previous,
                    requests: Vec::new(),
                });
                state.groups.len() - 1
            }
        };
        state.next = state.next.wrapping_add(1).max(1);
        let requested = read_u32_le(body, 24);
        let request = Watch {
            header: h.clone(),
            id: state.next,
            fid,
            filter: effective_filter(requested, recursive, cfg!(target_os = "macos")),
            limit: (read_u32_le(body, 4) as usize).min(65536),
        };
        log::debug!(
            "watch start fid={fid} async={} filter={requested:#x} effective={:#x} recursive={recursive} limit={} baseline={}",
            request.id,
            request.filter,
            request.limit,
            state.groups[index].previous.is_some()
        );
        let pending = request.frame(STATUS_PENDING, ERROR_BODY);
        state.groups[index].requests.push(request);
        Ok(pending)
    }

    pub fn watching(&self) -> bool {
        !self.notifications.groups.is_empty()
    }

    /// Called by the sole socket writer, including while the client is idle.
    pub fn poll_notifications(&mut self) -> Vec<Vec<u8>> {
        let state = &mut self.notifications;
        let now = Instant::now();
        let mut changed = Vec::new();
        for g in &mut state.groups {
            let Some(result) = g.scan.as_ref().and_then(Scan::result) else {
                continue;
            };
            g.scan = None;
            g.due = now + POLL;
            match result {
                Ok(next) => {
                    g.failures = 0;
                    if let Some(old) = &g.previous {
                        let events = diff(old, &next);
                        if !events.is_empty() {
                            log::debug!("watch diff path={:?} events={}", g.path, events.len());
                            changed.push(g.path.clone());
                            g.requests.retain(|w| {
                                if let Some(response) = w.changes(&events) {
                                    log::debug!(
                                        "watch complete fid={} async={} status={:#x}",
                                        w.fid,
                                        w.id,
                                        read_u32_le(&response, 12)
                                    );
                                    state.ready.push(response);
                                    false
                                } else {
                                    true
                                }
                            });
                        }
                    }
                    if g.requests.is_empty() {
                        if state.recent.len() >= 4 {
                            state.recent.pop_front();
                        }
                        state
                            .recent
                            .push_back((g.path.clone(), g.recursive, now, next));
                    } else {
                        g.previous = Some(next);
                    }
                }
                Err(SftpError::Disconnected | SftpError::Io(_) | SftpError::Protocol(_)) => {
                    // Finder may never rearm a failed watch. Keep its baseline
                    // over sleep and network loss; cancellation remains immediate.
                    g.failures = g.failures.saturating_add(1);
                    g.due = now + Duration::from_secs(if g.failures == 1 { 6 } else { 12 });
                }
                Err(err) => {
                    log::debug!("Directory scan failed: {err}");
                    changed.push(g.path.clone());
                    let status = match err {
                        SftpError::Status(2, _) => STATUS_NOTIFY_CLEANUP,
                        SftpError::Status(3, _) => STATUS_ACCESS_DENIED,
                        SftpError::Status(8, _) => STATUS_NOT_SUPPORTED,
                        _ => STATUS_IO_DEVICE_ERROR,
                    };
                    for w in g.requests.drain(..) {
                        state.ready.push(w.frame(status, ERROR_BODY));
                    }
                }
            }
        }
        state.groups.retain(|g| !g.requests.is_empty());
        // One in flight per connection; oldest due directory goes first.
        if !state.groups.iter().any(|g| g.scan.is_some())
            && let Some(g) = state
                .groups
                .iter_mut()
                .filter(|g| g.due <= now && g.requests.iter().any(|w| w.filter != 0))
                .min_by_key(|g| g.due)
        {
            match self.sftp.scan(&g.path, g.recursive) {
                Ok(scan) => g.scan = Some(scan),
                Err(_) => {
                    for w in g.requests.drain(..) {
                        state
                            .ready
                            .push(w.frame(STATUS_INSUFFICIENT_RESOURCES, ERROR_BODY));
                    }
                    state.groups.retain(|g| !g.requests.is_empty());
                }
            }
        }
        let ready = std::mem::take(&mut state.ready);
        if !changed.is_empty() {
            let old = self
                .sftp
                .change_epoch
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if self.seen_change != old {
                self.invalidate_subtree("/");
            }
            self.seen_change = old.wrapping_add(1);
        }
        for path in changed {
            self.invalidate_subtree(&path);
        }
        ready
    }

    pub(super) fn invalidate_subtree(&mut self, path: &str) {
        let under = |p: &str| std::path::Path::new(p).starts_with(path);
        self.cache.positive.retain(|p, _| !under(p));
        self.cache.negative.retain(|p, _| !under(p));
        self.dir_cache.dirs.retain(|p, _| !under(p));
        for h in self.handles.values_mut().filter(|h| under(&h.path)) {
            h.readahead = None;
            // Keep an in-progress enumeration on one stable snapshot.
            // RESTART_SCANS will use the invalidated directory cache.
            if h.dir_offset == 0 {
                h.dir_entries = None;
            }
        }
    }
}

#[cfg(test)]
impl Notifications {
    pub(super) fn baselines_ready(&self) -> bool {
        !self.groups.is_empty() && self.groups.iter().all(|g| g.previous.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finder_compatibility_is_specific_to_the_observed_watch() {
        for requested in [0x147, 0x547, 0x947, 0xd47] {
            assert_eq!(effective_filter(requested, false, true), 0x15f);
            assert_eq!(effective_filter(requested, true, true), 0x147);
            assert_eq!(effective_filter(requested, false, false), 0x147);
        }
        assert_eq!(effective_filter(0xc00, false, true), 0);
        assert_eq!(effective_filter(0xc03, false, true), 3);
        for filter in [0, 1, 2, 4, 8, 16, 0x1f, 0x47, 0x107] {
            assert_eq!(effective_filter(filter, false, true), filter);
        }
        let old = Snapshot::from([("test2.foo".into(), FileAttr::default())]);
        let mut new = old.clone();
        new.get_mut("test2.foo").unwrap().mtime = 1;
        let events = diff(&old, &new);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, 3);
        assert_ne!(events[0].mask & effective_filter(0x147, false, true), 0);
    }

    #[test]
    fn finder_watch_survives_repeated_disconnects_and_reports_size_change() {
        let mut session = SmbSession::new(
            std::sync::Arc::new(crate::sftp::ReconnectingSftp::dummy()),
            "/".into(),
            "test".into(),
            "user".into(),
        );
        let mut header = [0; 64];
        header[..4].copy_from_slice(SMB2_MAGIC);
        let mut snapshot = Snapshot::from([("test.foo".into(), FileAttr::default())]);
        session.notifications.groups.push(Group {
            path: "/".into(),
            recursive: false,
            due: Instant::now(),
            failures: 0,
            scan: None,
            previous: Some(snapshot.clone()),
            requests: vec![Watch {
                header: Smb2Header::parse(&header).unwrap(),
                id: 1,
                fid: 1,
                filter: effective_filter(0xd47, false, true),
                limit: 4096,
            }],
        });
        for count in 1..=3 {
            session.notifications.groups[0].scan =
                Some(Scan::completed(Err(SftpError::Disconnected)));
            assert!(session.poll_notifications().is_empty());
            assert_eq!(session.notifications.groups[0].failures, count);
        }
        snapshot.get_mut("test.foo").unwrap().size = 5;
        session.notifications.groups[0].scan = Some(Scan::completed(Ok(snapshot)));
        let frames = session.poll_notifications();
        assert_eq!(frames.len(), 1);
        assert_eq!(read_u32_le(&frames[0], 80), 3);
        assert_eq!(from_utf16le(&frames[0][88..]), "test.foo");
        assert!(!session.watching());
    }

    #[test]
    fn filters_and_multi_record_alignment() {
        let attr = FileAttr::default();
        let old = Snapshot::from([("a".into(), attr.clone()), ("same".into(), attr.clone())]);
        let mut new = Snapshot::from([("b".into(), attr.clone()), ("same".into(), attr)]);
        new.get_mut("same").unwrap().size = 123;
        let events = diff(&old, &new);
        assert_eq!(events.len(), 3);
        let mut header = [0; 64];
        header[..4].copy_from_slice(SMB2_MAGIC);
        let mut w = Watch {
            header: Smb2Header::parse(&header).unwrap(),
            id: 3,
            fid: 1,
            filter: 2,
            limit: 4096,
        };
        assert!(w.changes(&events).is_none());
        w.filter = 1;
        let f = w.changes(&events).unwrap();
        assert_eq!(read_u32_le(&f, 76), 16);
        assert_eq!(read_u32_le(&f, 80), 2);
        assert_eq!(read_u32_le(&f, 92), 0);
        assert_eq!(read_u32_le(&f, 96), 1);
        w.filter = 8;
        let f = w.changes(&events).unwrap();
        assert_eq!(read_u32_le(&f, 80), 3);
        assert_eq!(from_utf16le(&f[88..]), "same");
        assert!(diff(&new, &new).is_empty());
    }
}
