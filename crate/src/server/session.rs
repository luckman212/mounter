//! SMB2 session state and command dispatch.

use super::cache::{AttrCache, DirCache};
use super::pattern::is_apple_metadata;
use super::types::OpenHandle;
use crate::sftp::{FileAttr, ReconnectingSftp, SftpError};
use crate::smb2::*;
use std::collections::HashMap;
use std::sync::Arc;

// ── SMB2 Server Session ─────────────────────────────────────────────

pub struct SmbSession {
    pub(super) notifications: super::notify::Notifications,
    pub(crate) sftp: Arc<ReconnectingSftp>,
    pub(crate) root_path: String,
    pub(crate) share_name: String,
    pub(crate) smb_user: String,
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
    pub(crate) next_tree_id: u32,
    pub(crate) ipc_tree_id: Option<u32>,
    pub(crate) handles: HashMap<u64, OpenHandle>,
    pub(crate) next_handle: u64,
    pub(crate) cache: AttrCache,
    pub(crate) dir_cache: DirCache,
    pub(crate) challenged: bool,
    pub read_only: bool,
    pub notify_enabled: bool,
    pub(super) seen_change: u64,
    pub(crate) authenticated: bool,
    pub(crate) disk_connected: bool,
    /// Last handle created — used for related compound requests where
    /// QUERY_INFO/CLOSE reference FileId=0xFFFFFFFF meaning "use CREATE's handle."
    pub(crate) last_create_handle: u64,
    pub(crate) msg_count: u64,
}

impl SmbSession {
    pub fn new(
        sftp: Arc<ReconnectingSftp>,
        root_path: String,
        share_name: String,
        smb_user: String,
    ) -> Self {
        SmbSession {
            notifications: Default::default(),
            sftp,
            root_path,
            share_name,
            smb_user,
            session_id: 0x0000_0001_0000_0001,
            tree_id: 1,
            next_tree_id: 2,
            ipc_tree_id: None,
            handles: HashMap::new(),
            next_handle: 1,
            cache: AttrCache::new(),
            dir_cache: DirCache::new(),
            read_only: false,
            notify_enabled: true,
            seen_change: 0,
            challenged: false,
            authenticated: false,
            disk_connected: false,
            last_create_handle: 0,
            msg_count: 0,
        }
    }

    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Resolve FileId — handles 0xFFFFFFFFFFFFFFFF sentinel for related compounds.
    pub(crate) fn resolve_fid(&self, fid: u64) -> u64 {
        if fid == 0xFFFF_FFFF_FFFF_FFFF {
            self.last_create_handle
        } else {
            fid
        }
    }

    /// Invalidate all caches for a path (attr + parent dir listing).
    pub(crate) fn invalidate_path(&mut self, path: &str) {
        for handle in self.handles.values_mut().filter(|h| h.path == path) {
            handle.readahead = None;
        }
        self.cache.invalidate(path);
        if let Some((parent, _)) = path.rsplit_once('/') {
            self.dir_cache
                .invalidate(if parent.is_empty() { "/" } else { parent });
        }
    }

    pub(crate) fn reset_login(&mut self) {
        self.notifications.close(None);
        self.authenticated = false;
        self.challenged = false;
        self.disk_connected = false;
        self.ipc_tree_id = None;
        self.close_handles();
        self.cache = AttrCache::new();
        self.dir_cache = DirCache::new();
    }

    fn close_handles(&mut self) {
        for (_, h) in self.handles.drain() {
            for file in [h.read_handle, h.write_handle].into_iter().flatten() {
                let _ = self.sftp.close(&file);
            }
        }
    }

    pub(crate) fn full_path(&self, rel: &str) -> Result<String, u32> {
        if rel.is_empty() || rel == "\\" || rel == "/" {
            Ok(self.root_path.clone())
        } else {
            let normalized = rel.replace('\\', "/");
            if normalized.starts_with('/')
                || normalized.chars().any(|c| c == '\0' || c.is_control())
            {
                return Err(STATUS_OBJECT_PATH_NOT_FOUND);
            }

            let mut safe_parts = Vec::new();
            for part in normalized.split('/') {
                if part.is_empty() || part == "." || part == ".." {
                    return Err(STATUS_OBJECT_PATH_NOT_FOUND);
                }
                safe_parts.push(part);
            }

            Ok(format!(
                "{}/{}",
                self.root_path.trim_end_matches('/'),
                safe_parts.join("/")
            ))
        }
    }

    pub(crate) fn alloc_handle(&mut self) -> u64 {
        let h = self.next_handle;
        self.next_handle += 1;
        h
    }

    pub(crate) fn sftp_status(err: SftpError) -> u32 {
        match err {
            SftpError::Status(2, _) => STATUS_OBJECT_NAME_NOT_FOUND,
            SftpError::Status(3, _) => STATUS_ACCESS_DENIED,
            SftpError::Status(8, _) => STATUS_NOT_SUPPORTED,
            _ => STATUS_IO_DEVICE_ERROR,
        }
    }

    pub(crate) fn stat_cached(&mut self, path: &str) -> Result<(FileAttr, bool), u32> {
        if let Some((attr, is_dir)) = self.cache.get(path) {
            return Ok((attr.clone(), is_dir));
        }
        if self.cache.is_negative(path) {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
        }

        // Check macOS noise — skip SFTP for known-absent files
        let basename = path.rsplit('/').next().unwrap_or("");
        if is_apple_metadata(basename) {
            self.cache.insert_negative(path.to_string());
            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
        }

        match self.sftp.lstat(path) {
            Ok(attr) => {
                let is_dir = attr.perm & 0o40000 != 0;
                self.cache.insert(path.to_string(), attr.clone(), is_dir);
                Ok((attr, is_dir))
            }
            Err(SftpError::Status(2, _)) => {
                self.cache.insert_negative(path.to_string());
                Err(STATUS_OBJECT_NAME_NOT_FOUND)
            }
            Err(e) => Err(Self::sftp_status(e)),
        }
    }

    // ── Command dispatch ────────────────────────────────────────────

    pub fn handle_message(&mut self, msg: &[u8]) -> Vec<u8> {
        // A different SMB connection on this mount may have received the watch.
        let epoch = self
            .sftp
            .change_epoch
            .load(std::sync::atomic::Ordering::Relaxed);
        if self.seen_change != epoch {
            self.invalidate_subtree("/");
            self.seen_change = epoch;
        }
        // Periodic cache eviction every 256 messages
        self.msg_count += 1;
        if self.msg_count % 256 == 0 {
            self.cache.evict_expired();
            self.dir_cache.evict_expired();
        }

        let hdr = match Smb2Header::parse(msg) {
            Some(h) => h,
            None => return Vec::new(),
        };
        let body = &msg[SMB2_HEADER_SIZE..];

        let mut response = Vec::new();
        if hdr.flags & SMB2_FLAGS_RELATED_OPERATIONS == 0 || hdr.command == SMB2_CREATE {
            self.last_create_handle = 0;
        }
        if hdr.command == SMB2_CANCEL {
            if self.authenticated && hdr.session_id == self.session_id {
                self.notifications.cancel(&hdr, msg);
            }
            return response;
        }
        if hdr.command == SMB2_ECHO {
            hdr.write_response(STATUS_SUCCESS, &[4, 0, 0, 0], &mut response);
            return response;
        }
        let allowed = match hdr.command {
            SMB2_NEGOTIATE | SMB2_SESSION_SETUP => true,
            _ if !self.authenticated || hdr.session_id != self.session_id => false,
            SMB2_TREE_CONNECT | SMB2_LOGOFF => true,
            _ => {
                (self.disk_connected && hdr.tree_id == self.tree_id)
                    || Some(hdr.tree_id) == self.ipc_tree_id
            }
        };
        if !allowed {
            self.error_response(&hdr, STATUS_ACCESS_DENIED, &mut response);
            return response;
        }
        match hdr.command {
            SMB2_NEGOTIATE => self.handle_negotiate(&hdr, body, &mut response),
            SMB2_SESSION_SETUP => self.handle_session_setup(&hdr, body, &mut response),
            SMB2_LOGOFF => self.handle_logoff(&hdr, &mut response),
            SMB2_TREE_CONNECT => self.handle_tree_connect(&hdr, body, &mut response),
            SMB2_TREE_DISCONNECT => self.handle_tree_disconnect(&hdr, &mut response),
            SMB2_CREATE => {
                self.handle_create(&hdr, body, &mut response);
                if let Some(handle) = self.handles.get_mut(&self.last_create_handle) {
                    handle.can_list = read_u32_le(body, 24)
                        & (FILE_LIST_DIRECTORY | GENERIC_ALL | GENERIC_READ | MAXIMUM_ALLOWED)
                        != 0;
                }
            }
            SMB2_CHANGE_NOTIFY => match self.notify(&hdr, body) {
                Ok(frame) => response = frame,
                Err(status) => self.error_response(&hdr, status, &mut response),
            },
            SMB2_CLOSE => self.handle_close(&hdr, body, &mut response),
            SMB2_READ => self.handle_read(&hdr, body, &mut response),
            SMB2_WRITE => self.handle_write(&hdr, body, &mut response),
            SMB2_LOCK => self.error_response(&hdr, STATUS_NOT_SUPPORTED, &mut response),
            SMB2_QUERY_DIRECTORY => self.handle_query_directory(&hdr, body, &mut response),
            SMB2_QUERY_INFO => self.handle_query_info(&hdr, body, &mut response),
            SMB2_SET_INFO => self.handle_set_info(&hdr, body, &mut response),
            SMB2_FLUSH => self.handle_flush(&hdr, body, &mut response),
            SMB2_IOCTL => self.handle_ioctl(&hdr, body, &mut response),
            _ => {
                log::warn!("Unsupported SMB2 command: 0x{:04x}", hdr.command);
                self.error_response(&hdr, STATUS_NOT_SUPPORTED, &mut response);
            }
        }
        response
    }

    pub(crate) fn error_response(&self, hdr: &Smb2Header, status: u32, out: &mut Vec<u8>) {
        // 9-byte error response body
        let mut body = Vec::with_capacity(9);
        body.extend_from_slice(&9u16.to_le_bytes()); // StructureSize
        body.push(0); // ErrorContextCount
        body.push(0); // Reserved
        body.extend_from_slice(&0u32.to_le_bytes()); // ByteCount
        body.push(0); // ErrorData (1 byte padding)
        hdr.write_response(status, &body, out);
    }
}

impl Drop for SmbSession {
    fn drop(&mut self) {
        self.close_handles();
    }
}
