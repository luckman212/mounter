use super::cache::{CachedAttr, CachedDir};
use super::types::ReadAhead;
use super::*;
use crate::sftp::ReconnectingSftp;
use crate::sftp::{DirEntry, FileAttr};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ── smb_pattern_match ──────────────────────────────────────────

#[test]
fn pattern_wildcard_matches_everything() {
    assert!(smb_pattern_match("*", "anything"));
    assert!(smb_pattern_match("*", ""));
    assert!(smb_pattern_match("*", ".DS_Store"));
}

#[test]
fn pattern_exact_case_insensitive() {
    assert!(smb_pattern_match("hello.txt", "hello.txt"));
    assert!(smb_pattern_match("Hello.TXT", "hello.txt"));
    assert!(smb_pattern_match("hello.txt", "HELLO.TXT"));
    assert!(!smb_pattern_match("hello.txt", "hello.tx"));
    assert!(!smb_pattern_match("hello.txt", "hello.txtt"));
}

#[test]
fn pattern_question_mark() {
    assert!(smb_pattern_match("?.txt", "a.txt"));
    assert!(!smb_pattern_match("?.txt", "ab.txt"));
    assert!(smb_pattern_match("he??o", "hello"));
    assert!(!smb_pattern_match("he??o", "helo"));
}

#[test]
fn pattern_star_prefix_suffix() {
    assert!(smb_pattern_match("*.txt", "readme.txt"));
    assert!(smb_pattern_match("*.txt", ".txt"));
    assert!(!smb_pattern_match("*.txt", "readme.md"));
    assert!(smb_pattern_match("readme.*", "readme.txt"));
    assert!(smb_pattern_match("readme.*", "readme."));
}

#[test]
fn pattern_star_middle() {
    assert!(smb_pattern_match("a*z", "az"));
    assert!(smb_pattern_match("a*z", "abcz"));
    assert!(!smb_pattern_match("a*z", "abcx"));
}

#[test]
fn pattern_empty_inputs() {
    assert!(smb_pattern_match("*", ""));
    assert!(!smb_pattern_match("a", ""));
    assert!(!smb_pattern_match("", "a"));
    assert!(smb_pattern_match("", ""));
}

#[test]
fn pattern_no_panic_on_long_star() {
    // Regression: wildcard_match used n.len() - ni which could underflow
    assert!(smb_pattern_match("*", "x"));
    assert!(!smb_pattern_match("a*b*c", "ac"));
    assert!(smb_pattern_match("a*b*c", "abc"));
    assert!(smb_pattern_match("a*b*c", "aXXbYYc"));
}

// ── is_apple_metadata ──────────────────────────────────────────

#[test]
fn apple_metadata_detected() {
    assert!(is_apple_metadata(".DS_Store"));
    assert!(is_apple_metadata("._somefile"));
    assert!(is_apple_metadata(".Spotlight-V100"));
    assert!(is_apple_metadata(".Trashes"));
    assert!(is_apple_metadata(".fseventsd"));
    assert!(is_apple_metadata("Icon\r"));
}

#[test]
fn non_apple_metadata() {
    assert!(!is_apple_metadata("readme.md"));
    assert!(!is_apple_metadata(".gitignore"));
    assert!(!is_apple_metadata(".bashrc"));
    assert!(!is_apple_metadata("DS_Store")); // no leading dot
}

// ── AttrCache ──────────────────────────────────────────────────

fn test_attr(size: u64, perm: u32) -> FileAttr {
    FileAttr {
        size,
        uid: 1000,
        gid: 1000,
        perm,
        atime: 1000,
        mtime: 2000,
    }
}

#[test]
fn attr_cache_insert_and_get() {
    let mut c = AttrCache::new();
    c.insert("/a/b".into(), test_attr(100, 0o100644), false);
    let (attr, is_dir) = c.get("/a/b").unwrap();
    assert_eq!(attr.size, 100);
    assert!(!is_dir);
}

#[test]
fn attr_cache_miss() {
    let c = AttrCache::new();
    assert!(c.get("/nonexistent").is_none());
}

#[test]
fn attr_cache_negative() {
    let mut c = AttrCache::new();
    assert!(!c.is_negative("/a"));
    c.insert_negative("/a".into());
    assert!(c.is_negative("/a"));
}

#[test]
fn attr_cache_insert_clears_negative() {
    let mut c = AttrCache::new();
    c.insert_negative("/a".into());
    assert!(c.is_negative("/a"));
    c.insert("/a".into(), test_attr(10, 0o100644), false);
    assert!(!c.is_negative("/a"));
    assert!(c.get("/a").is_some());
}

#[test]
fn attr_cache_invalidate() {
    let mut c = AttrCache::new();
    c.insert("/a".into(), test_attr(10, 0o100644), false);
    c.insert_negative("/b".into());
    c.invalidate("/a");
    c.invalidate("/b");
    assert!(c.get("/a").is_none());
    assert!(!c.is_negative("/b"));
}

#[test]
fn attr_cache_insert_dir_entries() {
    let mut c = AttrCache::new();
    let entries = vec![
        DirEntry {
            name: "file.txt".into(),
            attrs: test_attr(500, 0o100644),
        },
        DirEntry {
            name: "subdir".into(),
            attrs: test_attr(4096, 0o40755),
        },
    ];
    c.insert_dir_entries("/home", &entries);
    let (a, d) = c.get("/home/file.txt").unwrap();
    assert_eq!(a.size, 500);
    assert!(!d);
    let (a, d) = c.get("/home/subdir").unwrap();
    assert_eq!(a.size, 4096);
    assert!(d);
}

#[test]
fn attr_cache_evict_expired() {
    let mut c = AttrCache::new();
    // Insert with a very short TTL by directly manipulating
    c.positive.insert(
        "/stale".into(),
        CachedAttr {
            attr: test_attr(1, 0o100644),
            is_dir: false,
            expires: Instant::now() - Duration::from_secs(1),
        },
    );
    c.negative
        .insert("/gone".into(), Instant::now() - Duration::from_secs(1));
    c.insert("/fresh".into(), test_attr(2, 0o100644), false);

    assert_eq!(c.positive.len(), 2);
    assert_eq!(c.negative.len(), 1);
    c.evict_expired();
    assert_eq!(c.positive.len(), 1); // only /fresh remains
    assert_eq!(c.negative.len(), 0);
    assert!(c.get("/fresh").is_some());
}

// ── DirCache ───────────────────────────────────────────────────

#[test]
fn dir_cache_insert_and_get() {
    let mut c = DirCache::new();
    let entries = vec![DirEntry {
        name: "a.txt".into(),
        attrs: test_attr(10, 0o100644),
    }];
    c.insert("/dir".into(), entries);
    let got = c.get("/dir").unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].name, "a.txt");
}

#[test]
fn dir_cache_miss() {
    let c = DirCache::new();
    assert!(c.get("/nope").is_none());
}

#[test]
fn dir_cache_expired_is_miss() {
    let mut c = DirCache::new();
    c.dirs.insert(
        "/old".into(),
        CachedDir {
            entries: Arc::new(vec![]),
            expires: Instant::now() - Duration::from_secs(1),
        },
    );
    assert!(c.get("/old").is_none());
}

#[test]
fn dir_cache_invalidate() {
    let mut c = DirCache::new();
    c.insert("/dir".into(), vec![]);
    assert!(c.get("/dir").is_some());
    c.invalidate("/dir");
    assert!(c.get("/dir").is_none());
}

#[test]
fn dir_cache_arc_sharing() {
    let mut c = DirCache::new();
    let entries = vec![DirEntry {
        name: "x".into(),
        attrs: test_attr(1, 0o100644),
    }];
    c.insert("/d".into(), entries);
    let a1 = c.get("/d").unwrap();
    let a2 = c.get("/d").unwrap();
    // Both point to the same allocation
    assert!(Arc::ptr_eq(&a1, &a2));
}

#[test]
fn dir_cache_evict_expired() {
    let mut c = DirCache::new();
    c.dirs.insert(
        "/stale".into(),
        CachedDir {
            entries: Arc::new(vec![]),
            expires: Instant::now() - Duration::from_secs(1),
        },
    );
    c.insert("/fresh".into(), vec![]);
    assert_eq!(c.dirs.len(), 2);
    c.evict_expired();
    assert_eq!(c.dirs.len(), 1);
    assert!(c.get("/fresh").is_some());
}

// ── ReadAhead ──────────────────────────────────────────────────

#[test]
fn readahead_hit_within_buffer() {
    let ra = ReadAhead {
        captured: Instant::now(),
        data: vec![0u8; 512 * 1024], // 512KB
        offset: 1000,
    };
    // Read at offset 2000, length 100 — within buffer
    let off = 2000u64;
    let len = 100u64;
    assert!(off >= ra.offset && off + len <= ra.offset + ra.data.len() as u64);
    let start = (off - ra.offset) as usize;
    assert_eq!(start, 1000);
}

#[test]
fn readahead_miss_before_buffer() {
    let ra = ReadAhead {
        captured: Instant::now(),
        data: vec![0u8; 1024],
        offset: 5000,
    };
    let off = 4000u64;
    let len = 100u64;
    assert!(!(off >= ra.offset && off + len <= ra.offset + ra.data.len() as u64));
}

#[test]
fn readahead_miss_past_buffer() {
    let ra = ReadAhead {
        captured: Instant::now(),
        data: vec![0u8; 1024],
        offset: 0,
    };
    let off = 500u64;
    let len = 1000u64;
    // off + len = 1500 > 0 + 1024
    assert!(!(off >= ra.offset && off + len <= ra.offset + ra.data.len() as u64));
}

// ── full_path / invalidate_path ────────────────────────────────

#[test]
fn full_path_empty_returns_root() {
    let sess = make_test_session();
    assert_eq!(sess.full_path("").unwrap(), "/home/user");
    assert_eq!(sess.full_path("\\").unwrap(), "/home/user");
    assert_eq!(sess.full_path("/").unwrap(), "/home/user");
}

#[test]
fn full_path_relative() {
    let sess = make_test_session();
    assert_eq!(
        sess.full_path("docs/readme.md").unwrap(),
        "/home/user/docs/readme.md"
    );
}

#[test]
fn full_path_backslash_normalized() {
    let sess = make_test_session();
    assert_eq!(
        sess.full_path("docs\\sub\\file.txt").unwrap(),
        "/home/user/docs/sub/file.txt"
    );
}

#[test]
fn full_path_rejects_unsafe_paths() {
    let sess = make_test_session();
    for path in [
        "..\\outside.txt",
        "../outside.txt",
        "dir/../../outside.txt",
        "/absolute",
        "dir//file",
        "dir/./file",
        "dir/\n/file",
    ] {
        assert!(sess.full_path(path).is_err(), "{path} should be rejected");
    }
}

#[test]
fn invalidate_path_clears_both_caches() {
    let mut sess = make_test_session();
    // Populate attr cache
    sess.cache.insert(
        "/home/user/dir/file.txt".into(),
        test_attr(10, 0o100644),
        false,
    );
    // Populate dir cache for parent
    sess.dir_cache.insert(
        "/home/user/dir".into(),
        vec![DirEntry {
            name: "file.txt".into(),
            attrs: test_attr(10, 0o100644),
        }],
    );
    assert!(sess.cache.get("/home/user/dir/file.txt").is_some());
    assert!(sess.dir_cache.get("/home/user/dir").is_some());

    sess.invalidate_path("/home/user/dir/file.txt");
    assert!(sess.cache.get("/home/user/dir/file.txt").is_none());
    assert!(sess.dir_cache.get("/home/user/dir").is_none());
}

// ── Helper: create a minimal SmbSession for testing ────────────

fn make_test_session() -> SmbSession {
    let sftp = Arc::new(ReconnectingSftp::dummy());
    SmbSession::new(
        sftp,
        "/home/user".into(),
        "test".into(),
        "mounter-test".into(),
    )
}

use crate::smb2::*;

fn request(s: &mut SmbSession, command: u16, body: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; 64];
    frame[..4].copy_from_slice(SMB2_MAGIC);
    frame[4..6].copy_from_slice(&64u16.to_le_bytes());
    frame[12..14].copy_from_slice(&command.to_le_bytes());
    frame[36..40].copy_from_slice(&s.tree_id.to_le_bytes());
    frame[40..48].copy_from_slice(&s.session_id.to_le_bytes());
    frame.extend_from_slice(body);
    s.handle_message(&frame)
}

fn status(s: &mut SmbSession, cmd: u16, body: &[u8]) -> u32 {
    read_u32_le(&request(s, cmd, body), 12)
}

fn setup(kind: u32, name: &str) -> Vec<u8> {
    let name = to_utf16le(name);
    let mut token = vec![0; 64];
    token[..8].copy_from_slice(b"NTLMSSP\0");
    token[8..12].copy_from_slice(&kind.to_le_bytes());
    token[36..38].copy_from_slice(&(name.len() as u16).to_le_bytes());
    token[40..44].copy_from_slice(&64u32.to_le_bytes());
    token.extend(name);
    let mut body = vec![0; 24];
    body[12..14].copy_from_slice(&88u16.to_le_bytes());
    body[14..16].copy_from_slice(&(token.len() as u16).to_le_bytes());
    body.extend(token);
    body
}

fn tree(name: &str) -> Vec<u8> {
    let path = to_utf16le(&format!(r"\\localhost\{name}"));
    let mut body = vec![0; 8];
    body[4..6].copy_from_slice(&72u16.to_le_bytes());
    body[6..8].copy_from_slice(&(path.len() as u16).to_le_bytes());
    body.extend(path);
    body
}

#[test]
fn file_operations_require_login_and_share_until_logoff() {
    let mut s = make_test_session();
    assert_eq!(
        status(&mut s, SMB2_TREE_CONNECT, &tree("test")),
        STATUS_ACCESS_DENIED
    );
    assert_eq!(status(&mut s, SMB2_CREATE, &[]), STATUS_ACCESS_DENIED);
    assert_eq!(
        status(&mut s, SMB2_SESSION_SETUP, &setup(3, "mounter-test")),
        STATUS_LOGON_FAILURE
    );
    assert_eq!(
        status(&mut s, SMB2_SESSION_SETUP, &setup(1, "")),
        STATUS_MORE_PROCESSING
    );
    assert_eq!(
        status(&mut s, SMB2_SESSION_SETUP, &setup(3, "wrong")),
        STATUS_LOGON_FAILURE
    );
    assert_eq!(
        status(&mut s, SMB2_SESSION_SETUP, &setup(1, "")),
        STATUS_MORE_PROCESSING
    );
    assert_eq!(
        status(&mut s, SMB2_SESSION_SETUP, &setup(3, "mounter-test")),
        STATUS_SUCCESS
    );
    assert_eq!(
        status(&mut s, SMB2_TREE_CONNECT, &tree("other")),
        STATUS_BAD_NETWORK_NAME
    );
    assert_eq!(status(&mut s, SMB2_CREATE, &[]), STATUS_ACCESS_DENIED);
    assert_eq!(
        status(&mut s, SMB2_TREE_CONNECT, &tree("test")),
        STATUS_SUCCESS
    );
    assert_eq!(status(&mut s, SMB2_CREATE, &[]), STATUS_INVALID_PARAMETER);
    assert_eq!(status(&mut s, SMB2_LOGOFF, &[]), STATUS_SUCCESS);
    assert_eq!(status(&mut s, SMB2_CREATE, &[]), STATUS_ACCESS_DENIED);
}

fn create_body(name: &str, disposition: u32) -> Vec<u8> {
    let mut body = vec![0; 56];
    let bytes = to_utf16le(name);
    body[36..40].copy_from_slice(&disposition.to_le_bytes());
    body[44..46].copy_from_slice(&120u16.to_le_bytes());
    body[46..48].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
    body.extend(bytes);
    body
}

#[test]
fn read_only_refuses_destructive_create() {
    let mut s = make_test_session();
    s.authenticated = true;
    s.disk_connected = true;
    s.read_only = true;
    for disposition in [FILE_OVERWRITE, FILE_CREATE, FILE_OVERWRITE_IF] {
        assert_eq!(
            status(&mut s, SMB2_CREATE, &create_body("file", disposition)),
            STATUS_ACCESS_DENIED
        );
    }
}

#[test]
#[ignore = "requires a local OpenSSH sftp-server executable"]
fn local_openssh_round_trip() {
    let (_cleanup, mut s) = local_session("roundtrip");
    let dir = &_cleanup.0;
    let file = dir.join("test");
    let payload: Vec<u8> = (0..3 * 1024 * 1024 + 41).map(|v| (v % 251) as u8).collect();
    assert_eq!(
        status(&mut s, SMB2_CREATE, &create_body("test", FILE_CREATE)),
        STATUS_SUCCESS
    );
    let fid = s.last_create_handle.to_le_bytes();
    let mut io = vec![0; 48];
    io[2..4].copy_from_slice(&112u16.to_le_bytes());
    io[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    io[16..24].copy_from_slice(&fid);
    let mut write = io.clone();
    write.extend(&payload);
    assert_eq!(status(&mut s, SMB2_WRITE, &write), STATUS_SUCCESS);
    let mut simple = vec![0; 24];
    simple[8..16].copy_from_slice(&fid);
    assert_eq!(status(&mut s, SMB2_FLUSH, &simple), STATUS_SUCCESS);
    let reply = request(&mut s, SMB2_READ, &io);
    assert_eq!(read_u32_le(&reply, 12), STATUS_SUCCESS);
    assert_eq!(reply.len(), 84 + payload.len());
    assert!(reply[84..] == payload);
    let mut info = vec![0; 72];
    info[2] = SMB2_0_INFO_FILE;
    info[3] = FILE_BASIC_INFORMATION;
    info[4..8].copy_from_slice(&40u32.to_le_bytes());
    info[8..10].copy_from_slice(&96u16.to_le_bytes());
    info[16..24].copy_from_slice(&fid);
    info[48..56].copy_from_slice(&unix_to_filetime(1700000000).to_le_bytes());
    assert_eq!(status(&mut s, SMB2_SET_INFO, &info), STATUS_SUCCESS);
    assert!(std::fs::read(&file).unwrap() == payload);
    info[3] = FILE_END_OF_FILE_INFORMATION;
    info[4..8].copy_from_slice(&8u32.to_le_bytes());
    info[32..40].copy_from_slice(&37u64.to_le_bytes());
    s.read_only = true;
    assert_eq!(status(&mut s, SMB2_SET_INFO, &info), STATUS_ACCESS_DENIED);
    assert_eq!(status(&mut s, SMB2_WRITE, &write), STATUS_ACCESS_DENIED);
    s.read_only = false;
    assert_eq!(status(&mut s, SMB2_SET_INFO, &info), STATUS_SUCCESS);
    assert_eq!(std::fs::metadata(&file).unwrap().len(), 37);
    assert_eq!(status(&mut s, SMB2_CLOSE, &simple), STATUS_SUCCESS);
    std::os::unix::fs::symlink(&file, dir.join("alias")).unwrap();
    assert_eq!(
        status(
            &mut s,
            SMB2_CREATE,
            &create_body("alias", FILE_OVERWRITE_IF)
        ),
        STATUS_ACCESS_DENIED
    );
    assert_eq!(std::fs::metadata(file).unwrap().len(), 37);
}

fn watch_session() -> (SmbSession, u64) {
    let mut s = make_test_session();
    s.authenticated = true;
    s.disk_connected = true;
    let fid = open_root(&mut s);
    (s, fid)
}

fn watch_frame(s: &SmbSession, fid: u64, id: u64, filter: u32, limit: u32) -> Vec<u8> {
    let mut f = vec![0; 96];
    f[..4].copy_from_slice(SMB2_MAGIC);
    f[4..6].copy_from_slice(&64u16.to_le_bytes());
    f[12..14].copy_from_slice(&SMB2_CHANGE_NOTIFY.to_le_bytes());
    f[24..32].copy_from_slice(&id.to_le_bytes());
    f[36..40].copy_from_slice(&s.tree_id.to_le_bytes());
    f[40..48].copy_from_slice(&s.session_id.to_le_bytes());
    f[64..66].copy_from_slice(&32u16.to_le_bytes());
    f[68..72].copy_from_slice(&limit.to_le_bytes());
    f[72..80].copy_from_slice(&fid.to_le_bytes());
    f[80..88].copy_from_slice(&fid.to_le_bytes());
    f[88..92].copy_from_slice(&filter.to_le_bytes());
    f
}

#[test]
fn notify_requires_valid_directory_access_and_both_file_ids() {
    let (mut s, fid) = watch_session();
    let mut f = watch_frame(&s, fid, 17, 1, 4096);
    assert_eq!(
        read_u32_le(&s.handle_message(&f[..95]), 12),
        STATUS_INVALID_PARAMETER
    );
    f[80] ^= 1;
    assert_eq!(read_u32_le(&s.handle_message(&f), 12), STATUS_FILE_CLOSED);
    f[80] ^= 1;
    s.handles.get_mut(&fid).unwrap().is_dir = false;
    assert_eq!(
        read_u32_le(&s.handle_message(&f), 12),
        STATUS_INVALID_PARAMETER
    );
    let h = s.handles.get_mut(&fid).unwrap();
    h.is_dir = true;
    h.can_list = false;
    assert_eq!(read_u32_le(&s.handle_message(&f), 12), STATUS_ACCESS_DENIED);
    assert!(!s.watching());
}

#[test]
fn cancel_and_close_complete_exactly_once() {
    for by_async_id in [true, false] {
        let (mut s, fid) = watch_session();
        let mut f = watch_frame(&s, fid, 91, 1, 1024);
        let pending = s.handle_message(&f);
        assert_eq!(read_u32_le(&pending, 12), STATUS_PENDING);
        assert_eq!(read_u32_le(&pending, 20), 3);
        let async_id = read_u64_le(&pending, 36);
        assert_ne!(async_id, 0);
        assert_eq!(
            read_u32_le(&s.handle_message(&f), 12),
            STATUS_INVALID_PARAMETER
        );
        let second = watch_frame(&s, fid, 92, 1, 1024);
        assert_eq!(read_u32_le(&s.handle_message(&second), 12), STATUS_PENDING);
        f[12..14].copy_from_slice(&SMB2_CANCEL.to_le_bytes());
        f[64..66].copy_from_slice(&4u16.to_le_bytes());
        if by_async_id {
            f[16] = 2;
            f[32..40].copy_from_slice(&async_id.to_le_bytes());
        }
        for _ in 0..2 {
            assert!(s.handle_message(&f[..68]).is_empty());
        }
        let mut close = vec![0; 24];
        close[8..16].copy_from_slice(&fid.to_le_bytes());
        assert_eq!(status(&mut s, SMB2_CLOSE, &close), STATUS_SUCCESS);
        let replies = s.poll_notifications();
        assert_eq!(replies.len(), 2);
        assert_eq!(read_u32_le(&replies[0], 12), STATUS_CANCELLED);
        assert_eq!(read_u64_le(&replies[0], 36), async_id);
        assert_eq!(read_u16_le(&replies[0], 18), 0);
        assert_eq!(read_u32_le(&replies[1], 12), STATUS_NOTIFY_CLEANUP);
        assert_eq!(read_u64_le(&replies[1], 28), 92);
        assert!(s.poll_notifications().is_empty());
        assert!(!s.watching());
    }
}

#[test]
fn watch_limit_and_disconnect_release_pending_requests() {
    for cmd in [SMB2_TREE_DISCONNECT, SMB2_LOGOFF] {
        let (mut s, fid) = watch_session();
        for id in 1..=65 {
            let frame = watch_frame(&s, fid, id, 0, 1);
            let expected = if id > 64 {
                STATUS_INSUFFICIENT_RESOURCES
            } else {
                STATUS_PENDING
            };
            assert_eq!(read_u32_le(&s.handle_message(&frame), 12), expected);
        }
        assert_eq!(status(&mut s, cmd, &[]), STATUS_SUCCESS);
        assert_eq!(s.poll_notifications().len(), 64);
        assert!(!s.watching());
    }
}

#[test]
#[ignore = "requires a local OpenSSH sftp-server executable"]
fn local_openssh_notify() {
    let (_cleanup, mut s) = local_session("notify");
    let dir = &_cleanup.0;
    let fid = open_root(&mut s);
    s.read_only = true;
    let root = s.root_path.clone();
    let f = watch_frame(&s, fid, 100, 1, 1024);
    let pending = s.handle_message(&f);
    assert_eq!(read_u32_le(&pending, 12), STATUS_PENDING);
    let small = watch_frame(&s, fid, 101, 1, 0);
    assert_eq!(read_u32_le(&s.handle_message(&small), 12), STATUS_PENDING);
    let mut recursive = watch_frame(&s, fid, 102, 1, 1024);
    recursive[66] = 1;
    std::fs::create_dir(dir.join("sub")).unwrap();
    assert_eq!(
        read_u32_le(&s.handle_message(&recursive), 12),
        STATUS_PENDING
    );
    let start = Instant::now();
    while !s.notifications.baselines_ready() {
        assert!(s.poll_notifications().is_empty());
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    let file = format!("{root}/résumé.txt");
    s.cache.insert_negative(file.clone());
    s.dir_cache.insert(root.clone(), vec![]);
    s.handles.get_mut(&fid).unwrap().dir_entries = s.dir_cache.get(&root);
    std::fs::write(dir.join("sub/nested"), b"x").unwrap();
    std::fs::write(&file, b"hello").unwrap();
    let mut replies = Vec::new();
    while replies.len() < 3 {
        assert_eq!(status(&mut s, SMB2_ECHO, &[4, 0, 0, 0]), STATUS_SUCCESS);
        replies.extend(s.poll_notifications());
        assert!(start.elapsed() < Duration::from_secs(8));
        std::thread::sleep(Duration::from_millis(10));
    }
    replies.sort_by_key(|r| read_u64_le(r, 28));
    let r = &replies[0];
    assert_eq!(read_u32_le(r, 12), STATUS_SUCCESS);
    assert_eq!(read_u64_le(r, 36), read_u64_le(&pending, 36));
    assert_eq!(read_u32_le(r, 80), 1);
    assert_eq!(from_utf16le(&r[88..]), "résumé.txt");
    assert_eq!(read_u32_le(&replies[1], 12), STATUS_NOTIFY_ENUM_DIR);
    let nested = to_utf16le(r"sub\nested");
    assert!(replies[2].windows(nested.len()).any(|w| w == nested));
    assert!(!s.watching());
    assert!(!s.cache.is_negative(&file));
    assert!(s.dir_cache.get(&root).is_none());
    assert!(s.handles[&fid].dir_entries.is_none());
    assert_eq!(s.stat_cached(&file).unwrap().0.size, 5);
}

fn open_root(s: &mut SmbSession) -> u64 {
    s.cache
        .insert(s.root_path.clone(), test_attr(0, 0o040755), true);
    let mut open = create_body("", FILE_OPEN);
    open[24..28].copy_from_slice(&FILE_LIST_DIRECTORY.to_le_bytes());
    assert_eq!(status(s, SMB2_CREATE, &open), STATUS_SUCCESS);
    s.last_create_handle
}

struct Cleanup(std::path::PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn local_session(test: &str) -> (Cleanup, SmbSession) {
    let exe = [
        "/usr/libexec/sftp-server",
        "/usr/lib/openssh/sftp-server",
        "/usr/libexec/openssh/sftp-server",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).is_file())
    .unwrap();
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("mounter-{test}-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let cleanup = Cleanup(dir.clone());
    let mut s = make_test_session();
    s.root_path = dir.to_str().unwrap().to_owned();
    s.sftp = Arc::new(ReconnectingSftp::local_server(exe));
    s.authenticated = true;
    s.disk_connected = true;
    (cleanup, s)
}

#[test]
#[ignore = "requires a local OpenSSH sftp-server executable"]
fn local_openssh_idle_delivery_and_fragmented_input() {
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    let (dir, mut s) = local_session("idle");
    let fid = open_root(&mut s);
    s.dir_cache.insert(s.root_path.clone(), vec![]);
    let frame = watch_frame(&s, fid, 44, 1, 2048);
    let (mut client, server) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(6)))
        .unwrap();
    let worker =
        std::thread::spawn(move || crate::client::serve(server, s, UnixStream::set_read_timeout));
    let prefix = (frame.len() as u32).to_be_bytes();
    client.write_all(&prefix[..1]).unwrap();
    std::thread::sleep(Duration::from_millis(150));
    client.write_all(&prefix[1..]).unwrap();
    client.write_all(&frame).unwrap();
    let pending = read_message(&mut client).unwrap();
    assert_eq!(read_u32_le(&pending, 8), STATUS_PENDING);
    std::fs::write(dir.0.join("idle"), b"hello").unwrap();
    // No further client traffic should be needed to deliver this frame.
    let response = read_message(&mut client).unwrap();
    assert_eq!(read_u32_le(&response, 8), STATUS_SUCCESS);
    assert_eq!(read_u64_le(&response, 32), read_u64_le(&pending, 32));
    assert_eq!(from_utf16le(&response[84..]), "idle");
    drop(client);
    worker.join().unwrap();
}

#[test]
#[ignore = "requires a local OpenSSH sftp-server executable"]
fn local_openssh_watch_while_data_session_busy() {
    let (_dir, mut s) = local_session("busy");
    let fid = open_root(&mut s);
    let frame = watch_frame(&s, fid, 51, 1, 1024);
    let backend = s.sftp.clone();
    let (entered, wait) = std::sync::mpsc::channel();
    let (release, done) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || backend.hold_for_test(entered, done));
    wait.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(read_u32_le(&s.handle_message(&frame), 12), STATUS_PENDING);
    let start = Instant::now();
    while !s.notifications.baselines_ready() {
        assert!(s.poll_notifications().is_empty());
        assert!(start.elapsed() < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(10));
    }
    release.send(()).unwrap();
    worker.join().unwrap();
}

#[test]
fn disabled_watch_and_cross_session_cache_refresh() {
    let (mut s, fid) = watch_session();
    s.notify_enabled = false;
    let frame = watch_frame(&s, fid, 123, 1, 4096);
    assert_eq!(
        read_u32_le(&s.handle_message(&frame), 12),
        STATUS_NOT_SUPPORTED
    );
    assert!(!s.watching());
    s.cache.insert_negative("/home/user/file".into());
    s.sftp
        .change_epoch
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(status(&mut s, SMB2_ECHO, &[4, 0, 0, 0]), STATUS_SUCCESS);
    assert!(!s.cache.is_negative("/home/user/file"));
}

#[test]
fn repeated_watch_cancellation_leaves_no_pending_state() {
    let (mut s, fid) = watch_session();
    for id in 1..=10_000 {
        let mut f = watch_frame(&s, fid, id, 1, 4096);
        let pending = s.handle_message(&f);
        assert_eq!(read_u32_le(&pending, 12), STATUS_PENDING);
        f[12..14].copy_from_slice(&SMB2_CANCEL.to_le_bytes());
        f[64..66].copy_from_slice(&4u16.to_le_bytes());
        assert!(s.handle_message(&f[..68]).is_empty());
        let replies = s.poll_notifications();
        assert_eq!(replies.len(), 1);
        assert_eq!(read_u64_le(&replies[0], 28), id);
        assert_eq!(read_u32_le(&replies[0], 12), STATUS_CANCELLED);
        assert!(!s.watching());
    }
}

fn directory_query(s: &mut SmbSession, fid: u64, pattern: &str, flags: u8) -> Vec<u8> {
    let mut body = vec![0; 32];
    body[0] = 33;
    body[2] = 37;
    body[3] = flags;
    body[8..16].copy_from_slice(&fid.to_le_bytes());
    body[16..24].copy_from_slice(&fid.to_le_bytes());
    let name = to_utf16le(pattern);
    body[24..26].copy_from_slice(&96u16.to_le_bytes());
    body[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
    body[28..32].copy_from_slice(&65536u32.to_le_bytes());
    body.extend(name);
    request(s, SMB2_QUERY_DIRECTORY, &body)
}

fn await_change(s: &mut SmbSession, action: u32) {
    let start = Instant::now();
    loop {
        let responses = s.poll_notifications();
        if let Some(reply) = responses.first() {
            assert_eq!(read_u32_le(reply, 12), STATUS_SUCCESS);
            assert_eq!(read_u32_le(reply, 80), action);
            assert_eq!(from_utf16le(&reply[88..]), "test.foo");
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "watch missed action {action}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
#[ignore = "requires a local OpenSSH sftp-server executable"]
fn local_openssh_empty_file_then_external_write() {
    let (dir, mut s) = local_session("empty");
    s.read_only = true;
    let fid = open_root(&mut s);
    let path = dir.0.join("test.foo");
    let listing = directory_query(&mut s, fid, "*", 1);
    assert_eq!(read_u32_le(&listing, 12), STATUS_NO_MORE_FILES);
    // Use the raw macOS request, including stream bits omitted from older logs.
    let filter = if cfg!(target_os = "macos") {
        0xd47
    } else {
        0x1f
    };
    let first = watch_frame(&s, fid, 1, filter, 65536);
    assert_eq!(read_u32_le(&s.handle_message(&first), 12), STATUS_PENDING);
    std::fs::write(&path, b"").unwrap();
    await_change(&mut s, 1);
    let empty = directory_query(&mut s, fid, "*", 1);
    assert_eq!(read_u64_le(&empty, 76 + 40), 0);
    // Finder can open and close a file between one-shot watches.
    let tmp = request(&mut s, SMB2_CREATE, &create_body("test.foo", FILE_OPEN));
    assert_eq!(read_u32_le(&tmp, 12), STATUS_SUCCESS);
    let mut close = vec![0; 24];
    close[8..16].copy_from_slice(&s.last_create_handle.to_le_bytes());
    assert_eq!(status(&mut s, SMB2_CLOSE, &close), STATUS_SUCCESS);
    s.dir_cache.invalidate(&s.root_path);
    let second = watch_frame(&s, fid, 2, filter, 65536);
    assert_eq!(read_u32_le(&s.handle_message(&second), 12), STATUS_PENDING);
    std::fs::write(&path, b"1234\n").unwrap();
    await_change(&mut s, 3);
    let updated = directory_query(&mut s, fid, "test.foo", 3);
    assert_eq!(read_u32_le(&updated, 12), STATUS_SUCCESS);
    assert_eq!(
        read_u64_le(&updated, 76 + 40),
        5,
        "stale named lookup on same handle"
    );
    let opened = request(&mut s, SMB2_CREATE, &create_body("test.foo", FILE_OPEN));
    assert_eq!(read_u64_le(&opened, 68 + 48), 5);
    let mut read = vec![0; 48];
    read[4] = 16;
    read[16..24].copy_from_slice(&s.last_create_handle.to_le_bytes());
    assert_eq!(&request(&mut s, SMB2_READ, &read)[84..], b"1234\n");
    // Re-arm the one-shot watch and append while the read handle is open.
    let third = watch_frame(&s, fid, 3, filter, 65536);
    assert_eq!(read_u32_le(&s.handle_message(&third), 12), STATUS_PENDING);
    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"567890123456789\n")
        .unwrap();
    await_change(&mut s, 3);
    let appended = directory_query(&mut s, fid, "test.foo", 3);
    assert_eq!(read_u32_le(&appended, 12), STATUS_SUCCESS);
    assert_eq!(read_u64_le(&appended, 76 + 40), 21);
    read[4] = 32;
    assert_eq!(
        &request(&mut s, SMB2_READ, &read)[84..],
        b"1234\n567890123456789\n"
    );
}

#[test]
fn named_lookup_preserves_wildcard_cursor_and_reopen_restarts() {
    let (mut s, fid) = watch_session();
    let entries = |size| {
        vec![
            DirEntry {
                name: "a".into(),
                attrs: test_attr(size, 0o100644),
            },
            DirEntry {
                name: "b".into(),
                attrs: test_attr(9, 0o100644),
            },
        ]
    };
    s.dir_cache.insert(s.root_path.clone(), entries(0));
    let first = directory_query(&mut s, fid, "*", 3);
    assert_eq!(from_utf16le(&first[180..]), "a");
    s.invalidate_subtree("/home/user");
    s.dir_cache.insert(s.root_path.clone(), entries(5));
    let lookup = directory_query(&mut s, fid, "a", 2);
    assert_eq!(read_u64_le(&lookup, 116), 5);
    let next = directory_query(&mut s, fid, "*", 2);
    assert_eq!(from_utf16le(&next[180..]), "b");
    let restart = directory_query(&mut s, fid, "*", 0x12);
    assert_eq!(from_utf16le(&restart[180..]), "a");
    assert_eq!(read_u64_le(&restart, 116), 5);
}

#[test]
#[ignore = "requires a local OpenSSH sftp-server executable"]
fn local_openssh_read_open_rechecks_cached_zero_without_watch() {
    let (dir, mut s) = local_session("recheck");
    let file = dir.0.join("test.foo");
    std::fs::write(&file, b"").unwrap();
    let fid = open_root(&mut s);
    assert_eq!(read_u64_le(&directory_query(&mut s, fid, "*", 1), 116), 0);
    std::fs::write(&file, b"1234\n").unwrap();
    let mut body = create_body("test.foo", FILE_OPEN);
    body[24..28].copy_from_slice(&FILE_READ_DATA.to_le_bytes());
    let opened = request(&mut s, SMB2_CREATE, &body);
    assert_eq!(read_u32_le(&opened, 12), STATUS_SUCCESS);
    assert_eq!(read_u64_le(&opened, 116), 5);
}
