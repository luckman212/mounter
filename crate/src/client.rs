//! Per-client SMB2 connection handler.

use crate::server::SmbSession;
use crate::sftp::ReconnectingSftp;
use crate::smb2;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

pub fn handle_client(
    stream: TcpStream,
    sftp: Arc<ReconnectingSftp>,
    root: String,
    name: String,
    smb_user: String,
    read_only: bool,
    notify: bool,
) {
    let _ = stream.set_nodelay(true);
    log::info!(
        "Client connected: {}",
        stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_default()
    );
    let mut session = SmbSession::new(sftp, root, name, smb_user);

    session.read_only = read_only;
    session.notify_enabled = notify;
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(60)));
    serve(stream, session, TcpStream::set_read_timeout);
}

pub(crate) fn serve<S: Read + Write>(
    mut stream: S,
    mut session: SmbSession,
    set_timeout: fn(&S, Option<Duration>) -> std::io::Result<()>,
) {
    loop {
        for frame in session.poll_notifications() {
            if stream.write_all(&frame).is_err() {
                return;
            }
        }
        // Only tick between frames. Once a byte arrives, finish the same
        // frame or close the connection; never discard a partial prefix.
        let timeout = if session.is_authenticated() {
            session.watching().then_some(Duration::from_millis(100))
        } else {
            Some(Duration::from_secs(15))
        };
        if set_timeout(&stream, timeout).is_err() {
            break;
        }
        let mut prefix = [0; 1];
        match stream.read(&mut prefix) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if session.watching()
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
            {
                continue;
            }
            Err(_) => break,
        }
        if set_timeout(&stream, Some(Duration::from_secs(15))).is_err() {
            break;
        }
        let msg = match smb2::read_message(&mut prefix.as_slice().chain(&mut stream)) {
            Ok(m) => m,
            Err(e) => {
                log::debug!("Connection closed: {e}");
                break;
            }
        };

        log::debug!("Received {} bytes", msg.len());

        // Check for SMB1 negotiate (macOS sends \xFF SMB first)
        if smb2::is_smb1_negotiate(&msg) {
            log::info!("Received SMB1 negotiate — responding with SMB2 upgrade");
            let response = smb2::build_smb1_to_smb2_negotiate_response();
            if let Err(e) = stream.write_all(&response) {
                log::debug!("Write error: {e}");
                break;
            }
            if let Err(e) = stream.flush() {
                log::debug!("Flush error: {e}");
                break;
            }
            continue;
        }

        // Handle compounded requests — macOS sends multiple
        // SMB2 commands in one TCP message (NextCommand field).
        // Compound responses must be in a SINGLE NetBIOS frame.
        let Some(cmd_offsets) = compound_offsets(&msg) else {
            break;
        };
        if cmd_offsets.len() <= 1 {
            let response = session.handle_message(&msg);
            if !response.is_empty()
                && let Err(e) = stream.write_all(&response)
            {
                log::debug!("Write: {e}");
                break;
            }
        } else {
            let mut resp_bodies: Vec<Vec<u8>> = Vec::new();
            let mut ids = [0; 12];
            let mut combined_len = 0;
            for (i, (start, end)) in cmd_offsets.iter().enumerate() {
                let mut single = msg[*start..*end].to_vec();
                if smb2::read_u32_le(&single, 16) & smb2::SMB2_FLAGS_RELATED_OPERATIONS != 0 {
                    single[36..48].copy_from_slice(&ids);
                }
                let cmd_code = smb2::read_u16_le(&single, 12);
                log::debug!("  Compound[{i}]: cmd=0x{cmd_code:04x} len={}", single.len());
                let resp = session.handle_message(&single);
                if resp.len() > 4 {
                    if smb2::read_u32_le(&resp, 20) & smb2::SMB2_FLAGS_ASYNC_COMMAND == 0 {
                        ids.copy_from_slice(&resp[40..52]);
                    }
                    combined_len += resp.len() + 7;
                    if combined_len >= 1 << 24 {
                        return;
                    }
                    resp_bodies.push(resp[4..].to_vec());
                }
            }

            let count = resp_bodies.len();
            let mut combined = Vec::new();
            for (i, part) in resp_bodies.iter_mut().enumerate() {
                if i < count - 1 {
                    while part.len() % 8 != 0 {
                        part.push(0);
                    }
                    let next = part.len() as u32;
                    part[20..24].copy_from_slice(&next.to_le_bytes());
                }
                combined.extend_from_slice(part);
            }

            let frame_len = (combined.len() as u32).to_be_bytes();
            if let Err(e) = stream.write_all(&frame_len) {
                log::debug!("Write: {e}");
                break;
            }
            if let Err(e) = stream.write_all(&combined) {
                log::debug!("Write: {e}");
                break;
            }
        }
        if let Err(e) = stream.flush() {
            log::debug!("Flush: {e}");
            break;
        }
    }
    log::info!("Client disconnected");
}

fn compound_offsets(msg: &[u8]) -> Option<Vec<(usize, usize)>> {
    let mut parts = Vec::new();
    let mut start = 0;
    loop {
        let hdr = smb2::Smb2Header::parse(msg.get(start..)?)?;
        if parts.len() >= 256
            || (start == 0 && hdr.flags & smb2::SMB2_FLAGS_RELATED_OPERATIONS != 0)
        {
            return None;
        }
        let next = smb2::read_u32_le(msg, start + 20) as usize;
        if hdr.command == smb2::SMB2_CANCEL && (start != 0 || next != 0) {
            return None;
        }
        if next == 0 {
            parts.push((start, msg.len()));
            return Some(parts);
        }
        if next < smb2::SMB2_HEADER_SIZE || next % 8 != 0 {
            return None;
        }
        parts.push((start, start + next));
        start += next;
    }
}

#[test]
fn validate_all_compound_offsets_before_dispatch() {
    let mut msg = vec![0; 128];
    msg[..4].copy_from_slice(smb2::SMB2_MAGIC);
    msg[64..68].copy_from_slice(smb2::SMB2_MAGIC);
    for next in [1u32, 63, 65, 128, u32::MAX] {
        msg[20..24].copy_from_slice(&next.to_le_bytes());
        assert!(compound_offsets(&msg).is_none());
    }
    msg[20..24].copy_from_slice(&64u32.to_le_bytes());
    assert_eq!(compound_offsets(&msg).unwrap(), [(0, 64), (64, 128)]);
}
