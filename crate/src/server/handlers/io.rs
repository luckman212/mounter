//! SMB2 command handlers.

use super::super::session::SmbSession;
use super::super::types::ReadAhead;
use crate::sftp::{SSH_FXF_READ, SSH_FXF_WRITE};
use crate::smb2::*;

impl SmbSession {
    pub(crate) fn handle_read(&mut self, hdr: &Smb2Header, body: &[u8], out: &mut Vec<u8>) {
        if body.len() < 32 {
            self.error_response(hdr, STATUS_INVALID_PARAMETER, out);
            return;
        }
        let length = read_u32_le(body, 4) as u64;
        let offset = read_u64_le(body, 8);
        let fid = self.resolve_fid(read_u64_le(body, 16));

        if length > MAX_SMB_IO as u64 || offset.checked_add(length).is_none() {
            self.error_response(hdr, STATUS_INVALID_PARAMETER, out);
            return;
        }
        let handle = match self.handles.get_mut(&fid) {
            Some(h) => h,
            None => {
                self.error_response(hdr, STATUS_INVALID_PARAMETER, out);
                return;
            }
        };

        // Named pipe read: return buffered DCE/RPC response
        if handle.is_pipe {
            if let Some(data) = handle.pipe_response.take() {
                Self::write_read_response(hdr, &data, out);
            } else {
                self.error_response(hdr, STATUS_END_OF_FILE, out);
            }
            return;
        }

        if handle.read_handle.as_ref().is_some_and(|h| h.is_stale()) {
            self.error_response(hdr, STATUS_IO_DEVICE_ERROR, out);
            return;
        }

        // Lazy-open SFTP handle
        if handle.read_handle.is_none() {
            match self.sftp.open(&handle.path, SSH_FXF_READ, 0) {
                Ok(h) => handle.read_handle = Some(h),
                Err(e) => {
                    self.error_response(hdr, Self::sftp_status(e), out);
                    return;
                }
            }
        }

        // Try to serve from read-ahead buffer first
        if let Some(ref ra) = handle.readahead
            && ra.captured.elapsed() < std::time::Duration::from_secs(2)
            && offset >= ra.offset
            && offset + length <= ra.offset + ra.data.len() as u64
        {
            let start = (offset - ra.offset) as usize;
            let end = start + length as usize;
            let data = &ra.data[start..end];
            Self::write_read_response(hdr, data, out);
            return;
        }

        match self
            .sftp
            .read(handle.read_handle.as_ref().unwrap(), offset, length as u32)
        {
            Ok(data) if data.is_empty() && length != 0 => {
                self.error_response(hdr, STATUS_END_OF_FILE, out)
            }
            Ok(data) => {
                Self::write_read_response(hdr, &data, out);
                handle.readahead = Some(ReadAhead {
                    captured: std::time::Instant::now(),
                    data,
                    offset,
                });
            }
            Err(e) => self.error_response(hdr, Self::sftp_status(e), out),
        }
    }

    pub(crate) fn write_read_response(hdr: &Smb2Header, data: &[u8], out: &mut Vec<u8>) {
        let data_offset = SMB2_HEADER_SIZE as u16 + 16;
        let mut resp = Vec::with_capacity(16 + data.len());
        resp.extend_from_slice(&17u16.to_le_bytes()); // StructureSize
        resp.extend_from_slice(&data_offset.to_le_bytes()); // DataOffset
        resp.extend_from_slice(&(data.len() as u32).to_le_bytes()); // DataLength
        resp.extend_from_slice(&0u32.to_le_bytes()); // DataRemaining
        resp.extend_from_slice(&0u32.to_le_bytes()); // Reserved2
        resp.extend_from_slice(data);
        hdr.write_response(STATUS_SUCCESS, &resp, out);
    }

    // ── WRITE ───────────────────────────────────────────────────────

    pub(crate) fn handle_write(&mut self, hdr: &Smb2Header, body: &[u8], out: &mut Vec<u8>) {
        if body.len() < 32 {
            self.error_response(hdr, STATUS_INVALID_PARAMETER, out);
            return;
        }
        let data_offset = read_u16_le(body, 2) as usize;
        let length = read_u32_le(body, 4) as usize;
        let offset = read_u64_le(body, 8);
        let fid = self.resolve_fid(read_u64_le(body, 16));

        let data_start = data_offset.saturating_sub(SMB2_HEADER_SIZE);
        if data_start < 48 || data_start + length > body.len() {
            self.error_response(hdr, STATUS_INVALID_PARAMETER, out);
            return;
        }
        let data = &body[data_start..data_start + length];

        let is_pipe = self.handles.get(&fid).is_some_and(|h| h.is_pipe);

        if is_pipe {
            // Named pipe write: process DCE/RPC and buffer response for READ
            let rpc_out = self.handle_dcerpc(data);
            if let Some(h) = self.handles.get_mut(&fid) {
                h.pipe_response = Some(rpc_out);
            }
            // WRITE response
            let mut resp = Vec::with_capacity(16);
            resp.extend_from_slice(&17u16.to_le_bytes()); // StructureSize
            resp.extend_from_slice(&0u16.to_le_bytes()); // Reserved
            resp.extend_from_slice(&(length as u32).to_le_bytes()); // Count
            resp.extend_from_slice(&0u32.to_le_bytes()); // Remaining
            resp.extend_from_slice(&0u16.to_le_bytes()); // WriteChannelInfoOffset
            resp.extend_from_slice(&0u16.to_le_bytes()); // WriteChannelInfoLength
            hdr.write_response(STATUS_SUCCESS, &resp, out);
            return;
        }

        if length as u64 > MAX_SMB_IO as u64 || offset.checked_add(length as u64).is_none() {
            self.error_response(hdr, STATUS_INVALID_PARAMETER, out);
            return;
        }
        let handle = match self.handles.get_mut(&fid) {
            Some(h) => h,
            None => {
                self.error_response(hdr, STATUS_INVALID_PARAMETER, out);
                return;
            }
        };

        if self.read_only {
            self.error_response(hdr, STATUS_ACCESS_DENIED, out);
            return;
        }
        if handle.write_handle.is_none() {
            match self.sftp.open(&handle.path, SSH_FXF_WRITE, 0) {
                Ok(h) => handle.write_handle = Some(h),
                Err(e) => {
                    self.error_response(hdr, Self::sftp_status(e), out);
                    return;
                }
            }
        }
        // An interrupted write may already have taken effect. Never reopen by
        // pathname and replay it against a potentially different file.
        let write_result = self
            .sftp
            .write(handle.write_handle.as_ref().unwrap(), offset, data);
        let write_path = handle.path.clone();
        self.invalidate_path(&write_path);
        match write_result {
            Ok(()) => {
                let mut resp = Vec::with_capacity(16);
                resp.extend_from_slice(&17u16.to_le_bytes()); // StructureSize
                resp.extend_from_slice(&0u16.to_le_bytes()); // Reserved
                resp.extend_from_slice(&(length as u32).to_le_bytes()); // Count
                resp.extend_from_slice(&0u32.to_le_bytes()); // Remaining
                resp.extend_from_slice(&0u16.to_le_bytes()); // WriteChannelInfoOffset
                resp.extend_from_slice(&0u16.to_le_bytes()); // WriteChannelInfoLength
                resp.push(0); // Padding
                hdr.write_response(STATUS_SUCCESS, &resp, out);
            }
            Err(e) => self.error_response(hdr, Self::sftp_status(e), out),
        }
    }

    // ── QUERY_DIRECTORY ─────────────────────────────────────────────
}
