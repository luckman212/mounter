# mounter

Mount remote SSH directories in your file manager. No FUSE, no Docker, no kernel extensions.

Works on macOS and Linux.

## Install

```bash
cargo install --locked --path ./crate
```

## Quick start

```bash
mounter mount user@server:/path ~/mnt/server --read-only
mounter list
mounter unmount ~/mnt/server
```

On macOS the mount runs in the background. Use an empty mount directory.
For diagnostics add `--foreground` and press Ctrl-C to unmount.
Omit `--read-only` to enable writes. If unmount fails, close open files
and try again. The server stays up while the mount is busy.

Linux uses GIO, which selects its own mount location. The list and unmount
commands use the macOS mount table. Use the desktop file manager to eject
GIO volumes.

## Commands

```
mounter mount [user@]host:[path] <mountpoint> [opts]   Mount and serve
mounter unmount <name|path|all>            Unmount cleanly (handles busy mounts)
mounter list                               Show active mounts
```

Options:

```
  -p PORT         SSH port (default: 22)
  -i IDENTITY     SSH identity file
  -n NAME         Share name (default: host)
  --smb-port PORT Local SMB port (default: auto)
  --read-only     Reject remote writes and metadata changes
  --no-notify     Disable background directory polling
  -f, --foreground  Keep the server in the foreground
  --accept-new-host-key  Allow SSH to trust a new host key on first use
```

## How it works

```
File manager <--SMB2--> mounter (localhost) <--SFTP/SSH--> remote server
```

A single Rust binary that speaks SMB2 to your OS and SFTP v3 to the remote.
It spawns `ssh -s sftp` as a subprocess — existing SSH keys, config, and
agent just work. No kernel extensions, no privileged containers.

## Finder directory notifications

SMB2 CHANGE_NOTIFY is enabled by default, including on read-only mounts.
The first watch starts a separate SSH/SFTP session shared by all watches
on this mount. The server must allow a second SFTP session. The polling
connection closes after 15 seconds without scan requests. To turn this off,
unmount and remount with `--no-notify`.

On macOS, the bridge strips unsupported notification bits before matching
nonrecursive watches. Finder's `0xd47` request becomes `0x147` after removing
stream flags. The bridge expands this mask to `0x15f` so size and last-write
changes also trigger a modified-file notification. This applies to any local
client whose supported flags match `0x147`.
Use `RUST_LOG=info,mounter::server::notify=debug` with `--foreground` to
see requested and effective filters, detected size changes and completions.

While a client has an outstanding watch, the bridge compares directory
listings about two seconds after each completed scan. A busy server or
several watched directories can increase that delay. The bridge sends a
one-shot response, clears affected caches and waits for the client to rearm.
The local SMB connection handles cancellation, close and logoff without
waiting for the polling transport. An outstanding watch retains its last
snapshot across transport errors and retries after 6 seconds, then every
12 seconds after failed scans. Changes that cancel out during an outage
can go undetected.

- Name, type, size, timestamp, mode and ownership differences can be observed.
  Renames appear as a removal and an addition. SFTP v3 lacks a reliable file
  identity, change journal and subsecond timestamps. Short-lived changes,
  same-size edits within a second and changes before the first baseline can
  be missed. Do not use this for audit or synchronization.
- Each SMB connection allows 64 pending requests across 16 directory/scope
  combinations. A recursive scan visits at most 64 directories, including
  its root. Scans are limited to 16,384 entries and 2 MiB of relative path
  data. Over-limit requests can fail while normal file access continues.
  Recursive scans skip symbolic links.
- Watch scans have a 20-second result deadline and use a bounded queue.

### Network outages and shutdown

SSH keepalives and a background worker detect lost sessions, including
after sleep. Reconnection attempts back off from 1 to 8 seconds between
attempts. A stalled SFTP socket has a 10-second inactivity timeout. Finder
can still pause during detection, queued operations or macOS retries.
Once offline, new requests needing the remote server fail promptly while
recovery continues. Reopen files after reconnecting. Mounter never
automatically repeats a write whose outcome is uncertain.

On macOS, SIGINT and SIGTERM request a clean unmount of an automatically
mounted volume. If it's busy, close open files, leave the mounted directory
in any shells and retry. Finder eject and `mounter unmount` also cause the
server to exit after it observes the detach. A successful detach counts as
success even if the server already exited. Stop a manually started
server without a mount point separately.

A separate `mounter --mount-guard` process watches for unexpected server
exit. It checks the generated SMB username and port before each cleanup
attempt. It never forces an unmount. A busy volume or termination of both
processes can still leave a mount behind. Check `mounter list` and use
`mounter unmount <path>` if needed.

### Pre-deployment checks on macOS

Use a disposable share with a read-only pilot mount. In Finder, leave a
directory open and use a separate SSH session to create, append to, rename
and delete files there, allowing several seconds between changes. Check
that Finder refreshes without navigating away. Repeat with two windows,
a large directory, and after sleep/wake and a VPN interruption. Verify that
ordinary reads and notifications recover without remounting. Test Ctrl-C,
SIGTERM and Finder eject on separate mounts. After each, check that
`mounter list` no longer shows the share. Test
writable workflows separately with backups before enabling them for users.

## Safety and limitations

- Use a trusted single-user machine. The unsigned SMB listener binds to
  `127.0.0.1`. It checks a random username during session setup, but anyone
  who sees that username in process arguments or mount information may
  be able to use the share. Never forward the port.
- Prefer a dedicated, restricted SFTP account. The bridge checks canonical
  parent paths and rejects symlinks on open. A remote path can still change
  between checks and use. Enforce isolation and read-only access on the
  server when required.
- Start with disposable files. Open handles may fail after an SSH drop.
  Reopen the file and verify its contents before retrying. A failed write
  may already have changed part of the file. The bridge does not replay it.
- Byte-range locks are unsupported. Flush of a written handle requires
  `fsync@openssh.com`. Avoid databases and concurrent editing. Directory
  and attribute caches can lag external changes. Free space is estimated
  using fixed values. Some macOS metadata names are filtered.
- Share names accept ASCII letters, digits, dots, hyphens and underscores.
  Use `-n` to override the default name.

## Requirements

- macOS or Linux
- SSH key auth to your remote server

## Development

```bash
cd crate
cargo test --locked
# Optional integration test with the local OpenSSH sftp-server executable
cargo test --locked --lib local_openssh -- --ignored
cargo bench         # criterion benchmarks for hot paths
```

## License

Apache 2.0
