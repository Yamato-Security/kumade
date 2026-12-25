// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5
//
// Unless explicitly acquired and licensed from Licensor under another license, the contents of this
// file are subject to the Reciprocal Public License ("RPL") Version 1.5, or subsequent versions as
// allowed by the RPL, and You may not copy or use this file in either source code or executable
// form, except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS" basis, WITHOUT WARRANTY
// OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR HEREBY DISCLAIMS ALL SUCH WARRANTIES,
// INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
// PURPOSE, QUIET ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language governing rights
// and limitations under the RPL.

//! Direct SFTP payload streaming. Completed objects are never reopened or replaced.
use crate::{collect, model::*, paths, raw::RawVolume};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use flate2::{Compression, write::GzEncoder};
use russh::{
    client,
    keys::{HashAlg, PublicKeyOrCertificate},
};
use russh_sftp::{
    client::{RawSftpSession, error::Error as SftpError, rawsession::PendingWrite},
    protocol::{FileAttributes, OpenFlags, Packet, SftpHandle, StatusCode},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(clap::Args, Clone, Debug, Default)]
pub struct Args {
    /// Stream evidence to this SFTP host (no local payload copies)
    #[arg(short = 'F', long, value_name = "HOST", conflicts_with = "output")]
    pub sftp: Option<String>,
    /// Temporary upload-only account name
    #[arg(long, requires = "sftp")]
    pub sftp_user: Option<String>,
    /// Required pinned SSH host-key fingerprint, e.g. SHA256:... from the server administrator
    #[arg(long, requires = "sftp")]
    pub sftp_host_key: Option<String>,
    /// SFTP port (default: 22)
    #[arg(long, requires="sftp", value_parser=clap::value_parser!(u16).range(1..))]
    pub sftp_port: Option<u16>,
    /// Pre-provisioned upload directory inside the server chroot (default: /incoming)
    #[arg(long, requires = "sftp")]
    pub sftp_directory: Option<String>,
    /// Read the password from the first stdin line instead of a hidden terminal prompt
    #[arg(long, requires = "sftp")]
    pub sftp_password_stdin: bool,
    /// Per-operation network deadline in seconds (default: 60)
    #[arg(long, requires="sftp", value_parser=clap::value_parser!(u64).range(1..=3600))]
    pub sftp_timeout: Option<u64>,
    /// Maximum reconnect attempts per collection with a resume-capable receiver (default: 3)
    #[arg(long, requires="sftp", value_parser=clap::value_parser!(u8).range(0..=30))]
    pub sftp_retries: Option<u8>,
    /// Disable gzip payload compression (sparse zero ranges will use network bandwidth)
    #[arg(long, requires = "sftp")]
    pub sftp_no_compression: bool,
}
impl Args {
    pub fn validate(&self) -> Result<()> {
        if let Some(host) = &self.sftp {
            ensure!(
                !crate::ui::background_enabled() || self.sftp_password_stdin,
                "--background with --sftp requires --sftp-password-stdin"
            );
            ensure!(
                !host.is_empty()
                    && !host.chars().any(char::is_control)
                    && !host.contains('@')
                    && !host.contains('/'),
                "Use a host name/address, without credentials or a URL, for --sftp"
            );
            let user = self
                .sftp_user
                .as_deref()
                .context("--sftp requires --sftp-user")?;
            ensure!(
                !user.is_empty() && !user.chars().any(char::is_control),
                "Invalid SFTP user name"
            );
            let pin = self
                .sftp_host_key
                .as_deref()
                .context("--sftp requires --sftp-host-key SHA256:...")?;
            let decoded = STANDARD_NO_PAD.decode(
                pin.strip_prefix("SHA256:")
                    .context("Host key must use SHA256:...")?,
            )?;
            ensure!(
                decoded.len() == 32,
                "Host-key fingerprint must contain a SHA-256 digest"
            );
            let directory = self.directory();
            ensure!(
                directory.starts_with('/')
                    && !directory.contains('\\')
                    && !directory.contains('%')
                    && !directory.chars().any(char::is_control)
                    && directory.split('/').all(|x| x != ".." && x != "."),
                "Use an absolute SFTP directory without parent components or controls"
            );
        }
        Ok(())
    }
    pub fn directory(&self) -> &str {
        self.sftp_directory
            .as_deref()
            .unwrap_or("/incoming")
            .trim_end_matches('/')
    }
    pub fn password(&self) -> Result<Zeroizing<String>> {
        let password = if self.sftp_password_stdin {
            // A terminal would echo the typed password; the hidden prompt is for that.
            ensure!(
                !std::io::stdin().is_terminal(),
                "--sftp-password-stdin expects a piped password; omit it to use the hidden prompt"
            );
            let mut bytes = Zeroizing::new(Vec::new());
            let mut input = std::io::stdin().lock();
            for _ in 0..4097 {
                let mut b = [0];
                if input.read(&mut b)? == 0 || b[0] == b'\n' {
                    break;
                }
                bytes.push(b[0]);
            }
            ensure!(bytes.len() <= 4096, "SFTP password line exceeds 4096 bytes");
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
            Zeroizing::new(String::from_utf8(bytes.to_vec()).context("Password must be UTF-8")?)
        } else {
            ensure!(
                std::io::stdin().is_terminal(),
                "Use --sftp-password-stdin for noninteractive authentication"
            );
            Zeroizing::new(rpassword::prompt_password(
                crate::ui::green_diagnostic_label("Temporary SFTP password: "),
            )?)
        };
        ensure!(
            !password.is_empty() && !password.contains('\0'),
            "Empty/NUL SFTP passwords are not accepted"
        );
        Ok(password)
    }
}

pub trait RemoteWrite: Write + Send {
    fn finish(self: Box<Self>) -> Result<()>;
}
pub trait Store: Send + Sync {
    fn create(&self, name: &str, mode: u32) -> Result<Box<dyn RemoteWrite>>;
    /// Object stores may publish acquisition progress before the journal closes.
    fn checkpoint(&self, _record: &Record, _object: Option<&Object>) -> Result<()> {
        Ok(())
    }
}
struct HostPin(String);
impl client::Handler for HostPin {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(key.certificate().is_none()
            && key.public_key().fingerprint(HashAlg::Sha256).to_string() == self.0)
    }
}
pub(crate) const STREAM_OPEN: &str = "stream-open@kumade";

// On pre-SP1 Windows 7, Tokio's socket creation fails with WSAEPROTOTYPE
// before the first packet. std retries the unsupported no-inherit flag and
// clears inheritance on the handle itself. Keep DNS and the blocking connect
// off the async worker, with one deadline shared by all resolved addresses.
#[cfg(any(target_vendor = "win7", test))]
async fn legacy_client_socket(
    address: (&str, u16),
    timeout: Duration,
) -> io::Result<tokio::net::TcpStream> {
    let started = std::time::Instant::now();
    let mut last = io::Error::new(io::ErrorKind::InvalidInput, "No SFTP host addresses");
    for addr in tokio::net::lookup_host(address).await? {
        let result = tokio::task::spawn_blocking(move || {
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::net::TcpStream::connect_timeout(&addr, remaining)
        })
        .await?;
        match result {
            Ok(stream) => {
                stream.set_nonblocking(true)?;
                stream.set_nodelay(true)?;
                return tokio::net::TcpStream::from_std(stream);
            }
            Err(error) => last = error,
        }
    }
    Err(last)
}

struct Network {
    runtime: Arc<tokio::runtime::Runtime>,
    raw: Arc<RawSftpSession>,
    session: Mutex<Option<client::Handle<HostPin>>>,
    timeout: Duration,
    broken: AtomicBool,
    resumable: bool,
}
impl Network {
    fn connect(
        runtime: &Arc<tokio::runtime::Runtime>,
        args: &Args,
        password: &str,
        timeout: Duration,
        reconnect: bool,
    ) -> Result<Arc<Self>> {
        let (session, raw, resumable) = runtime.block_on(async {
            tokio::time::timeout(timeout, async {
                let config = client::Config {
                    keepalive_interval: Some(Duration::from_secs(15)),
                    keepalive_max: 3,
                    // russh leaves Nagle's algorithm on by default. Every SFTP
                    // request is a small trailing segment after its payload, so
                    // the delayed-ACK interaction costs tens of milliseconds per
                    // request; OpenSSH's own clients disable it as well.
                    nodelay: true,
                    ..Default::default()
                };
                let address = (
                    args.sftp.as_deref().context("Missing SFTP host")?,
                    args.sftp_port.unwrap_or(22),
                );
                let pin = HostPin(args.sftp_host_key.clone().context("Missing host pin")?);
                #[cfg(not(target_vendor = "win7"))]
                let connection = client::connect(Arc::new(config), address, pin);
                #[cfg(target_vendor = "win7")]
                let connection = client::connect_stream(
                    Arc::new(config),
                    legacy_client_socket(address, timeout)
                        .await
                        .context("SFTP connection failed")?,
                    pin,
                );
                let mut session = connection
                    .await
                    .context("SSH connection/host-key verification failed")?;
                ensure!(
                    session
                        .authenticate_password(
                            args.sftp_user.as_deref().context("Missing SFTP user")?,
                            password
                        )
                        .await?
                        .success(),
                    "SFTP password authentication failed"
                );
                let mut channel = session.channel_open_session().await?;
                channel.request_subsystem(true, "sftp").await?;
                loop {
                    match channel.wait().await {
                        Some(russh::ChannelMsg::Success) => break,
                        Some(russh::ChannelMsg::Failure) | None => {
                            bail!("Server refused the SFTP subsystem")
                        }
                        _ => {}
                    }
                }
                let raw = RawSftpSession::new_with_config(
                    channel.into_stream(),
                    russh_sftp::client::Config {
                        request_timeout_secs: timeout.as_secs(),
                        ..Default::default()
                    },
                );
                let version = raw.init().await?;
                ensure!(
                    version.version == 3 && version.extensions.contains_key("fsync@openssh.com"),
                    "SFTP v3 with fsync@openssh.com is required"
                );
                let resumable = version
                    .extensions
                    .get(STREAM_OPEN)
                    .is_some_and(|v| v == "1");
                if reconnect {
                    ensure!(
                        resumable,
                        "Receiver no longer advertises the negotiated resume extension"
                    );
                } else {
                    protection_probe(&raw, args.directory()).await?;
                }
                Ok::<_, anyhow::Error>((session, Arc::new(raw), resumable))
            })
            .await
            .context("SFTP connection/protection probe timed out")?
        })?;
        Ok(Arc::new(Self {
            runtime: runtime.clone(),
            raw,
            session: Mutex::new(Some(session)),
            timeout,
            broken: AtomicBool::new(false),
            resumable,
        }))
    }

    fn wait<T>(
        &self,
        future: impl std::future::Future<Output = std::result::Result<T, SftpError>>,
    ) -> std::result::Result<T, SftpError> {
        if self.broken.load(Ordering::Acquire) {
            return Err(SftpError::IO("SFTP connection closed".into()));
        }
        let result = self.runtime.block_on(async {
            tokio::time::timeout(self.timeout, future)
                .await
                .unwrap_or(Err(SftpError::Timeout))
        });
        if result.as_ref().is_err_and(transport_error) {
            self.mark_broken();
        }
        result
    }
    fn mark_broken(&self) {
        if !self.broken.swap(true, Ordering::AcqRel) {
            let _ = self.raw.close_session();
            if let Ok(mut session) = self.session.lock()
                && let Some(session) = session.take()
            {
                self.runtime.spawn(async move {
                    let _ = session
                        .disconnect(
                            russh::Disconnect::ByApplication,
                            "SFTP connection lost",
                            "en",
                        )
                        .await;
                });
            }
        }
    }
}
fn transport_error(error: &SftpError) -> bool {
    match error {
        SftpError::IO(_) | SftpError::Timeout => true,
        SftpError::UnexpectedBehavior(message) => {
            matches!(message.as_str(), "session closed" | "sender dropped")
                || message.starts_with("RecvError:")
                || message.starts_with("SendError:")
        }
        SftpError::Status(s) => matches!(
            s.status_code,
            StatusCode::NoConnection | StatusCode::ConnectionLost
        ),
        _ => false,
    }
}

struct Link {
    network: Arc<Network>,
    attempts: u8,
}
struct ConnectionPool {
    state: Mutex<Link>,
    runtime: Arc<tokio::runtime::Runtime>,
    args: Args,
    password: Option<Zeroizing<String>>,
    timeout: Duration,
    retries: u8,
}
impl ConnectionPool {
    /// Only one worker reconnects. Other open streams attach to that same new connection.
    fn connection(&self) -> Result<Arc<Network>> {
        let mut link = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("SFTP connection lock"))?;
        if !link.network.broken.load(Ordering::Acquire) {
            return Ok(link.network.clone());
        }
        let password = self
            .password
            .as_ref()
            .context("Receiver resume is unavailable or disabled")?;
        let mut last = anyhow::anyhow!("SFTP connection lost");
        let mut delay = 1;
        while link.attempts < self.retries {
            link.attempts += 1;
            crate::ui::diagnostic(format_args!(
                "SFTP connection lost. Reconnecting (attempt {}/{})...",
                link.attempts, self.retries
            ));
            std::thread::sleep(Duration::from_secs(delay));
            match Network::connect(&self.runtime, &self.args, password, self.timeout, true) {
                Ok(network) => {
                    link.network = network.clone();
                    return Ok(network);
                }
                Err(e) => last = e,
            }
            delay = (delay * 2).min(8);
        }
        Err(last.context("SFTP reconnect budget exhausted; check the receiver receipt before starting another collection"))
    }
    fn attach(&self, key: &StreamKey) -> Result<(Arc<Network>, Option<SftpHandle>, u64)> {
        loop {
            let network = self.connection()?;
            match key.attach(&network) {
                Ok((handle, offset)) => return Ok((network, handle, offset)),
                Err(e) if e.downcast_ref::<SftpError>().is_some_and(transport_error) => {
                    network.mark_broken()
                }
                Err(e) => return Err(e),
            }
        }
    }
}
struct StreamKey {
    path: String,
    secret: Zeroizing<[u8; 32]>,
}
impl StreamKey {
    /// The receiver atomically revokes the old handle on attachment. It never permits
    /// truncation, reads, or writes below the accepted offset.
    fn attach(&self, network: &Network) -> Result<(Option<SftpHandle>, u64)> {
        let mut request = self.secret.to_vec();
        request.extend_from_slice(self.path.as_bytes());
        let reply = match network.wait(network.raw.extended(STREAM_OPEN, request))? {
            Packet::ExtendedReply(reply) => reply,
            Packet::Status(status) => return Err(SftpError::Status(status).into()),
            _ => bail!("Unexpected reply to SFTP stream attachment"),
        };
        ensure!(
            reply.data.len() >= 9,
            "Truncated SFTP stream attachment reply"
        );
        let offset = u64::from_be_bytes(reply.data[1..9].try_into()?);
        let handle = match (reply.data[0], &reply.data[9..]) {
            (0, h) if (1..=64).contains(&h.len()) => Some(h.to_vec().into()),
            (1, []) => None,
            _ => bail!("Invalid SFTP stream attachment reply"),
        };
        Ok((handle, offset))
    }
}

/// Each 32 KiB piece stays in memory until the oldest pending write is acknowledged.
/// At most 16 pieces per open object can need replay, including ambiguous writes.
const REQUEST_BYTES: usize = 32 * 1024;
const IN_FLIGHT: usize = 16;
struct Piece {
    offset: u64,
    data: Vec<u8>,
    ack: Option<PendingWrite>,
}
struct NetworkFile {
    pool: Arc<ConnectionPool>,
    connection: Arc<Network>,
    key: Option<StreamKey>,
    handle: SftpHandle,
    confirmed: u64,
    end: u64,
    buffer: Vec<u8>,
    pieces: VecDeque<Piece>,
    failed: bool,
}
/// Verify that the peer still holds every acknowledged byte and only discard
/// bytes it confirms. The remaining pieces belong to the new SFTP session.
fn resume_window(
    pieces: &mut VecDeque<Piece>,
    confirmed: u64,
    end: u64,
    accepted: u64,
) -> Result<()> {
    ensure!(
        (confirmed..=end).contains(&accepted),
        "Receiver offset {accepted} outside retained SFTP window {confirmed}..={end}"
    );
    while pieces
        .front()
        .is_some_and(|p| p.offset + p.data.len() as u64 <= accepted)
    {
        pieces.pop_front();
    }
    if let Some(piece) = pieces.front_mut()
        && piece.offset < accepted
    {
        piece.data.drain(..(accepted - piece.offset) as usize);
        piece.offset = accepted;
    }
    for piece in pieces {
        piece.ack = None;
    }
    Ok(())
}
impl NetworkFile {
    /// Reattach after a transport failure. A sealed object only acknowledges an
    /// ambiguous CLOSE; a peer must never seal an object while it is being written.
    fn recover(&mut self, closing: bool) -> Result<bool> {
        let key = self
            .key
            .as_ref()
            .context("SFTP connection lost; automatic resume is unavailable")?;
        let (next, handle, offset) = self.pool.attach(key)?;
        resume_window(&mut self.pieces, self.confirmed, self.end, offset)?;
        self.confirmed = offset;
        self.connection = next;
        if let Some(handle) = handle {
            self.handle = handle;
            return Ok(false);
        }
        ensure!(
            closing && self.end == offset,
            "Unexpected sealed SFTP stream"
        );
        Ok(true)
    }
    fn recover_error(&mut self, error: SftpError, closing: bool) -> Result<bool> {
        if !self.connection.broken.load(Ordering::Acquire) && !transport_error(&error) {
            return Err(error.into());
        }
        self.connection.mark_broken();
        self.recover(closing)
    }
    /// Send missing pieces, then release acknowledgements from the front. A dropped
    /// acknowledgement may already have reached disk, so ask before retransmitting.
    fn pump(&mut self, keep: usize) -> Result<()> {
        loop {
            let mut error = None;
            for piece in &mut self.pieces {
                if piece.ack.is_none() {
                    match self.connection.raw.write_nowait(
                        self.handle.as_bytes(),
                        piece.offset,
                        &piece.data,
                    ) {
                        Ok(ack) => piece.ack = Some(ack),
                        Err(e) => {
                            error = Some(e);
                            break;
                        }
                    }
                }
            }
            if let Some(e) = error {
                self.recover_error(e, false)?;
                continue;
            }
            if self.pieces.len() <= keep {
                return Ok(());
            }
            let first = self.pieces.front_mut().expect("pending write");
            let ack = first.ack.take().expect("write submitted");
            match self.connection.wait(ack) {
                Ok(_) => {
                    self.confirmed = first.offset + first.data.len() as u64;
                    self.pieces.pop_front();
                }
                Err(e) => {
                    self.recover_error(e, false)?;
                }
            }
        }
    }
    fn send_piece(&mut self, keep: usize) -> Result<()> {
        if !self.buffer.is_empty() {
            let data = std::mem::replace(&mut self.buffer, Vec::with_capacity(REQUEST_BYTES));
            let offset = self.end;
            self.end = offset
                .checked_add(data.len() as u64)
                .context("SFTP offset overflow")?;
            self.pieces.push_back(Piece {
                offset,
                data,
                ack: None,
            });
        }
        self.pump(keep)
    }
    fn sync(&mut self) -> Result<()> {
        self.send_piece(0)?;
        loop {
            match self
                .connection
                .wait(self.connection.raw.fsync(&self.handle))
            {
                Ok(_) => return Ok(()),
                Err(e) => {
                    self.recover_error(e, false)?;
                }
            }
        }
    }
    fn check(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("Previous SFTP write failed"));
        }
        Ok(())
    }
    fn checked<T>(&mut self, result: Result<T>) -> io::Result<T> {
        result.map_err(|e| {
            self.failed = true;
            io::Error::other(format!("{e:#}"))
        })
    }
}
impl Write for NetworkFile {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.check()?;
        let n = data.len().min(REQUEST_BYTES - self.buffer.len());
        self.buffer.extend_from_slice(&data[..n]);
        if self.buffer.len() == REQUEST_BYTES {
            let result = self.send_piece(IN_FLIGHT - 1);
            self.checked(result)?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        let result = self.sync();
        self.checked(result)
    }
}
impl RemoteWrite for NetworkFile {
    fn finish(mut self: Box<Self>) -> Result<()> {
        self.flush()?;
        loop {
            match self
                .connection
                .wait(self.connection.raw.close(&self.handle))
            {
                Ok(_) => return Ok(()),
                Err(e) => {
                    if self.recover_error(e, true)? {
                        return Ok(());
                    }
                }
            }
        }
    }
}
struct NetworkStore {
    pool: Arc<ConnectionPool>,
}
impl Store for NetworkStore {
    fn create(&self, name: &str, mode: u32) -> Result<Box<dyn RemoteWrite>> {
        validate_object_name(name)?;
        let path = format!("{}/{}", self.pool.args.directory(), name);
        let (connection, key, handle) = if self.pool.retries > 0 {
            let key = StreamKey {
                path,
                secret: Zeroizing::new(rand::random()),
            };
            let (connection, handle, offset) = self.pool.attach(&key)?;
            ensure!(
                offset == 0,
                "Receiver returned an existing stream for a new upload"
            );
            (
                connection,
                Some(key),
                handle.context("Receiver returned a sealed stream for a new upload")?,
            )
        } else {
            let connection = self.pool.connection()?;
            let handle = connection
                .wait(connection.raw.open(
                    path,
                    OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
                    FileAttributes {
                        permissions: Some(mode),
                        ..Default::default()
                    },
                ))?
                .handle;
            (connection, None, handle)
        };
        Ok(Box::new(NetworkFile {
            pool: self.pool.clone(),
            connection,
            key,
            handle,
            confirmed: 0,
            end: 0,
            buffer: Vec::with_capacity(REQUEST_BYTES),
            pieces: VecDeque::new(),
            failed: false,
        }))
    }
}
fn denied<T>(result: std::result::Result<T, SftpError>, operation: &str) -> Result<()> {
    match result {
        Err(SftpError::Status(s))
            if matches!(
                s.status_code,
                StatusCode::PermissionDenied | StatusCode::OpUnsupported
            ) =>
        {
            Ok(())
        }
        _ => bail!(
            "Upload-only server protection failed: {operation} was allowed or not explicitly denied"
        ),
    }
}
async fn protection_probe(raw: &RawSftpSession, directory: &str) -> Result<()> {
    let path = format!("{directory}/probe-{}", uuid::Uuid::new_v4());
    let other = format!("{path}-other");
    let handle = raw
        .open(
            path.clone(),
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
            FileAttributes {
                permissions: Some(0o777),
                ..Default::default()
            },
        )
        .await?
        .handle;
    raw.write(
        &handle,
        0,
        b"Kumade upload-only permission probe\n".to_vec(),
    )
    .await?;
    let attrs = FileAttributes {
        permissions: Some(0o600),
        ..Default::default()
    };
    denied(raw.fsetstat(&handle, attrs.clone()).await, "fsetstat")?;
    raw.fsync(&handle).await?;
    raw.close(&handle).await?;
    denied(
        raw.open(path.clone(), OpenFlags::READ, FileAttributes::default())
            .await,
        "read/reopen",
    )?;
    denied(
        raw.open(
            path.clone(),
            OpenFlags::WRITE | OpenFlags::TRUNCATE,
            FileAttributes::default(),
        )
        .await,
        "truncate/reopen",
    )?;
    denied(raw.setstat(path.clone(), attrs).await, "chmod/setstat")?;
    denied(raw.remove(path.clone()).await, "remove")?;
    denied(raw.rename(path.clone(), other.clone()).await, "rename")?;
    denied(
        raw.posix_rename(path.clone(), other.clone()).await,
        "posix-rename",
    )?;
    denied(raw.hardlink(path.clone(), other.clone()).await, "hardlink")?;
    denied(raw.symlink(other.clone(), path.clone()).await, "symlink")?;
    denied(raw.opendir(directory.to_owned()).await, "directory listing")?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Object {
    pub name: String,
    pub relative_path: String,
    pub encoding: String,
    pub logical_bytes: u64,
    pub logical_sha256: String,
    pub stored_bytes: u64,
    pub stored_sha256: String,
}
/// The remote object is created on the first stored byte (or at `finish` for an
/// empty object), so a source that turns out to be absent leaves nothing behind.
struct Counted {
    sink: Option<Box<dyn RemoteWrite>>,
    pending: Option<(Arc<dyn Store>, String)>,
    hash: Sha256,
    bytes: u64,
}
impl Counted {
    fn sink(&mut self) -> io::Result<&mut Box<dyn RemoteWrite>> {
        if self.sink.is_none() {
            let (store, name) = self
                .pending
                .take()
                .ok_or_else(|| io::Error::other("Remote object was discarded"))?;
            let sink = store
                .create(&name, 0)
                .map_err(|e| io::Error::other(format!("{e:#}")))?;
            self.sink = Some(sink);
        }
        Ok(self.sink.as_mut().expect("created sink"))
    }
}
impl Write for Counted {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = self.sink()?.write(b)?;
        self.hash.update(&b[..n]);
        self.bytes = self
            .bytes
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other("Stored byte count overflow"))?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        match self.sink.as_mut() {
            Some(sink) => sink.flush(),
            None => Ok(()),
        }
    }
}
enum Encoded {
    Plain(Counted),
    Gzip(Box<GzEncoder<Counted>>),
}
struct Upload {
    encoded: Encoded,
    logical: Sha256,
    bytes: u64,
    name: String,
    relative: String,
}
impl Write for Upload {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = match &mut self.encoded {
            Encoded::Plain(w) => w.write(b)?,
            Encoded::Gzip(w) => w.write(b)?,
        };
        self.logical.update(&b[..n]);
        self.bytes = self
            .bytes
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other("Logical byte count overflow"))?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.encoded {
            Encoded::Plain(w) => w.flush(),
            Encoded::Gzip(w) => w.flush(),
        }
    }
}
impl Upload {
    fn finish(self) -> Result<Object> {
        let gzip = matches!(&self.encoded, Encoded::Gzip(_));
        let mut stored = match self.encoded {
            Encoded::Plain(w) => w,
            Encoded::Gzip(w) => w.finish()?,
        };
        // An empty source still becomes an (empty) exclusive remote object.
        stored.sink()?;
        stored.sink.take().context("Missing SFTP sink")?.finish()?;
        Ok(Object {
            name: self.name,
            relative_path: self.relative,
            encoding: if gzip { "gzip" } else { "none" }.into(),
            logical_bytes: self.bytes,
            logical_sha256: hex(&self.logical.finalize()),
            stored_bytes: stored.bytes,
            stored_sha256: hex(&stored.hash.finalize()),
        })
    }
    /// Abandon an upload before any byte reached the server: no remote object
    /// is created, so an absent source is not represented by a stub object.
    fn discard(self) -> Result<()> {
        ensure!(
            self.bytes == 0,
            "Cannot discard a partially streamed object"
        );
        let created = match self.encoded {
            Encoded::Plain(counted) => counted.sink.is_some(),
            Encoded::Gzip(mut encoder) => {
                // Drop writes the gzip trailer; without a pending object that
                // write fails harmlessly instead of creating the object late.
                encoder.get_mut().pending = None;
                encoder.get_ref().sink.is_some()
            }
        };
        ensure!(!created, "Remote object already exists; cannot discard");
        Ok(())
    }
}

pub struct Target {
    store: Arc<dyn Store>,
    id: String,
    delivery_kind: &'static str,
    gzip: bool,
    objects: Mutex<BTreeMap<String, Object>>,
    journal: Mutex<Option<Upload>>,
    publishing: AtomicBool,
}
impl Target {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn from_store(store: Arc<dyn Store>, gzip: bool) -> Result<Arc<Self>> {
        Self::new_delivery(store, gzip, uuid::Uuid::new_v4(), "KumadeSftpDelivery")
    }
    pub(crate) fn new_delivery(
        store: Arc<dyn Store>,
        gzip: bool,
        id: uuid::Uuid,
        delivery_kind: &'static str,
    ) -> Result<Arc<Self>> {
        let id = id.to_string();
        let target = Arc::new(Self {
            delivery_kind,
            store,
            id,
            gzip,
            objects: Mutex::default(),
            journal: Mutex::new(None),
            publishing: AtomicBool::new(false),
        });
        *target
            .journal
            .lock()
            .map_err(|_| anyhow::anyhow!("SFTP journal lock"))? =
            Some(target.begin("journal.jsonl".into(), "RemoteJournal.jsonl".into(), false)?);
        target.event(&serde_json::json!({"Event":"Start","DeliveryId":target.id,"StartedUtc":utc_now(),"PayloadReadback":"PendingTrustedServerVerification"}))?;
        Ok(target)
    }
    pub fn connect(args: &Args, password: Zeroizing<String>) -> Result<Arc<Self>> {
        args.validate()?;
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?,
        );
        let timeout = Duration::from_secs(args.sftp_timeout.unwrap_or(60));
        let network = Network::connect(&runtime, args, &password, timeout, false)?;
        let retries = if network.resumable {
            args.sftp_retries.unwrap_or(3)
        } else {
            0
        };
        if retries == 0 {
            crate::ui::diagnostic(
                "SFTP automatic resume is disabled or unavailable on this receiver.",
            );
        }
        let pool = Arc::new(ConnectionPool {
            state: Mutex::new(Link {
                network,
                attempts: 0,
            }),
            password: (retries > 0).then_some(password),
            runtime,
            args: args.clone(),
            timeout,
            retries,
        });
        Self::from_store(Arc::new(NetworkStore { pool }), !args.sftp_no_compression)
    }
    fn begin(&self, suffix: String, relative: String, gzip: bool) -> Result<Upload> {
        let name = format!("{}-{suffix}", self.id);
        validate_object_name(&name)?;
        let counted = Counted {
            sink: None,
            pending: Some((self.store.clone(), name.clone())),
            hash: Sha256::new(),
            bytes: 0,
        };
        Ok(Upload {
            encoded: if gzip {
                Encoded::Gzip(Box::new(GzEncoder::new(counted, Compression::fast())))
            } else {
                Encoded::Plain(counted)
            },
            logical: Sha256::new(),
            bytes: 0,
            name,
            relative,
        })
    }
    fn event(&self, value: &impl Serialize) -> Result<()> {
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| anyhow::anyhow!("SFTP journal poisoned"))?;
        let journal = guard.as_mut().context("SFTP journal is closed")?;
        serde_json::to_writer(&mut *journal, value)?;
        journal.write_all(b"\n")?;
        journal.flush()?;
        Ok(())
    }
    pub fn checkpoint(&self, record: &Record) -> Result<()> {
        let object = self
            .objects
            .lock()
            .map_err(|_| anyhow::anyhow!("SFTP inventory poisoned"))?
            .get(&record.observation_id)
            .cloned();
        self.store.checkpoint(record, object.as_ref())?;
        self.event(&serde_json::json!({"Event":"Acquisition","Record":record,"Object":object}))
    }
    fn retain(&self, id: String, object: Object) -> Result<()> {
        self.objects
            .lock()
            .map_err(|_| anyhow::anyhow!("SFTP inventory poisoned"))?
            .insert(id, object);
        Ok(())
    }
    /// Main may have already uploaded volatile evidence before VSS/disk discovery.
    pub fn upload_early(&self, capture: &crate::early::Capture) -> Result<()> {
        let digest = crate::collect::hash_file(&capture.path().join("Seal.json"))?.1;
        let exists = self
            .objects
            .lock()
            .map_err(|_| anyhow::anyhow!("SFTP object lock"))?
            .get("metadata:Early/Seal.json")
            .cloned();
        if let Some(object) = exists {
            ensure!(
                object.logical_sha256 == digest,
                "Early evidence changed after upload"
            );
            return Ok(());
        }
        self.upload_tree(capture.path(), "Early")
    }
    pub fn require_object(&self, path: &str, bytes: u64, digest: &str) -> Result<()> {
        let objects = self
            .objects
            .lock()
            .map_err(|_| anyhow::anyhow!("SFTP object lock"))?;
        let object = objects
            .values()
            .find(|o| o.relative_path == path)
            .context("Missing transferred RAM payload")?;
        ensure!(
            object.logical_bytes == bytes && object.logical_sha256 == digest,
            "Transferred RAM payload differs from capture"
        );
        Ok(())
    }
    pub fn upload_tree(&self, root: &Path, prefix: &str) -> Result<()> {
        for entry in walkdir::WalkDir::new(root).follow_links(false) {
            let entry = entry?;
            if entry.file_type().is_dir() {
                continue;
            }
            ensure!(
                entry.file_type().is_file() && !crate::platform::is_reparse_directory(entry.path()),
                "Unsafe staged metadata"
            );
            let relative = paths::relative_text(entry.path().strip_prefix(root)?)?;
            let logical = if prefix.is_empty() {
                relative
            } else {
                format!("{prefix}/{relative}")
            };
            let suffix = format!("meta-{}", uuid::Uuid::new_v4());
            let compress = logical == "Early/Memory/Memory.dmp" && self.gzip;
            let mut upload = self.begin(suffix, logical.clone(), compress)?;
            let mut input = crate::platform::open_source(entry.path())?;
            crate::platform::validate_open_file(&input, &crate::platform::canonicalize(root)?)?;
            io::copy(&mut input, &mut upload)?;
            let object = upload.finish()?;
            self.event(&serde_json::json!({"Event":"Metadata","Object":object}))?;
            self.retain(format!("metadata:{logical}"), object)?;
        }
        Ok(())
    }
    pub fn publish(&self, root: &Path, summary: &Summary) -> Result<(String, String)> {
        self.publish_with_size(root, summary)
            .map(|(name, digest, _)| (name, digest))
    }

    pub fn publish_with_size(
        &self,
        root: &Path,
        summary: &Summary,
    ) -> Result<(String, String, u64)> {
        ensure!(
            !self.publishing.swap(true, Ordering::SeqCst),
            "Delivery publication already attempted; in-place retries are refused"
        );
        self.upload_tree(root, "")?;
        self.finish_delivery(
            self.delivery_kind,
            &root
                .file_name()
                .context("Missing collection name")?
                .to_string_lossy(),
            &summary.completeness,
            Some(summary),
        )
    }

    #[cfg(any(windows, target_os = "linux", test))]
    pub(crate) fn send_partition<V: Serialize>(
        &self,
        input: &mut impl Read,
        report: &mut crate::forensic_copy::Report<V, String>,
        quiet: bool,
    ) -> Result<(String, String)> {
        ensure!(
            !self.publishing.swap(true, Ordering::SeqCst),
            "Delivery already started"
        );
        let collection = paths::run_name(&report.computer, &report.started_utc)?;
        self.event(&serde_json::json!({"Event":"BeginPartitionImage","Image":report.image,"Source":report.source,"ExpectedBytes":report.expected_bytes}))?;
        let mut image = self.begin("payload-partition".into(), report.image.clone(), self.gzip)?;
        let bar = crate::ui::progress_bar(report.expected_bytes, quiet);
        let copied = crate::forensic_copy::copy_exact(
            input,
            &mut image,
            report.expected_bytes,
            &mut report.bytes_copied,
            None,
            |bytes| bar.set_position(bytes),
        );
        bar.finish_and_clear();
        copied?;
        let object = image
            .finish()
            .context("Partition upload was not acknowledged")?;
        ensure!(
            object.logical_bytes == report.expected_bytes,
            "Partition upload length mismatch"
        );
        report.acquired_sha256 = Some(object.logical_sha256.clone());
        report.finished_utc = Some(utc_now());
        report.status = "Transferred".into();
        self.retain("partition".into(), object)?;
        let mut metadata =
            self.begin("meta-partition".into(), "ForensicCopy.json".into(), false)?;
        serde_json::to_writer_pretty(&mut metadata, report)?;
        self.retain("report".into(), metadata.finish()?)?;
        self.finish_delivery(
            crate::forensic_copy::SFTP_KIND,
            &collection,
            "Transferred",
            None,
        )
        .map(|(name, digest, _)| (name, digest))
    }

    fn finish_delivery(
        &self,
        kind: &str,
        collection: &str,
        state: &str,
        summary: Option<&Summary>,
    ) -> Result<(String, String, u64)> {
        self.event(
            &serde_json::json!({"Event":"End","FinishedUtc":utc_now(),"AcquisitionState":state}),
        )?;
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| anyhow::anyhow!("SFTP journal poisoned"))?
            .take()
            .context("Journal already published")?
            .finish()?;
        // A restored collection keeps the journal with Kumade's other records. A partition
        // image delivery holds only the image, its report and the journal.
        if kind != crate::forensic_copy::SFTP_KIND {
            journal.relative_path = crate::paths::record("RemoteJournal.jsonl");
        }
        self.retain("journal".into(), journal)?;
        let objects: Vec<_> = self
            .objects
            .lock()
            .map_err(|_| anyhow::anyhow!("SFTP inventory poisoned"))?
            .values()
            .cloned()
            .collect();
        let mut delivery = self.begin("delivery.json".into(), "Delivery.json".into(), false)?;
        let mut descriptor = serde_json::json!({"SchemaVersion":1,"Kind":kind,"DeliveryId":self.id,"CollectionName":collection,"Objects":objects,"ReadbackVerification":"PendingTrustedServerVerification","FinishedUtc":utc_now()});
        if let Some(summary) = summary {
            descriptor["Summary"] = serde_json::to_value(summary)?;
        }
        serde_json::to_writer(&mut delivery, &descriptor)?;
        let name = delivery.name.clone();
        let expected = hex(&delivery.logical.clone().finalize());
        let object = delivery.finish().with_context(|| format!(
            "Delivery acknowledgement unavailable for {name} (expected SHA-256 {expected}). Compare these values with the trusted receiver receipt"
        ))?;
        let bytes = objects
            .iter()
            .try_fold(object.stored_bytes, |total, entry| {
                total.checked_add(entry.stored_bytes)
            })
            .context("Delivery size overflow")?;
        Ok((object.name, object.logical_sha256, bytes))
    }
}
pub fn validate_object_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 200
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')),
        "Unsafe remote object name"
    );
    Ok(())
}
pub(crate) fn relative_payload(item: &PlannedFile) -> Result<String> {
    if let Some(path) = item.alias_output() {
        return paths::relative_text(&path);
    }
    if item.stream.is_some() {
        // Keep unnamed files and named streams in disjoint namespaces.
        let p =
            paths::output_relative(&item.source_id, &item.relative_path, item.stream.as_deref())?;
        Ok(format!("_KumadeStreams/{}", paths::relative_text(&p)?))
    } else {
        paths::relative_text(&paths::output_relative(
            &item.source_id,
            &item.relative_path,
            None,
        )?)
    }
}
pub(crate) fn mark_transferred(
    record: &mut Record,
    source: &Source,
    item: &PlannedFile,
    before: Fingerprint,
    after: Fingerprint,
    digest: &str,
) {
    record.status = "Transferred".into();
    record.reason = "Remote object upload acknowledged; independent readback is pending.".into();
    collect::note_source_version(record, source, item, &before, &after);
    if item.expected_sha256.as_ref().is_some_and(|h| h != digest) {
        record.status = "Partial".into();
        record.reason.push_str(&format!(
            " Streamed bytes differ from the {} analysis SHA-256.",
            item.analysis_name()
        ));
    }
}

pub(crate) fn acquire(
    mut record: Record,
    source: &Source,
    item: &PlannedFile,
    cache: &mut HashMap<PathBuf, RawVolume>,
    target: &Arc<Target>,
    report: Option<&crate::html_summary::Report>,
) -> Record {
    let result = (|| -> Result<()> {
        let relative = relative_payload(item)?;
        let suffix = format!("payload-{}", sha256(item.id.as_bytes()));
        let remote_name = format!("{}-{suffix}", target.id);
        target.event(&serde_json::json!({"Event":"BeginPayload","RemoteName":remote_name,"ObservationId":item.id,"SourceId":source.id,"SourcePath":record.source_path,"StreamName":item.stream,"RelativePath":relative}))?;
        let mut upload = target.begin(suffix, relative.clone(), target.gzip)?;
        let copied = crate::sigma_scan::report::copy(
            report,
            source,
            item,
            cache,
            cfg!(windows),
            &mut record,
            &mut upload,
            |_, _| Ok(()),
        );
        record.bytes_read = upload.bytes;
        record.sha256 = Some(hex(&upload.logical.clone().finalize()));
        if let Err(e) = &copied {
            // Opening a missing raw device also returns NotFound. Only a
            // successfully opened provider can establish a missing NTFS
            // object/stream; never count provider failure as artifact absence.
            let raw_available = source
                .raw_device
                .as_ref()
                .is_none_or(|device| cache.contains_key(device));
            if item.before.is_none()
                && crate::raw::is_missing(e)
                && record.bytes_read == 0
                && raw_available
                && source.root.is_dir()
            {
                // Nothing was streamed: no remote object, output path or hash.
                upload.discard()?;
                record.sha256 = None;
                record.status = "NotPresent".into();
                record.reason = format!("{e:#}");
                return Ok(());
            }
        }
        let mut object = upload.finish()?;
        match copied {
            Ok((before, after)) => {
                let digest = object.logical_sha256.as_str();
                mark_transferred(&mut record, source, item, before, after, digest);
            }
            Err(e) => {
                record.status = "Failed".into();
                object.relative_path = format!("{relative}.{}.partial", item.id);
                record.reason = format!("{e:#}; partial remote content retained");
            }
        }
        record.relative_output_path = Some(object.relative_path.clone());
        target.retain(item.id.clone(), object)?;
        Ok(())
    })();
    if let Err(e) = result {
        record.status = "Failed".into();
        record.reason = format!("Remote acquisition failed: {e:#}; no local payload fallback");
    }
    record.finished_utc = utc_now();
    record
}

/// Private metadata-only staging is retained on every unsuccessful delivery.
pub struct Staging {
    directory: Option<tempfile::TempDir>,
}
impl Staging {
    pub fn new(parent: &Path) -> Result<Self> {
        // Do not silently create an arbitrary parent tree on the evidence disk.
        ensure!(
            parent.is_dir(),
            "Remote metadata staging parent must already be a directory"
        );
        let directory = tempfile::Builder::new()
            .prefix("kumade-remote-metadata-")
            .tempdir_in(parent)?;
        let protection = crate::platform::protect_output_root(directory.path()).and_then(|policy| {
            ensure!(policy != "FilesystemHasNoPersistentACLs", "Metadata staging requires persistent access controls; choose an NTFS or other protected staging filesystem");
            Ok(())
        });
        if let Err(e) = protection {
            let retained = directory.keep();
            bail!(
                "Cannot protect metadata staging {}: {e:#}",
                retained.display()
            );
        }
        Ok(Self {
            directory: Some(directory),
        })
    }
    pub fn path(&self) -> &Path {
        self.directory.as_ref().expect("active staging").path()
    }
    pub fn cleanup(&mut self) -> Result<()> {
        if let Some(directory) = self.directory.take() {
            let path = directory.keep();
            std::fs::remove_dir_all(&path).with_context(|| {
                format!(
                    "Delivery completed but metadata staging cleanup failed: {}",
                    path.display()
                )
            })?;
        }
        Ok(())
    }
}
impl Drop for Staging {
    fn drop(&mut self) {
        if let Some(directory) = self.directory.take() {
            crate::ui::diagnostic(format_args!(
                "Remote metadata retained after incomplete delivery: {}",
                directory.keep().display()
            ));
        }
    }
}

#[cfg(test)]
mod resume_tests {
    use super::*;

    #[tokio::test]
    async fn legacy_client_respects_timeout_and_supports_async_io() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let address = ("127.0.0.1", listener.local_addr().unwrap().port());
        let error = legacy_client_socket(address, Duration::ZERO)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);

        tokio::time::timeout(Duration::from_secs(10), async {
            let mut socket = legacy_client_socket(address, Duration::from_secs(5))
                .await
                .unwrap();
            assert!(socket.nodelay().unwrap());
            let (mut peer, _) = listener.accept().await.unwrap();
            assert_eq!(socket.local_addr().unwrap(), peer.peer_addr().unwrap());
            peer.write_all(b"SSH").await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"SSH");
        })
        .await
        .unwrap();
    }

    fn window() -> VecDeque<Piece> {
        [(4, b"efgh"), (8, b"ijkl"), (12, b"mnop")]
            .into_iter()
            .map(|(offset, data)| Piece {
                offset,
                data: data.to_vec(),
                ack: None,
            })
            .collect()
    }

    #[test]
    fn replays_only_bytes_the_receiver_did_not_accept() {
        for offset in 4..=16 {
            let mut pieces = window();
            resume_window(&mut pieces, 4, 16, offset).unwrap();
            let content: Vec<_> = pieces.iter().flat_map(|p| p.data.iter().copied()).collect();
            assert_eq!(content, &b"abcdefghijklmnop"[offset as usize..]);
            assert_eq!(pieces.front().map(|p| p.offset).unwrap_or(16), offset);
        }
    }

    #[test]
    fn rejects_offsets_outside_retained_window_without_dropping_data() {
        for offset in [0, 3, 17, u64::MAX] {
            let mut pieces = window();
            assert!(resume_window(&mut pieces, 4, 16, offset).is_err());
            assert_eq!(pieces.len(), 3);
            assert_eq!(pieces[0].data, b"efgh");
        }
    }

    #[test]
    fn reconnects_only_for_transport_failures() {
        for message in ["session closed", "sender dropped"] {
            assert!(transport_error(&SftpError::UnexpectedBehavior(
                message.into()
            )));
        }
        assert!(transport_error(&SftpError::Timeout));
        assert!(!transport_error(&SftpError::UnexpectedPacket));
        assert!(!transport_error(&SftpError::Limited("quota".into())));
    }
}
