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

//! Post-quantum age v1 encryption for evidence ZIPs.
//! Only the analyst’s public recipient is needed on the collection computer.
use age::{
    Decryptor, Encryptor,
    secrecy::ExposeSecret,
    stream::{StreamReader, StreamWriter},
};
use age_core::format::{FileKey, Stanza};
use anyhow::{Context, Result, bail, ensure};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    cell::Cell,
    collections::HashSet,
    fs::{self, File},
    io::{self, BufReader, IsTerminal, Read, Seek, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// Only hybrid post-quantum recipients can be used for ZIP acquisition.
#[derive(Clone, Debug)]
pub struct Recipient(Box<age::pq::Recipient>);

fn contains_private_key(text: &str) -> bool {
    const PREFIX: &[u8] = b"AGE-SECRET-KEY-";
    text.as_bytes()
        .windows(PREFIX.len())
        .any(|s| s.eq_ignore_ascii_case(PREFIX))
}

impl Recipient {
    /// Resolve the public key once, before discovery. In particular, a saved
    /// shortcut must use the key we checked, not a path on the target machine.
    pub fn resolve(input: &str) -> Result<Self> {
        let input = input.trim();
        ensure!(
            !input.is_empty(),
            "Supply an age public key or public key file"
        );
        if contains_private_key(input) {
            bail!("Never supply a private key for collection. Use the age public key.");
        }
        if input.starts_with("age1") && input.bytes().all(|c| c.is_ascii_alphanumeric()) {
            return Self::parse_key(input);
        }
        read_key(Path::new(input), false, Self::parse_key)
    }

    fn parse_key(key: &str) -> Result<Self> {
        let key = key.parse::<age::pq::Recipient>().map_err(|_| {
            anyhow::anyhow!(
                "Expected a post-quantum age public key (age1pq1…). Generate a new key with kumade create-encryption-keys -o keys. Classic keys are not accepted."
            )
        })?;
        Ok(Self(Box::new(key)))
    }

    pub fn public_key(&self) -> String {
        self.0.to_string()
    }

    pub fn description(&self) -> String {
        format!(
            "age (ML-KEM-768 + X25519), public key SHA-256 {}",
            crate::model::sha256(self.public_key().as_bytes())
        )
    }

    pub(crate) fn encrypt<W: Write>(&self, file: W) -> Result<(StreamWriter<W>, Readback)> {
        let capture = CheckedRecipient {
            target: self.0.as_ref(),
            key: Cell::new(None),
        };
        let encryptor = Encryptor::with_recipients(std::iter::once(&capture as _))?;
        let key = capture
            .key
            .take()
            .context("Missing one-time ZIP readback key")?;
        Ok((encryptor.wrap_output(file)?, Readback(Cell::new(Some(key)))))
    }
}

/// Keep both the decoded identity and the input buffer out of error messages.
fn read_key<T>(path: &Path, private: bool, parse: impl FnOnce(&str) -> Result<T>) -> Result<T> {
    let kind = if private { "private" } else { "public" };
    ensure!(path.is_file(), "Expected a readable ZIP {kind} key file");
    let mut buf = Zeroizing::new(Vec::with_capacity(8193));
    File::open(path)
        .with_context(|| format!("Opening ZIP {kind} key file"))?
        .take(8193)
        .read_to_end(&mut buf)
        .with_context(|| format!("Reading ZIP {kind} key file"))?;
    ensure!(buf.len() <= 8192, "ZIP {kind} key file exceeds 8 KiB");
    let text = std::str::from_utf8(&buf)
        .with_context(|| format!("ZIP {kind} key files must be UTF-8"))?
        .trim_start_matches('\u{feff}');
    ensure!(
        private || !contains_private_key(text),
        "Private key file supplied. Keep it on the analyst computer and use encryption-key.pub for collection."
    );
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'));
    let key = lines
        .next()
        .with_context(|| format!("Empty ZIP {kind} key file"))?;
    ensure!(lines.next().is_none(), "Supply exactly one ZIP {kind} key");
    parse(key)
}

fn read_identity(path: &Path) -> Result<age::pq::Identity> {
    ensure!(
        !contains_private_key(&path.to_string_lossy()),
        "Supply a private key file path. Never put a private key on the command line."
    );
    read_key(path, true, |key| {
        key.parse().map_err(|_| {
            anyhow::anyhow!("Expected a post-quantum age private key in private-encryption-key")
        })
    })
}

/// Resolve the parent only. Never follow an existing output symlink, even a
/// dangling one. commit_payload checks exclusivity again at publication time.
fn new_destination(path: &Path) -> Result<PathBuf> {
    let name = path.file_name().context("Specify a new output name")?;
    #[cfg(windows)]
    ensure!(
        !name.as_encoded_bytes().contains(&b':'),
        "Use an ordinary output name without a stream suffix"
    );
    let parent = crate::paths::resolve_future(path.parent().context("Expected an output path")?)?;
    let output = parent.join(name);
    match output.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(output),
        Ok(_) => bail!("Output already exists: {}", path.display()),
        Err(e) => Err(e).context("Checking output path"),
    }
}

/// All plaintext stays under a protected directory until the atomic move.
/// A filesystem that cannot protect the key must fail before any secret is written.
pub(crate) fn private_workspace(parent: &Path) -> Result<tempfile::TempDir> {
    fs::create_dir_all(parent).context("Creating output parent")?;
    let mut builder = tempfile::Builder::new();
    builder.prefix(".kumade-private-");
    #[cfg(unix)]
    builder.permissions(fs::Permissions::from_mode(0o700));
    let work = builder
        .tempdir_in(parent)
        .context("Creating protected workspace")?;
    ensure!(
        crate::platform::protect_output_root(work.path())? != "FilesystemHasNoPersistentACLs",
        "Choose a protected filesystem with persistent access controls, such as NTFS"
    );
    #[cfg(unix)]
    ensure!(
        work.path().metadata()?.permissions().mode() & 0o077 == 0,
        "Choose a filesystem that supports owner-only access"
    );
    Ok(work)
}

fn private_file(path: &Path) -> Result<File> {
    let mut options = File::options();
    options.create_new(true).write(true).read(true);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options
        .open(path)
        .context("Creating protected output file")?;
    #[cfg(unix)]
    ensure!(
        file.metadata()?.permissions().mode() & 0o077 == 0,
        "Cannot protect output file"
    );
    Ok(file)
}

/// Generate a native age key pair and publish both files together.
pub fn create_encryption_keys(output: &Path) -> Result<Recipient> {
    let output = new_destination(output)?;
    let work = private_workspace(output.parent().context("Missing key directory parent")?)?;
    let secret = work.path().join("private-encryption-key");
    let public = work.path().join("encryption-key.pub");
    let identity = age::pq::Identity::generate();
    let recipient = Recipient(Box::new(identity.to_public()));
    for (path, value) in [
        (&secret, identity.to_string().expose_secret().as_bytes()),
        (&public, recipient.public_key().as_bytes()),
    ] {
        let mut file = private_file(path)?;
        file.write_all(value)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
    }
    let saved_public = read_key(&public, false, Recipient::parse_key)?.public_key();
    ensure!(
        saved_public == recipient.public_key()
            && read_identity(&secret)?.to_public().to_string() == saved_public,
        "The saved key pair failed verification"
    );
    crate::collect::commit_payload(work.path(), &output).context("Publishing new key directory")?;
    // The directory has moved. Do not clean up a newly created path at its old name.
    let _ = work.keep();
    Ok(recipient)
}

// age's buffered header parser can read to the next newline. Bound it on
// untrusted inputs without placing a size limit on the encrypted ZIP payload.
struct ArchiveInput<'a, R> {
    input: io::Take<R>,
    payload: &'a Cell<bool>,
}
impl<R: Read> Read for ArchiveInput<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.payload.get() {
            self.input.get_mut().read(buf)
        } else {
            self.input.read(buf)
        }
    }
}

/// Stream a collection into private staging. Reading to EOF verifies the
/// final age authentication tag, including for a truncated last chunk.
pub fn decrypt(input: &Path, private_key: &Path, output: &Path) -> Result<u64> {
    ensure!(
        output
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("zip")),
        "Choose a new .zip output file"
    );
    let output = new_destination(output)?;
    let parent = output.parent().context("Missing ZIP parent")?;
    let identity = read_identity(private_key)?;
    // A split collection starts at NAME.zip.age.001. Read every volume in order.
    let (file, length): (Box<dyn Read>, u64) = if input
        .extension()
        .is_some_and(|ext| !ext.is_empty() && ext.as_encoded_bytes().iter().all(u8::is_ascii_digit))
    {
        let parts = crate::zip_output::parts::open_existing(input)?;
        let length = parts.len();
        (Box::new(parts), length)
    } else {
        ensure!(input.is_file(), "Expected a readable .zip.age file");
        let file = File::open(input).context("Opening encrypted collection")?;
        let length = file.metadata()?.len();
        (Box::new(file), length)
    };
    let bar = crate::ui::progress_bar(length, !io::stdout().is_terminal());
    bar.set_message("Decrypting ZIP…");
    let payload = Cell::new(false);
    let header = ArchiveInput {
        input: bar.wrap_read(file).take(16 * 1024),
        payload: &payload,
    };
    let decryptor = Decryptor::new_buffered(BufReader::new(header))
        .context("Invalid encrypted collection or oversized age header")?;
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as _))
        .context("Cannot decrypt the collection. Check the private key and encrypted file")?;
    payload.set(true);
    drop(identity);
    crate::collect::check_destination_space(parent, length, 0)?;
    let work = private_workspace(parent)?;
    let partial = work.path().join("archive.zip.partial");
    let mut file = private_file(&partial)?;
    let copied = io::copy(&mut reader, &mut file);
    bar.finish_and_clear();
    let bytes = copied.context("Decryption failed while authenticating or saving the ZIP")?;
    file.sync_all()?;
    file.rewind()?;
    zip::ZipArchive::new(file).context("Decrypted data is not a ZIP archive")?;
    crate::collect::commit_payload(&partial, &output).context("Publishing decrypted ZIP")?;
    Ok(bytes)
}

// age generates a fresh symmetric file key for every stream. Keep that key
// only for this writer's readback. Forward the recipient's stanzas unmodified,
// so only the intended analyst can unwrap the key from the published file.
struct CheckedRecipient<'a> {
    target: &'a age::pq::Recipient,
    key: Cell<Option<FileKey>>,
}
impl age::Recipient for CheckedRecipient<'_> {
    fn wrap_file_key(
        &self,
        key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        let wrapped = self.target.wrap_file_key(key)?;
        self.key.set(Some(FileKey::init_with_mut(|out| {
            out.copy_from_slice(key.expose_secret())
        })));
        Ok(wrapped)
    }
}

/// Consumed once. age checks the header MAC and each authenticated chunk.
/// FileKey uses zeroizing storage and never goes into collection metadata.
pub(crate) struct Readback(Cell<Option<FileKey>>);
impl age::Identity for Readback {
    fn unwrap_stanza(&self, _: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        self.0.take().map(Ok)
    }
}
impl Readback {
    pub(crate) fn open<R: Read + Seek>(self, mut file: R) -> Result<StreamReader<R>> {
        file.rewind()?;
        Ok(Decryptor::new(file)?.decrypt(std::iter::once(&self as _))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_time_readback_keys_are_bound_to_one_authenticated_archive() {
        let identity = age::pq::Identity::generate();
        let recipient = Recipient::resolve(&identity.to_public().to_string()).unwrap();
        let encrypt = || {
            let (mut output, readback) = recipient.encrypt(Vec::new()).unwrap();
            output.write_all(b"case evidence").unwrap();
            (output.finish().unwrap(), readback)
        };
        let (first, first_key) = encrypt();
        let (second, second_key) = encrypt();
        assert_ne!(first, second);
        assert!(first_key.open(std::io::Cursor::new(&second)).is_err());
        let mut damaged = second;
        *damaged.last_mut().unwrap() ^= 1;
        let mut stream = second_key.open(std::io::Cursor::new(damaged)).unwrap();
        assert!(stream.read_to_end(&mut Vec::new()).is_err());
    }
}
