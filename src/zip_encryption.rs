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
use std::{
    cell::Cell,
    collections::HashSet,
    fs::File,
    io::{Read, Seek, Write},
    path::Path,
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
        let path = Path::new(input);
        ensure!(
            path.is_file(),
            "Expected a post-quantum age public key or a readable public key file"
        );
        let mut buf = Zeroizing::new(Vec::with_capacity(8193));
        File::open(path)
            .context("Opening ZIP public key file")?
            .take(8193)
            .read_to_end(&mut buf)
            .context("Reading ZIP public key file")?;
        ensure!(buf.len() <= 8192, "ZIP public key file exceeds 8 KiB");
        let text = std::str::from_utf8(&buf)
            .context("ZIP public key files must be UTF-8")?
            .trim_start_matches('\u{feff}');
        ensure!(
            !contains_private_key(text),
            "Private key file supplied. Keep it on the analyst computer and use age-keygen -y to export a public key."
        );
        let mut lines = text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'));
        let key = lines.next().context("Empty ZIP public key file")?;
        ensure!(lines.next().is_none(), "Supply exactly one ZIP public key");
        Self::parse_key(key)
    }

    fn parse_key(key: &str) -> Result<Self> {
        let key = key.parse::<age::pq::Recipient>().map_err(|_| {
            anyhow::anyhow!(
                "Expected a post-quantum age public key (age1pq1…). Generate a new key with age-keygen -pq. Classic keys are not accepted."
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
