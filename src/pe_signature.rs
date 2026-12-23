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

//! Offline signature integrity, deliberately separate from trust policy.
//! No system certificate store, network, time checks or execution of inspected files.
use crate::{
    entropy::{self, PeHeaders},
    persistence::engine::resolver::{
        MAX_CERTIFICATE_BYTES, der_document, der_element, signer_matches,
    },
    raw::ReadSeek,
};
use anyhow::{Context, Result, ensure};
use cms::{
    cert::CertificateChoices,
    content_info::{CmsVersion, ContentInfo},
    revocation::RevocationInfoChoices,
    signed_data::{DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignerInfos},
};
use der::{Decode, Encode, Tag, Tagged, asn1::ObjectIdentifier as Oid};
use ring::{digest, signature};
use std::{collections::HashMap, io::SeekFrom, sync::Arc};

#[path = "pe_publisher.rs"]
mod publisher;
use publisher::Publisher;

const RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");
const RSA_SHA1: Oid = Oid::new_unwrap("1.2.840.113549.1.1.5");
const RSA_SHA256: Oid = Oid::new_unwrap("1.2.840.113549.1.1.11");
const RSA_SHA384: Oid = Oid::new_unwrap("1.2.840.113549.1.1.12");
const RSA_SHA512: Oid = Oid::new_unwrap("1.2.840.113549.1.1.13");
const EC: Oid = Oid::new_unwrap("1.2.840.10045.2.1");
const EC_SHA256: Oid = Oid::new_unwrap("1.2.840.10045.4.3.2");
const EC_SHA384: Oid = Oid::new_unwrap("1.2.840.10045.4.3.3");
const SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
const INDIRECT_DATA: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.4");
const PE_DATA: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.2.1.15");
const CTL: Oid = Oid::new_unwrap("1.3.6.1.4.1.311.10.1");
const CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
const SHA1: Oid = Oid::new_unwrap("1.3.14.3.2.26");
const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.2");
const SHA512: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.3");

fn algorithm(oid: Oid) -> Option<&'static digest::Algorithm> {
    Some(match oid {
        SHA1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        SHA256 => &digest::SHA256,
        SHA384 => &digest::SHA384,
        SHA512 => &digest::SHA512,
        _ => return None,
    })
}

// The certificate field is an IMPLICIT set in CMS. Several genuine Windows
// signatures contain identical copies of an intermediate. Decode *only* this
// field as a list so duplicate certificates do not invalidate the envelope.
// Signed attributes remain strict sets and every signer must match its key.
#[derive(der::Sequence)]
struct SignatureData {
    version: CmsVersion,
    digest_algorithms: DigestAlgorithmIdentifiers,
    encap_content_info: EncapsulatedContentInfo,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    certificates: Vec<CertificateChoices>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    crls: Option<RevocationInfoChoices>,
    signer_infos: SignerInfos,
}

/// PKCS#7 signs a DER SET OF authenticated attributes. Bind its signature
/// to the signer's certificate, the expected content type and the actual
/// encapsulated content. A certificate table or a copied certificate alone
/// must never hide an executable from collection.
fn signed_content(bytes: &[u8], kind: Oid) -> Option<(der::Any, Publisher)> {
    let outer = ContentInfo::from_der(der_document(bytes).ok()?).ok()?;
    if outer.content_type != SIGNED_DATA {
        return None;
    }
    let signed: SignatureData = outer.content.decode_as().ok()?;
    let payload = signed.encap_content_info.econtent?;
    let certificates = signed.certificates;
    if signed.encap_content_info.econtent_type != kind
        || !matches!(payload.tag(), Tag::Sequence | Tag::OctetString)
        || certificates.len() > 128
        || signed.signer_infos.0.len() > 16
    {
        return None;
    }
    for signer in signed.signer_infos.0.iter() {
        let hash = signer.digest_alg.oid;
        if !signed.digest_algorithms.iter().any(|a| a.oid == hash) {
            continue;
        }
        let Some(algo) = algorithm(hash) else {
            continue;
        };
        let Some(attrs) = &signer.signed_attrs else {
            continue;
        };
        let attr = |id| {
            let mut values = attrs.iter().filter(|a| a.oid == id);
            let item = values.next()?;
            if values.next().is_some() || item.values.len() != 1 {
                return None;
            }
            item.values.get(0)
        };
        if attr(CONTENT_TYPE).and_then(|a| a.decode_as::<Oid>().ok()) != Some(kind) {
            continue;
        }
        let Some(md) = attr(MESSAGE_DIGEST) else {
            continue;
        };
        if md.tag() != Tag::OctetString
            || md.value() != digest::digest(algo, payload.value()).as_ref()
        {
            continue;
        }
        let input = attrs.to_der().ok()?;
        for choice in &certificates {
            let CertificateChoices::Certificate(c) = choice else {
                continue;
            };
            if !signer_matches(&signer.sid, &c.tbs_certificate) {
                continue;
            }
            let key = &c.tbs_certificate.subject_public_key_info;
            let Some(public_key) = key.subject_public_key.as_bytes() else {
                continue;
            };
            let verifier: &dyn signature::VerificationAlgorithm =
                match (key.algorithm.oid, signer.signature_algorithm.oid, hash) {
                    (RSA, RSA | RSA_SHA1, SHA1) => {
                        &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY
                    }
                    (RSA, RSA | RSA_SHA256, SHA256) => {
                        &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY
                    }
                    (RSA, RSA | RSA_SHA384, SHA384) => &signature::RSA_PKCS1_2048_8192_SHA384,
                    (RSA, RSA | RSA_SHA512, SHA512) => &signature::RSA_PKCS1_2048_8192_SHA512,
                    (EC, EC_SHA256, SHA256) => &signature::ECDSA_P256_SHA256_ASN1,
                    (EC, EC_SHA384, SHA384) => &signature::ECDSA_P384_SHA384_ASN1,
                    _ => continue,
                };
            if signature::UnparsedPublicKey::new(verifier, public_key)
                .verify(&input, signer.signature.as_bytes())
                .is_ok()
            {
                return Some((payload, Publisher::from_certificate(c, &certificates)));
            }
        }
    }
    None
}

#[derive(Default)]
pub(crate) struct Catalogs {
    members: HashMap<Box<[u8]>, Arc<Publisher>>,
    pub(crate) checked: bool,
}

// Older Windows catalogs store member IDs as a NUL-terminated UTF-16LE
// hexadecimal string. Require exact lengths and reject non-hex or wide data.
fn member_hash(id: &[u8]) -> Option<Box<[u8]>> {
    match id.len() {
        20 | 32 => Some(id.into()),
        82 | 130 => {
            let chars = id.strip_suffix(&[0, 0])?;
            let mut out = Vec::with_capacity(chars.len() / 4);
            for pair in chars.as_chunks::<4>().0 {
                if pair[1] != 0 || pair[3] != 0 {
                    return None;
                }
                let a = (pair[0] as char).to_digit(16)?;
                let b = (pair[2] as char).to_digit(16)?;
                out.push(((a << 4) | b) as u8);
            }
            Some(out.into_boxed_slice())
        }
        _ => None,
    }
}

impl Catalogs {
    /// Index authenticated CTL member IDs only. A random digest in the DER or
    /// an altered CTL is insufficient to suppress collection.
    pub(crate) fn add(&mut self, bytes: &[u8]) -> bool {
        let Some((ctl, signer)) = signed_content(bytes, CTL) else {
            return false;
        };
        let Some(mut body) = sequence_value(&ctl) else {
            return false;
        };
        // Only the first OCTET STRING of a CTL entry identifies a file.
        // Ignore other hashes, including those in catalog extensions.
        let signer = Arc::new(signer);
        let mut recognized = false;
        while let Some((tag, value, rest)) = der_element(body) {
            body = rest;
            if tag != 0x30 {
                continue;
            }
            let mut entries = value;
            while let Some((0x30, entry, tail)) = der_element(entries) {
                entries = tail;
                if let Some((0x04, id, attrs)) = der_element(entry)
                    && (attrs.is_empty() || matches!(der_element(attrs), Some((0x31, _, []))))
                    && let Some(hash) = member_hash(id)
                {
                    // Do not choose a filter by enumeration order if different
                    // publishers have signed catalogs covering the same file.
                    self.members
                        .entry(hash)
                        .and_modify(|seen| {
                            if seen.group != signer.group {
                                *seen = Arc::new(Publisher::default());
                            }
                        })
                        .or_insert_with(|| signer.clone());
                    recognized = true;
                }
            }
        }
        recognized
    }
}

pub(crate) enum Classification {
    Dll,
    Embedded(Publisher),
    Catalog(Arc<Publisher>),
    Candidate {
        sha256: String,
        machine: u16,
        clr_flags: Option<u32>,
        review: bool,
    },
}

fn sequence_value(spc: &der::Any) -> Option<&[u8]> {
    Some(match spc.tag() {
        Tag::Sequence => spc.value(),
        Tag::OctetString => {
            let (0x30, inner, []) = der_element(spc.value())? else {
                return None;
            };
            inner
        }
        _ => return None,
    })
}

fn indirect_digest(bytes: &[u8]) -> Option<(Oid, Vec<u8>, Publisher)> {
    let (spc, publisher) = signed_content(bytes, INDIRECT_DATA)?;
    let body = sequence_value(&spc)?;
    let (0x30, object, rest) = der_element(body)? else {
        return None;
    };
    let (0x06, oid, _) = der_element(object)? else {
        return None;
    };
    if oid != PE_DATA.as_bytes() {
        return None;
    }
    let (0x30, info, []) = der_element(rest)? else {
        return None;
    };
    let (0x30, id, value) = der_element(info)? else {
        return None;
    };
    let (0x06, oid, _) = der_element(id)? else {
        return None;
    };
    let (0x04, hash, []) = der_element(value)? else {
        return None;
    };
    let algo = Oid::from_bytes(oid).ok()?;
    (hash.len() == algorithm(algo)?.output_len()).then(|| (algo, hash.to_vec(), publisher))
}

fn embedded_digest(mut table: &[u8]) -> Option<(Oid, Vec<u8>, Publisher)> {
    for _ in 0..128 {
        let n = u32::from_le_bytes(table.get(..4)?.try_into().ok()?) as usize;
        let mut bytes = table.get(8..n)?;
        // Some installers align WIN_CERTIFICATE to 16 bytes. Permit only
        // zero padding inside this bounded record, never arbitrary trailers.
        if n.is_multiple_of(16)
            && let Some((_, _, pad)) = der_element(bytes)
            && pad.len() < 16
            && pad.iter().all(|b| *b == 0)
        {
            bytes = &bytes[..bytes.len() - pad.len()];
        }
        if table[4..8] == [0, 2, 2, 0]
            && let Some(digest) = indirect_digest(bytes)
        {
            return Some(digest);
        }
        table = table.get(n.checked_add(7)? & !7..)?;
    }
    None
}

/// Include alignment gaps and overlays in the digest. Reject overlaps,
/// out-of-bounds regions and a certificate table anywhere except the end.
fn image_end(h: &PeHeaders, size: u64) -> Option<u64> {
    if h.header_size < h.header_end || (h.security_entry.is_some() && h.certificate.is_none()) {
        return None;
    }
    let mut end = h.header_size;
    let mut sections: Vec<_> = h.sections.iter().filter(|s| s.raw_size != 0).collect();
    sections.sort_unstable_by_key(|s| s.raw_offset);
    for s in sections {
        if s.raw_offset < end {
            return None;
        }
        end = s.raw_offset.checked_add(s.raw_size)?;
    }
    match h.certificate {
        None | Some((0, 0)) => (end <= size).then_some(size),
        Some((start, len))
            if start >= end
                && start % 8 == 0
                && (8..=MAX_CERTIFICATE_BYTES).contains(&len)
                && start.checked_add(len) == Some(size) =>
        {
            Some(start)
        }
        _ => None,
    }
}

pub(crate) fn classify(
    reader: &mut dyn ReadSeek,
    size: u64,
    catalogs: &Catalogs,
) -> Result<Option<Classification>> {
    classify_image(reader, size, false, || catalogs)
}

/// Scan only matched bytes. Preserve the executable-only contract of
/// --unsigned-pe, while allowing YARA hits on DLLs and renamed images.
#[derive(Debug, Clone)]
pub(crate) struct Signature {
    pub signed: &'static str,
    pub signer: String,
    pub group: &'static str,
    pub evidence: &'static str,
}

impl Default for Signature {
    fn default() -> Self {
        Self {
            signed: "Unknown",
            signer: String::new(),
            group: "Unknown",
            evidence: "Image unavailable",
        }
    }
}

impl Signature {
    fn found(signer: &Publisher, evidence: &'static str) -> Self {
        Self {
            signed: "Yes",
            signer: signer.name.clone(),
            group: signer.group,
            evidence,
        }
    }
}

pub(crate) fn inspect<'a>(
    reader: &mut dyn ReadSeek,
    size: u64,
    catalogs: impl FnOnce() -> &'a Catalogs,
) -> Signature {
    let mut checked = false;
    let result = classify_image(reader, size, true, || {
        let index = catalogs();
        checked = index.checked;
        index
    });
    match result {
        Ok(Some(Classification::Embedded(p))) => Signature::found(&p, "Embedded Authenticode"),
        Ok(Some(Classification::Catalog(p))) => Signature::found(&p, "Windows catalog"),
        Ok(Some(Classification::Candidate { review: true, .. })) | Err(_) => Signature {
            evidence: "Signature or image could not be verified",
            ..Default::default()
        },
        Ok(Some(Classification::Candidate { .. })) if checked => Signature {
            signed: "No",
            evidence: "No embedded signature or matching catalog found",
            ..Default::default()
        },
        Ok(Some(Classification::Candidate { .. })) => Signature {
            evidence: "No embedded signature. Catalog coverage incomplete",
            ..Default::default()
        },
        _ => Signature {
            signed: "N/A",
            evidence: "No recognized PE image",
            ..Default::default()
        },
    }
}

fn classify_image<'a>(
    reader: &mut dyn ReadSeek,
    size: u64,
    include_dll: bool,
    catalogs: impl FnOnce() -> &'a Catalogs,
) -> Result<Option<Classification>> {
    let Some(h) = entropy::pe_headers(reader, size)? else {
        return Ok(None);
    };
    // A DLL can also have IMAGE_FILE_EXECUTABLE_IMAGE set. A misleading
    // .exe suffix must not put it in the executable signature results.
    if !include_dll && h.is_dll {
        return Ok(Some(Classification::Dll));
    }
    let certificate_present = h.certificate.is_some_and(|c| c != (0, 0))
        || (h.security_entry.is_some() && h.certificate.is_none());
    let end = image_end(&h, size);
    let mut table = Vec::new();
    if let Some(at) = end.filter(|&pos| pos < size) {
        reader.seek(SeekFrom::Start(at))?;
        table.resize((size - at) as usize, 0);
        reader.read_exact(&mut table)?;
    }
    let expected = embedded_digest(&table);
    let mut raw = digest::Context::new(&digest::SHA256);
    let mut sha1 = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    let mut sha256 = digest::Context::new(&digest::SHA256);
    let mut extra = expected
        .as_ref()
        .filter(|(id, _, _)| matches!(*id, SHA384 | SHA512))
        .and_then(|(id, _, _)| algorithm(*id))
        .map(digest::Context::new);
    reader.seek(SeekFrom::Start(0))?;
    let mut buffer = vec![0u8; size.min(256 * 1024) as usize];
    let mut pos = 0u64;
    let mut update = |b: &[u8]| {
        sha1.update(b);
        sha256.update(b);
        if let Some(other) = &mut extra {
            other.update(b);
        }
    };
    // Authenticode skips the checksum, certificate-directory entry and
    // certificate table. The raw SHA-256 includes every byte.
    let check = h.optional_at + 64;
    let limit = end.unwrap_or(size);
    let entry = h
        .security_entry
        .filter(|at| at + 8 <= limit)
        .unwrap_or(limit);
    for (stop, include) in [
        (check, true),
        (check + 4, false),
        (entry, true),
        (entry.saturating_add(8).min(limit), false),
        (limit, true),
        (size, false),
    ] {
        while pos < stop {
            let count = (stop - pos).min(buffer.len() as u64) as usize;
            let b = &mut buffer[..count];
            reader.read_exact(b)?;
            raw.update(b);
            if include {
                update(b);
            }
            pos += count as u64;
        }
    }
    ensure!(pos == size, "Invalid PE length");
    if !size.is_multiple_of(8) {
        update(&[0; 7][..(8 - size % 8) as usize]);
    }
    let one = sha1.finish();
    let two = sha256.finish();
    if let Some((id, expected, signer)) = expected {
        let got = match id {
            SHA1 => one,
            SHA256 => two,
            _ => extra.context("Missing signature digest")?.finish(),
        };
        if got.as_ref() == expected {
            return Ok(Some(Classification::Embedded(signer)));
        }
    }
    if end.is_some() && !certificate_present {
        let index = &catalogs().members;
        let hit = match (index.get(two.as_ref()), index.get(one.as_ref())) {
            (Some(a), Some(b)) if a.group != b.group => Some(Arc::new(Publisher::default())),
            (a, b) => a.or(b).cloned(),
        };
        if let Some(signer) = hit {
            return Ok(Some(Classification::Catalog(signer)));
        }
    }
    Ok(Some(Classification::Candidate {
        sha256: crate::model::hex(raw.finish().as_ref()),
        machine: h.machine,
        clr_flags: h.clr_flags,
        review: certificate_present,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binary_and_text_catalog_ids_match_exactly() {
        for n in [20, 32] {
            let digest = vec![0xab; n];
            let mut id: Vec<_> = "Ab"
                .repeat(n)
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            assert_eq!(member_hash(&id), member_hash(&digest));
            assert!(member_hash(&id[..id.len() - 2]).is_none());
            id[1] = 1;
            assert!(member_hash(&id).is_none());
            id[1] = 0;
            id[4] = b'G';
            assert!(member_hash(&id).is_none());
        }
    }
}
