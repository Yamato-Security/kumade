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

//! Trusted local readback of an SFTP delivery. Network credentials never gain read access.
use crate::{
    collect::{self, HashedReader},
    model::{Plan, Record, Summary, hex, utc_now},
    platform,
    sftp::Object,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Seek, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
pub const MAX_METADATA: u64 = 128 * 1024 * 1024;
#[derive(clap::Args)]
#[cfg_attr(target_pointer_width = "64", command(group(clap::ArgGroup::new("image_export").args(["vhdx", "e01"]))))]
pub struct Options {
    /// Flat incoming object directory from an SFTP delivery
    #[arg(help_heading = "Delivery Verification", long)]
    pub incoming: PathBuf,
    /// Final UUID-delivery.json object name
    #[arg(help_heading = "Delivery Verification", long)]
    pub delivery: String,
    /// Delivery SHA256 printed by the collector (compare independently)
    #[arg(
        help_heading = "Delivery Verification",
        long = "delivery-sha256",
        value_name = "SHA256"
    )]
    pub sha256: String,
    /// Confirm upload credentials have been revoked and existing sessions ended
    #[arg(help_heading = "Delivery Verification", long, required = true)]
    pub uploader_revoked: bool,

    /// New readback receipt path (will not overwrite an existing file)
    #[arg(help_heading = "Output and Restore", long)]
    pub receipt: PathBuf,
    /// Optional new directory in which to reconstruct files (extra server disk space)
    #[arg(help_heading = "Output and Restore", long)]
    pub restore: Option<PathBuf>,
    /// Export the verified delivery to a new VHDX on the receiver
    #[cfg_attr(
        target_pointer_width = "64",
        arg(
            help_heading = "Output and Restore",
            short = 'x',
            long,
            value_name = "FILE",
            conflicts_with = "restore"
        )
    )]
    #[cfg_attr(not(target_pointer_width = "64"), arg(skip))]
    pub vhdx: Option<PathBuf>,
    /// Export the verified delivery to a new compressed E01 segment set on the receiver
    #[cfg_attr(target_pointer_width = "64", arg(help_heading = "Output and Restore", short = 'E', long, value_name = "FILE", conflicts_with_all = ["restore", "vhdx"]))]
    #[cfg_attr(not(target_pointer_width = "64"), arg(skip))]
    pub e01: Option<PathBuf>,
    /// Package the exported VHDX or E01 set in one verified ZIP
    #[cfg_attr(
        target_pointer_width = "64",
        arg(
            help_heading = "Output and Restore",
            short = 'z',
            long,
            requires = "image_export",
            conflicts_with = "restore"
        )
    )]
    #[cfg_attr(not(target_pointer_width = "64"), arg(skip))]
    pub zip: bool,
    /// Encrypt the image ZIP with a post-quantum age public key or key file (implies --zip)
    #[cfg_attr(
        target_pointer_width = "64",
        arg(
            help_heading = "Output and Restore",
            short = 'Z',
            long,
            value_name = "KEY_OR_FILE",
            requires = "image_export",
            conflicts_with = "restore"
        )
    )]
    #[cfg_attr(not(target_pointer_width = "64"), arg(skip))]
    pub zip_recipient: Option<String>,
    /// Maximum uncompressed GiB to verify, including sparse zero ranges
    #[arg(help_heading = "Output and Restore", long,default_value_t=1024,value_parser=clap::value_parser!(u64).range(1..=1048576))]
    pub max_uncompressed_gib: u64,
}
pub struct Inputs {
    pub incoming: PathBuf,
    pub delivery: String,
    pub sha256: String,
    pub max_decoded_bytes: u64,
    pub restore: Option<PathBuf>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ImageReport {
    pub layout: String,
    pub logical_sector_bytes: u32,
    pub virtual_bytes: u64,
    #[serde(rename = "VirtualMediaSHA256")]
    pub virtual_media_sha256: String,
    pub metadata: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImageFormat {
    Vhdx,
    E01,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct E01Report {
    #[serde(flatten)]
    pub media: ImageReport,
    pub segments: Vec<crate::e01::Segment>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Receipt {
    // Show verified details to the examiner without copying them into a separate receipt.
    #[serde(skip)]
    pub(crate) case_metadata: crate::case_metadata::CaseMetadata,
    pub schema_version: u32,
    pub kind: String,
    pub version: String,
    pub verified_utc: String,
    pub delivery_id: String,
    #[serde(rename = "DeliverySHA256")]
    pub delivery_sha256: String,
    pub collection_name: String,
    pub objects_verified: usize,
    pub payload_records_verified: usize,
    pub stored_bytes: u64,
    pub logical_bytes: u64,
    pub payload_hashes_verified: bool,
    #[serde(
        rename = "PartitionImageSHA256",
        skip_serializing_if = "Option::is_none"
    )]
    pub partition_image_sha256: Option<String>,
    #[serde(default, rename = "VHDX", skip_serializing_if = "Option::is_none")]
    pub vhdx: Option<ImageReport>,
    #[serde(default, rename = "E01", skip_serializing_if = "Option::is_none")]
    pub e01: Option<E01Report>,
    pub acquisition_state: String,
    pub collector_acquisition_state: String,
    pub limitations: Vec<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Delivery {
    schema_version: u32,
    kind: String,
    delivery_id: String,
    collection_name: String,
    objects: Vec<Object>,
    summary: Option<Summary>,
}
fn digest_valid(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn open(root: &Path, name: &str) -> Result<File> {
    crate::sftp::validate_object_name(name)?;
    let path = root.join(name);
    ensure!(
        path.symlink_metadata()?.is_file() && !platform::is_reparse_directory(&path),
        "Object is not a regular file: {name}"
    );
    let file = platform::open_source(&path)?;
    platform::validate_open_file(&file, root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(file.metadata()?.nlink() == 1, "Hard-linked upload object");
    }
    Ok(file)
}
enum Source<'a> {
    Local(&'a Path),
    S3(&'a crate::s3::Bucket),
}
impl Source<'_> {
    fn open(&self, name: &str) -> Result<Box<dyn Read>> {
        match self {
            Self::Local(root) => Ok(Box::new(open(root, name)?)),
            Self::S3(bucket) => bucket.open(name),
        }
    }
}
fn read_metadata(source: &Source<'_>, object: &Object) -> Result<Vec<u8>> {
    ensure!(
        object.logical_bytes <= MAX_METADATA,
        "Metadata exceeds 128 MiB: {}",
        object.relative_path
    );
    let mut reader = decoded(source.open(&object.name)?, &object.encoding)?;
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take(MAX_METADATA + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == object.logical_bytes
            && crate::model::sha256(&bytes) == object.logical_sha256,
        "Metadata changed during verification"
    );
    Ok(bytes)
}
fn decoded<'a>(file: impl Read + 'a, encoding: &str) -> Result<Box<dyn Read + 'a>> {
    match encoding {
        "none" => Ok(Box::new(file)),
        "gzip" => Ok(Box::new(flate2::read::MultiGzDecoder::new(file))),
        _ => bail!("Unsupported encoding"),
    }
}
pub(crate) fn relative(value: &str) -> Result<Vec<&str>> {
    ensure!(
        !value.is_empty() && !value.contains('\\'),
        "Invalid relative output path"
    );
    let mut parts = Vec::new();
    for part in value.split('/') {
        ensure!(
            !part.is_empty()
                && !matches!(part, "." | "..")
                && !part.ends_with([' ', '.'])
                && !part
                    .chars()
                    .any(|c| c.is_control() || "<>:\"|?*".contains(c))
                && !crate::paths::is_windows_device_name(part),
            "Unsafe output path"
        );
        parts.push(part);
    }
    Ok(parts)
}
pub fn run(options: &Options) -> Result<u8> {
    ensure!(
        options.uploader_revoked,
        "Revoke the uploader before readback verification"
    );
    let image = options
        .vhdx
        .as_deref()
        .map(|p| (ImageFormat::Vhdx, p, options))
        .or_else(|| {
            options
                .e01
                .as_deref()
                .map(|p| (ImageFormat::E01, p, options))
        });
    ensure!(
        image.is_some() || (!options.zip && options.zip_recipient.is_none()),
        "Image ZIP output requires --vhdx or --e01"
    );
    let root = platform::canonicalize(&options.incoming)?;
    verify_to_receipt(
        Source::Local(&root),
        &options.delivery,
        &options.sha256,
        options.max_uncompressed_gib,
        options.restore.as_deref(),
        image,
        &options.receipt,
    )
}
pub(crate) fn run_s3(
    options: &crate::s3::VerifyArgs,
    bucket: &crate::s3::Bucket,
    name: &str,
) -> Result<u8> {
    verify_to_receipt(
        Source::S3(bucket),
        name,
        &options.sha256,
        options.max_uncompressed_gib,
        options.restore.as_deref(),
        None,
        &options.receipt,
    )
}
fn verify_to_receipt(
    source: Source<'_>,
    delivery: &str,
    sha256: &str,
    max_uncompressed_gib: u64,
    restore: Option<&Path>,
    image: Option<(ImageFormat, &Path, &Options)>,
    receipt_path: &Path,
) -> Result<u8> {
    let receipt_path = crate::paths::resolve_future(receipt_path)?;
    ensure!(!receipt_path.exists(), "Receipt path must be new");
    if let Source::Local(root) = &source {
        ensure!(
            !receipt_path.starts_with(root),
            "Receipt must be outside incoming"
        );
    }
    if let Some(restore) = restore {
        let path = crate::paths::resolve_future(restore)?;
        ensure!(
            !receipt_path.starts_with(&path) && !path.starts_with(&receipt_path),
            "Receipt and restore output must be separate"
        );
    }
    #[cfg(not(target_pointer_width = "64"))]
    ensure!(image.is_none(), "Image export requires a 64-bit receiver");
    #[cfg(target_pointer_width = "64")]
    let export = image
        .map(|(format, path, options)| {
            crate::receiver_image::Export::prepare(
                format,
                path,
                &receipt_path,
                match source {
                    Source::Local(root) => Some(root),
                    Source::S3(_) => None,
                },
                options.zip,
                options.zip_recipient.as_deref(),
            )
        })
        .transpose()?;
    #[cfg(target_pointer_width = "64")]
    let staged_restore = export.as_ref().map(|export| export.restored());
    #[cfg(target_pointer_width = "64")]
    let restore = staged_restore.as_deref().or(restore);
    let receipt = verify_objects(
        &source,
        delivery,
        sha256,
        max_uncompressed_gib
            .checked_mul(1 << 30)
            .context("Uncompressed quota overflow")?,
        restore,
        None,
    )?;
    #[cfg(target_pointer_width = "64")]
    let receipt = if let Some(export) = export {
        let mut receipt = receipt;
        let descriptor = read_delivery(&source, delivery, sha256)?;
        export.write(&mut receipt, &descriptor.objects)?;
        receipt
    } else {
        receipt
    };
    if image.is_none() {
        collect::write_json_new(&receipt_path, &receipt)?;
    }
    crate::ui::field("Readback integrity", "Verified");
    receipt.case_metadata.display();
    crate::ui::field(
        "Acquisition state",
        crate::ui::state_label(&receipt.acquisition_state),
    );
    crate::ui::field("Receipt", receipt_path.display());
    Ok(if receipt.acquisition_state == "Partial" {
        3
    } else {
        0
    })
}
pub(crate) fn verify(
    inputs: &Inputs,
    closed: Option<&BTreeMap<String, crate::sftp_receive::Closed>>,
) -> Result<Receipt> {
    let root = platform::canonicalize(&inputs.incoming)?;
    verify_objects(
        &Source::Local(&root),
        &inputs.delivery,
        &inputs.sha256,
        inputs.max_decoded_bytes,
        inputs.restore.as_deref(),
        closed,
    )
}
fn read_delivery(
    source: &Source<'_>,
    delivery_name: &str,
    expected_hash: &str,
) -> Result<Delivery> {
    ensure!(
        digest_valid(expected_hash),
        "Expected a 64-character lowercase Delivery SHA256"
    );
    let mut data = Vec::new();
    source
        .open(delivery_name)?
        .take(MAX_METADATA + 1)
        .read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= MAX_METADATA && crate::model::sha256(&data) == expected_hash,
        "Delivery SHA256 mismatch"
    );
    Ok(serde_json::from_slice(&data)?)
}
fn verify_objects(
    source: &Source<'_>,
    delivery_name: &str,
    expected_hash: &str,
    max_decoded_bytes: u64,
    restore: Option<&Path>,
    closed: Option<&BTreeMap<String, crate::sftp_receive::Closed>>,
) -> Result<Receipt> {
    let started = Instant::now();
    let delivery = read_delivery(source, delivery_name, expected_hash)?;
    let partition =
        delivery.kind == crate::forensic_copy::SFTP_KIND && matches!(source, Source::Local(_));
    ensure!(
        delivery.schema_version == 1
            && (partition
                || delivery.kind
                    == match source {
                        Source::Local(_) => "KumadeSftpDelivery",
                        Source::S3(_) => "KumadeS3Delivery",
                    }),
        "Unsupported delivery schema"
    );
    let id = uuid::Uuid::parse_str(&delivery.delivery_id)?;
    ensure!(
        id.to_string() == delivery.delivery_id && delivery_name == format!("{id}-delivery.json"),
        "Delivery ID/name mismatch"
    );
    ensure!(
        relative(&delivery.collection_name)?.len() == 1,
        "Invalid collection name"
    );
    let mut names = HashSet::new();
    let mut paths = HashSet::new();
    let mut parents = HashSet::new();
    let mut objects = HashMap::new();
    let (mut stored_bytes, mut logical_bytes) = (0u64, 0u64);
    for object in &delivery.objects {
        crate::sftp::validate_object_name(&object.name)?;
        ensure!(
            object.name.starts_with(&format!("{id}-"))
                && object.name != delivery_name
                && names.insert(object.name.clone()),
            "Foreign/duplicate object name"
        );
        ensure!(
            digest_valid(&object.logical_sha256) && digest_valid(&object.stored_sha256),
            "Invalid object hash"
        );
        let parts = relative(&object.relative_path)?;
        let path = object.relative_path.to_lowercase();
        ensure!(
            !parents.contains(&path) && paths.insert(path),
            "Duplicate or conflicting output path"
        );
        for end in 1..parts.len() {
            let parent = parts[..end].join("/").to_lowercase();
            ensure!(!paths.contains(&parent), "File/directory collision");
            parents.insert(parent);
        }
        stored_bytes = stored_bytes
            .checked_add(object.stored_bytes)
            .context("Stored size overflow")?;
        logical_bytes = logical_bytes
            .checked_add(object.logical_bytes)
            .context("Decoded size overflow")?;
        ensure!(
            logical_bytes <= max_decoded_bytes,
            "Uncompressed data exceeds --max-uncompressed-gib"
        );
        if let Some(closed) = closed {
            let info = closed
                .get(&object.name)
                .context("Object was not sealed by this receiver")?;
            let (bytes, hash) = crate::sftp_receive::closed_info(info);
            ensure!(
                bytes == object.stored_bytes && hash == object.stored_sha256,
                "Receiver/object inventory mismatch"
            );
        }
        objects.insert(object.relative_path.as_str(), object);
    }
    if let Some(closed) = closed {
        ensure!(
            closed
                .keys()
                .filter(|name| !name.starts_with("probe-") && name.as_str() != delivery_name)
                .count()
                == names.len(),
            "Unlisted completed upload objects"
        );
    }
    // Keep a bounded readback budget while allowing large partition images on slower receivers.
    let extra_seconds = if partition {
        logical_bytes / (4 * 1024 * 1024)
    } else {
        0
    };
    let deadline = started + Duration::from_secs(3600 + extra_seconds);
    let restore = if let Some(path) = restore {
        let path = crate::paths::resolve_future(path)?;
        ensure!(
            !path.exists()
                && !matches!(source, Source::Local(root) if path.starts_with(root) || root.starts_with(&path)),
            "Restore directory must be new and outside incoming"
        );
        let parent = path.parent().context("Missing restore parent")?;
        let staged = tempfile::Builder::new()
            .prefix(".kumade-unverified-")
            .tempdir_in(parent)?;
        ensure!(
            platform::protect_output_root(staged.path())? != "FilesystemHasNoPersistentACLs",
            "Restore requires access controls"
        );
        Some((staged, path))
    } else {
        None
    };
    for object in &delivery.objects {
        ensure!(
            Instant::now() < deadline,
            "Readback verification exceeded its time budget"
        );
        let mut stored = HashedReader::new(source.open(&object.name)?, object.stored_bytes);
        let mut reader = decoded(&mut stored, &object.encoding)?;
        let mut buffer = vec![0u8; 1024 * 1024];
        let mut hash = Sha256::new();
        let mut total = 0u64;
        let mut output = if let Some((staged, _)) = &restore {
            let root = staged.path();
            let path =
                root.join(relative(&object.relative_path)?.join(std::path::MAIN_SEPARATOR_STR));
            let parent = path.parent().context("Missing output parent")?;
            fs::create_dir_all(parent)?;
            ensure!(
                platform::canonicalize(parent)?.starts_with(root),
                "Restore path escaped output root"
            );
            let file = OpenOptions::new().write(true).create_new(true).open(path)?;
            platform::validate_open_file(&file, root)?;
            let sparse = platform::enable_sparse_output(&file);
            Some((file, sparse))
        } else {
            None
        };
        loop {
            let limit = buffer.len().min(
                object
                    .logical_bytes
                    .saturating_sub(total)
                    .saturating_add(1)
                    .min(usize::MAX as u64) as usize,
            );
            let n = reader.read(&mut buffer[..limit])?;
            if n == 0 {
                break;
            }
            ensure!(Instant::now() < deadline, "Verification timeout");
            total = total
                .checked_add(n as u64)
                .context("Decoded size overflow")?;
            ensure!(
                total <= object.logical_bytes,
                "Decoded object exceeds declared length"
            );
            hash.update(&buffer[..n]);
            if let Some((file, sparse)) = &mut output {
                if *sparse && buffer[..n].iter().all(|b| *b == 0) {
                    file.seek_relative(n as i64)?;
                } else {
                    file.write_all(&buffer[..n])?;
                }
            }
        }
        ensure!(
            total == object.logical_bytes && hex(&hash.finalize()) == object.logical_sha256,
            "Logical hash mismatch: {}",
            object.relative_path
        );
        drop(reader);
        stored
            .check(&object.stored_sha256)
            .with_context(|| format!("Stored hash mismatch: {}", object.name))?;
        if let Some((file, _)) = output {
            file.set_len(total)?;
            file.sync_all()?;
        }
    }
    let (count, collector_state, partition_image_sha256) = if partition {
        ensure!(
            delivery.summary.is_none(),
            "Unexpected triage summary on partition delivery"
        );
        let hash = verify_partition_report(source, &objects, &delivery)?;
        (1, "Transferred".to_string(), Some(hash))
    } else {
        let summary = delivery
            .summary
            .as_ref()
            .context("Missing collection summary")?;
        let count = verify_collection(source, &objects, summary)?;
        (count, summary.completeness.clone(), None)
    };
    if let Some((staged, destination)) = restore {
        publish_restore(staged, &destination)?;
    }
    let acquisition_state = match collector_state.as_str() {
        "Transferred" => "VerifiedPartitionImage",
        "PendingServerReadbackVerification" => crate::model::COMPLETE_STATE,
        _ => "Partial",
    };
    Ok(Receipt {
        case_metadata: delivery
            .summary
            .map(|summary| summary.case_metadata)
            .unwrap_or_default(),
        schema_version: 1,
        kind: match source {
            Source::Local(_) => "KumadeTrustedSftpReadback",
            Source::S3(_) => "KumadeTrustedS3Readback",
        }
        .into(),
        version: env!("CARGO_PKG_VERSION").into(),
        verified_utc: utc_now(),
        delivery_id: delivery.delivery_id,
        delivery_sha256: expected_hash.into(),
        collection_name: delivery.collection_name,
        objects_verified: delivery.objects.len(),
        payload_records_verified: count,
        stored_bytes,
        logical_bytes,
        payload_hashes_verified: true,
        partition_image_sha256,
        vhdx: None,
        e01: None,
        acquisition_state: acquisition_state.into(),
        collector_acquisition_state: collector_state,
        limitations: if partition {
            vec!["Readback verifies the transferred partition bytes. Compare DeliverySHA256 with the collector. A live source can change during acquisition.".into()]
        } else {
            vec!["Readback integrity does not establish source authenticity or acquisition completeness. Compare DeliverySHA256 with the collector over a trusted channel.".into(),"Source timestamps/ACLs and named streams remain inventories/exports, not native metadata restoration.".into()]
        },
    })
}

fn verify_partition_report(
    source: &Source<'_>,
    objects: &HashMap<&str, &Object>,
    delivery: &Delivery,
) -> Result<String> {
    let required = |path: &str, suffix: &str| -> Result<&Object> {
        let object = objects
            .get(path)
            .context("Missing partition delivery object")?;
        ensure!(
            object.name == format!("{}-{suffix}", delivery.delivery_id),
            "Unexpected partition object name"
        );
        Ok(object)
    };
    ensure!(
        objects.len() == 3,
        "Unexpected partition delivery inventory"
    );
    required("RemoteJournal.jsonl", "journal.jsonl")?;
    let metadata = required("ForensicCopy.json", "meta-partition")?;
    let report: crate::forensic_copy::Report<serde_json::Value, String> =
        serde_json::from_slice(&read_metadata(source, metadata)?)?;
    ensure!(
        report.schema_version == 1
            && report.status == "Transferred"
            && report.error.is_none()
            && report.finished_utc.is_some()
            && report.hash_requested
            && !report.verified
            && report.image_sha256.is_none()
            && report.readback == "PendingTrustedServerVerification"
            && crate::paths::run_name(&report.computer, &report.started_utc)?
                == delivery.collection_name,
        "Invalid partition acquisition report"
    );
    ensure!(
        relative(&report.image)?.len() == 1 && report.image.ends_with(".dd"),
        "Invalid partition image path"
    );
    let image = required(&report.image, "payload-partition")?;
    ensure!(
        report.expected_bytes > 0
            && report.logical_sector_size.is_power_of_two()
            && report
                .expected_bytes
                .is_multiple_of(u64::from(report.logical_sector_size))
            && image.logical_bytes == report.expected_bytes
            && report.bytes_copied == report.expected_bytes
            && report.acquired_sha256.as_ref() == Some(&image.logical_sha256),
        "Partition image length or SHA-256 differs from the acquisition report"
    );
    Ok(image.logical_sha256.clone())
}

fn verify_collection(
    source: &Source<'_>,
    objects: &HashMap<&str, &Object>,
    delivery_summary: &Summary,
) -> Result<usize> {
    // Collections from Kumade 1.1 and earlier keep their records at the root.
    let layout = crate::paths::Layout::of_paths(objects.keys().copied());
    let record = |name: &str| layout.record(name);
    for name in [
        "Plan.json",
        "Run.json",
        "Manifest.jsonl",
        "Manifest.csv",
        "Coverage.csv",
        "Errors.csv",
        "Summary.json",
        "Seal.json",
        "DiscoveryIssues.csv",
    ]
    .map(record)
    .into_iter()
    .chain(["client_info.json".to_owned()])
    {
        ensure!(
            objects.contains_key(name.as_str()),
            "Missing required collection metadata: {name}"
        );
    }
    let metadata = |name: &str| -> Result<Vec<u8>> {
        read_metadata(source, objects.get(name).context("Missing metadata")?)
    };
    let summary: Summary = serde_json::from_slice(&metadata(&record("Summary.json"))?)?;
    summary
        .case_metadata
        .check_run(&serde_json::from_slice(&metadata(&record("Run.json"))?)?)?;
    ensure!(
        serde_json::to_value(&summary)? == serde_json::to_value(delivery_summary)?,
        "Summary differs from delivery"
    );
    ensure!(
        matches!(
            summary.completeness.as_str(),
            "PendingServerReadbackVerification" | "Partial"
        ),
        "Invalid collector acquisition state"
    );
    let seal: serde_json::Value = serde_json::from_slice(&metadata(&record("Seal.json"))?)?;
    for (name, expected) in seal["MetadataSHA256"]
        .as_object()
        .context("Missing seal inventory")?
    {
        ensure!(
            objects
                .get(name.as_str())
                .is_some_and(|o| Some(o.logical_sha256.as_str()) == expected.as_str()),
            "Sealed metadata hash mismatch: {name}"
        );
    }
    for name in [
        "Plan.json",
        "Run.json",
        "Manifest.jsonl",
        "Manifest.csv",
        "Coverage.csv",
        "Errors.csv",
        "Summary.json",
        "DiscoveryIssues.csv",
    ]
    .map(record)
    {
        ensure!(
            seal["MetadataSHA256"].get(&name).is_some(),
            "Required metadata not sealed: {name}"
        );
    }
    let plan: Plan = serde_json::from_slice(&metadata(&record("Plan.json"))?)?;
    let mut expected: HashSet<_> = plan.files.iter().map(|f| f.id.as_str()).collect();
    ensure!(
        expected.len() == plan.files.len(),
        "Duplicate planned observation IDs"
    );
    let mut memory = false;
    let pagefiles: Vec<Record> = if seal["MetadataSHA256"]
        .get(crate::pagefile::INVENTORY)
        .is_some()
    {
        serde_json::from_slice(&metadata(crate::pagefile::INVENTORY)?)?
    } else {
        Vec::new()
    };
    let mut expected_pagefiles: std::collections::HashMap<_, _> = pagefiles
        .into_iter()
        .map(|r| (r.observation_id.clone(), r))
        .collect();
    let mut seen = HashSet::new();
    let (mut count, mut acquired, mut partial, mut failed, mut bytes) =
        (0usize, 0u64, 0u64, 0u64, 0u64);
    let manifest = objects[record("Manifest.jsonl").as_str()];
    let mut manifest_bytes = HashedReader::new(
        decoded(source.open(&manifest.name)?, &manifest.encoding)?,
        manifest.logical_bytes,
    );
    let mut reader = BufReader::new(&mut manifest_bytes);
    loop {
        let mut line = Vec::new();
        let n = (&mut reader)
            .take(1024 * 1024 + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        ensure!(n <= 1024 * 1024, "Manifest record exceeds 1 MiB");
        let record: Record = serde_json::from_slice(&line)?;
        ensure!(
            seen.insert(record.observation_id.clone()) && !record.verified,
            "Duplicate or prematurely verified record"
        );
        if let Some(mut paired) = expected_pagefiles.remove(&record.observation_id) {
            paired.verified = false;
            if let Some(path) = paired.relative_output_path {
                paired.relative_output_path = Some(format!("Early/{path}"));
                if paired.status == "Acquired" {
                    paired.status = "Transferred".into();
                }
            }
            ensure!(
                serde_json::to_value(&paired)? == serde_json::to_value(&record)?,
                "Remote paired pagefile differs from sealed inventory"
            );
        } else if !expected.remove(record.observation_id.as_str()) {
            ensure!(
                plan.memory_requested
                    && !memory
                    && record.source_id == "Memory"
                    && record.artifact_ids == "windows.memory"
                    && matches!(record.status.as_str(), "Transferred" | "Partial" | "Failed"),
                "Unexpected acquisition record"
            );
            memory = true;
        }
        if let Some(path) = record.relative_output_path.as_deref() {
            let object = objects.get(path).context("Missing record payload")?;
            ensure!(
                record.sha256.as_ref() == Some(&object.logical_sha256)
                    && record.bytes_read == object.logical_bytes,
                "Payload/record mismatch"
            );
            count += 1;
        } else {
            ensure!(
                record.status != "Transferred" && record.bytes_read == 0,
                "Missing transferred payload"
            );
        }
        match record.status.as_str() {
            "Transferred" => acquired += 1,
            "Partial" => partial += 1,
            "Failed" => failed += 1,
            "NotPresent" => ensure!(record.bytes_read == 0, "Absent record contains data"),
            _ => bail!("Unknown remote acquisition status"),
        }
        bytes = bytes
            .checked_add(record.bytes_read)
            .context("Record byte overflow")?;
    }
    manifest_bytes
        .check(&manifest.logical_sha256)
        .context("Manifest changed during readback")?;
    ensure!(
        expected.is_empty() && expected_pagefiles.is_empty() && memory == plan.memory_requested,
        "Incomplete acquisition manifest"
    );
    ensure!(
        summary.collected == acquired
            && summary.partial == partial
            && summary.failed == failed
            && summary.bytes_acquired == bytes,
        "Summary counters differ from records"
    );
    Ok(count)
}

pub(crate) fn publish_restore(staged: tempfile::TempDir, destination: &Path) -> Result<()> {
    // Publish only after every object, the manifest and the summary have verified.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        collect::commit_payload(staged.path(), destination)
            .context("Cannot publish verified restore directory")?;
        let _ = staged.keep();
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        // Directory hard links cannot implement the exclusive-rename fallback.
        fs::create_dir(destination)?;
        ensure!(
            platform::protect_output_root(destination)? != "FilesystemHasNoPersistentACLs",
            "Restore requires access controls"
        );
        for entry in fs::read_dir(staged.path())? {
            let entry = entry?;
            fs::rename(entry.path(), destination.join(entry.file_name()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths_and_device_names_cannot_escape_or_open_special_windows_files() {
        for path in [
            "../escape",
            "/absolute",
            "C:/absolute",
            "a\\b",
            "a//b",
            "a/./b",
            "a/CON.txt",
            "a/COM1",
            "a/CONIN$",
            "a/conin$.pf",
            "a/CONOUT$.txt",
            "a/Clock$.pf",
            "a/NUL",
            "a/trailing.",
            "a/trailing ",
        ] {
            assert!(relative(path).is_err(), "{path}");
        }
        assert_eq!(relative("C/Windows/Prefetch/APP.pf").unwrap().len(), 4);
    }
    #[test]
    fn exported_device_names_are_safe_distinct_and_reversible() {
        let mut outputs = HashSet::new();
        for name in [
            "CONIN$",
            "conin$.pf",
            "CONOUT$.txt",
            "cOnOuT$.pf",
            "CLOCK$",
            "Clock$.pf",
            "%43lock$.pf",
            "CON.txt",
            "LPT1.pf",
        ] {
            let encoded = crate::paths::encode_component(name);
            assert_ne!(encoded, name, "{name}");
            assert!(
                relative(&format!("C/Windows/Prefetch/{encoded}")).is_ok(),
                "{encoded}"
            );
            assert!(outputs.insert(encoded), "Export-name collision");
        }
        assert_eq!(crate::paths::encode_component("Clock$.pf"), "%43lock$.pf");
        assert_eq!(
            crate::paths::encode_component("%43lock$.pf"),
            "%2543lock$.pf"
        );
    }
    struct IncomingDirectory(PathBuf);

    impl crate::sftp::RemoteWrite for File {
        fn finish(self: Box<Self>) -> Result<()> {
            Ok(self.sync_all()?)
        }
    }

    impl crate::sftp::Store for IncomingDirectory {
        fn create(&self, name: &str, _: u32) -> Result<Box<dyn crate::sftp::RemoteWrite>> {
            Ok(Box::new(File::create_new(self.0.join(name))?))
        }
    }
    fn partition_report(length: usize) -> crate::forensic_copy::Report<String, String> {
        crate::forensic_copy::Report {
            schema_version: 1,
            version: "test".into(),
            computer: "TEST".into(),
            started_utc: utc_now(),
            finished_utc: None,
            status: "InProgress".into(),
            source: "/dev/sda1".into(),
            destination: "SFTP test port 2222".into(),
            expected_bytes: length as u64,
            bytes_copied: 0,
            logical_sector_size: 512,
            image: "sda1.dd".into(),
            hash_requested: true,
            acquired_sha256: None,
            image_sha256: None,
            readback: "PendingTrustedServerVerification".into(),
            verified: false,
            consistency: "Test fixture".into(),
            snapshot: None,
            error: None,
        }
    }
    #[test]
    fn partition_delivery_requires_exact_report_length_and_hash_before_restore() {
        let temp = tempfile::tempdir().unwrap();
        let incoming = temp.path().join("incoming");
        fs::create_dir(&incoming).unwrap();
        let target = crate::sftp::Target::from_store(
            std::sync::Arc::new(IncomingDirectory(incoming.clone())),
            true,
        )
        .unwrap();
        let data = vec![27; 8192];
        let mut report = partition_report(data.len());
        report.logical_sector_size = 4096;
        let (delivery, sha256) = target
            .send_partition(&mut data.as_slice(), &mut report, true)
            .unwrap();
        let restore = temp.path().join("restore");
        let mut inputs = Inputs {
            incoming: incoming.clone(),
            delivery: delivery.clone(),
            sha256,
            max_decoded_bytes: 65536,
            restore: Some(restore.clone()),
        };
        let receipt = verify(&inputs, None).unwrap();
        assert_eq!(receipt.acquisition_state, "VerifiedPartitionImage");
        assert_eq!(
            receipt.partition_image_sha256,
            Some(crate::model::sha256(&data))
        );
        assert_eq!(fs::read(restore.join("sda1.dd")).unwrap(), data);
        #[cfg(target_pointer_width = "64")]
        {
            let vhdx = temp.path().join("partition.vhdx");
            let image_receipt = temp.path().join("vhdx-receipt.json");
            let exit = run(&Options {
                incoming: incoming.clone(),
                delivery: delivery.clone(),
                sha256: inputs.sha256.clone(),
                max_uncompressed_gib: 1,
                restore: None,
                receipt: image_receipt.clone(),
                zip: false,
                zip_recipient: None,
                vhdx: Some(vhdx),
                e01: None,
                uploader_revoked: true,
            })
            .unwrap();
            assert_eq!(exit, 0);
            let disk_receipt: Receipt =
                serde_json::from_reader(File::open(&image_receipt).unwrap()).unwrap();
            let image = disk_receipt.vhdx.unwrap();
            assert_eq!(image.layout, "PartitionAtSectorZero");
            assert_eq!(image.virtual_bytes, data.len() as u64);
            assert_eq!(image.virtual_media_sha256, crate::model::sha256(&data));
        }
        #[cfg(target_pointer_width = "64")]
        {
            let output = temp.path().join("partition.e01");
            let path = temp.path().join("partition-receipt.json");
            let mut options = Options {
                incoming: incoming.clone(),
                delivery: delivery.clone(),
                sha256: inputs.sha256.clone(),
                max_uncompressed_gib: 1,
                restore: None,
                vhdx: None,
                e01: Some(output.clone()),
                zip: false,
                zip_recipient: None,
                receipt: temp.path().join("partition.e02"),
                uploader_revoked: true,
            };
            assert!(run(&options).is_err());
            assert!(!output.exists() && !options.receipt.exists());
            options.receipt = path.clone();
            assert_eq!(run(&options).unwrap(), 0);
            let receipt: Receipt = serde_json::from_reader(File::open(path).unwrap()).unwrap();
            let e01 = receipt.e01.unwrap();
            assert_eq!(e01.media.layout, "PartitionAtSectorZero");
            assert_eq!(e01.media.logical_sector_bytes, 4096);
            assert_eq!(e01.media.virtual_media_sha256, crate::model::sha256(&data));
            assert_eq!(e01.segments.len(), 1);
            let image = ewf_image::Image::open(&output).unwrap();
            assert_eq!(image.bytes_per_sector(), Some(4096));
            let mut copied = vec![0; data.len()];
            assert_eq!(image.read_at(&mut copied, 0).unwrap(), data.len());
            assert_eq!(copied, data);
        }
        // A self-consistently rehashed inventory still cannot attest a truncated acquisition.
        report.expected_bytes *= 2;
        let bytes = serde_json::to_vec(&report).unwrap();
        let mut descriptor: serde_json::Value =
            serde_json::from_slice(&fs::read(incoming.join(&delivery)).unwrap()).unwrap();
        let entry = descriptor["Objects"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|o| o["RelativePath"] == "ForensicCopy.json")
            .unwrap();
        fs::write(incoming.join(entry["Name"].as_str().unwrap()), &bytes).unwrap();
        for key in ["StoredSha256", "LogicalSha256"] {
            entry[key] = crate::model::sha256(&bytes).into();
        }
        for key in ["StoredBytes", "LogicalBytes"] {
            entry[key] = bytes.len().into();
        }
        let bytes = serde_json::to_vec(&descriptor).unwrap();
        fs::write(incoming.join(&delivery), &bytes).unwrap();
        inputs.sha256 = crate::model::sha256(&bytes);
        let invalid = temp.path().join("invalid");
        inputs.restore = Some(invalid.clone());
        assert!(
            verify(&inputs, None)
                .err()
                .unwrap()
                .to_string()
                .contains("acquisition report")
        );
        assert!(!invalid.exists());
    }

    #[test]
    fn source_read_failure_never_seals_a_partition_delivery() {
        let temp = tempfile::tempdir().unwrap();
        let target = crate::sftp::Target::from_store(
            std::sync::Arc::new(IncomingDirectory(temp.path().into())),
            false,
        )
        .unwrap();
        let mut report = partition_report(8192);
        let data = vec![27; 4096];
        let err = target
            .send_partition(&mut data.as_slice(), &mut report, true)
            .unwrap_err();
        assert!(err.to_string().contains("ended early"));
        assert_eq!(report.bytes_copied, 4096);
        assert!(
            !temp
                .path()
                .join(format!("{}-delivery.json", target.id()))
                .exists()
        );
    }

    #[test]
    fn correct_stored_hash_does_not_allow_a_gzip_length_bomb() {
        let root = tempfile::tempdir().unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&vec![0u8; 1024 * 1024]).unwrap();
        let stored = encoder.finish().unwrap();
        let name = format!("{id}-payload-test");
        fs::write(root.path().join(&name), &stored).unwrap();
        let object = Object {
            name,
            relative_path: "C/file".into(),
            encoding: "gzip".into(),
            logical_bytes: 1,
            logical_sha256: crate::model::sha256(&[0]),
            stored_bytes: stored.len() as u64,
            stored_sha256: crate::model::sha256(&stored),
        };
        let summary = serde_json::json!({"SchemaVersion":1,"RunId":"run","Version":"test","StartedUtc":"","FinishedUtc":"","Completeness":"PendingServerReadbackVerification","Collected":1,"Partial":0,"Failed":0,"DiscoveryErrors":0,"BytesAcquired":1,"CatalogSha256":""});
        let delivery=serde_json::to_vec(&serde_json::json!({"SchemaVersion":1,"Kind":"KumadeSftpDelivery","DeliveryId":id,"CollectionName":"HOST","Objects":[object],"Summary":summary})).unwrap();
        let name = format!("{id}-delivery.json");
        fs::write(root.path().join(&name), &delivery).unwrap();
        let error = verify(
            &Inputs {
                incoming: root.path().to_owned(),
                delivery: name,
                sha256: crate::model::sha256(&delivery),
                max_decoded_bytes: 1024,
                restore: None,
            },
            None,
        )
        .err()
        .unwrap();
        assert!(
            error
                .to_string()
                .contains("Decoded object exceeds declared length"),
            "{error:#}"
        );
    }
}
