// Copyright (C) 2026 Shirofune Security Co., Ltd.
// SPDX-License-Identifier: RPL-1.5

//! Publisher evidence for a display filter, never a trust or allow-list decision.
//! Only the certificate which verified the SignerInfo is considered. A display
//! name, PE version resource, or unrelated Microsoft countersignature cannot
//! qualify a file for the Microsoft filter.
use super::*;
use x509_cert::Certificate;

#[derive(Debug)]
pub(crate) struct Publisher {
    pub name: String,
    pub group: &'static str,
}

impl Default for Publisher {
    fn default() -> Self {
        Self {
            name: String::new(),
            group: "Unknown",
        }
    }
}

// SHA-256 of DER SubjectPublicKeyInfo from Microsoft-published issuing
// authorities. No online retrieval. Keep new/unknown Microsoft keys visible.
// Sources below are relative to https://www.microsoft.com/.
const MICROSOFT_ISSUERS: &[&str] = &[
    // pki/certs/MicrosoftWinPCA.crt
    "5e500a96c66432e0fb11d42e94bc5c683769b799aba25453257ffb6203dca2d4",
    // pki/certs/MicCodSigPCA_08-31-2010.crt
    "17139f06a3c117cef49a7ca60263017e1d667df819075c302969c41a2c77e506",
    // pki/certs/MicCodSigPCA_2010-07-06.crt
    "5126560ddbee6286e0e977e85ae9df020d8ddcf16bacf4bc38f0be6785dd6d7a",
    // pkiops/certs/MicCodSigPCA2011_2011-07-08.crt
    "403d745163781e8bc32dcd578fc66040ce004feb501362a4fc789ccfe1599a97",
    // pkiops/certs/Microsoft%20Code%20Signing%20PCA%202024.crt
    "50e824592caa59c7db9615d676738c7e4eee522622440c4c2152d0668d68c6d9",
    // pkiops/certs/Microsoft%20Windows%20Code%20Signing%20PCA%202024.crt
    "538e4ce828a4f6dfff063a06326081782bd1ac4e678bc4c3c104f84b6a4320b9",
    // pkiops/certs/MicWinProPCA2011_2011-10-19.crt
    "96fcf444012a77ea14f34f349c469c85e2749fce709e0bcdf2e5eab431cdccae",
    // pkiops/certs/Microsoft%20Windows%20Production%20PCA%202026%20RSA2048-SHA256.crt
    "55b432895a667ccfe8ec8b24c3d8f80352436afcd1739d308934654d0c68b7b5",
    // pkiops/certs/Windows%20Production%20PCA%202023.crt
    "0fb4ac795fcb2d074eb1997c5e91697c2fcaab336d2b2799ae807ddc6541be72",
];

fn subject(cert: &Certificate, oid: Oid) -> Option<String> {
    let mut attrs = cert
        .tbs_certificate
        .subject
        .0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .filter(|a| a.oid == oid);
    let value = &attrs.next()?.value;
    if attrs.next().is_some() || value.value().len() > 512 {
        return None;
    }
    let text = match value.tag() {
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String => {
            std::str::from_utf8(value.value()).ok()?.trim().to_owned()
        }
        Tag::BmpString if value.value().len().is_multiple_of(2) => {
            let utf16: Vec<_> = value
                .value()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_be_bytes(*b))
                .collect();
            String::from_utf16(&utf16).ok()?.trim().to_owned()
        }
        _ => return None,
    };
    (!text.is_empty() && !text.chars().any(char::is_control)).then_some(text)
}

impl Publisher {
    pub(super) fn from_certificate(cert: &Certificate, certs: &[CertificateChoices]) -> Self {
        const ORG: Oid = Oid::new_unwrap("2.5.4.10");
        const CN: Oid = Oid::new_unwrap("2.5.4.3");
        let org = subject(cert, ORG);
        let Some(name) = org.clone().or_else(|| subject(cert, CN)) else {
            return Self::default();
        };
        let mut publisher = Self {
            name,
            ..Self::default()
        };
        let tbs = &cert.tbs_certificate;
        if tbs.issuer == tbs.subject || tbs.signature != cert.signature_algorithm {
            return publisher;
        }
        let Some(sig) = cert.signature.as_bytes() else {
            return publisher;
        };
        let Ok(data) = tbs.to_der() else {
            return publisher;
        };
        // Check the direct issuer binding. This intentionally does not
        // evaluate chain trust, certificate lifetimes, or revocation.
        for choice in certs {
            let CertificateChoices::Certificate(issuer) = choice else {
                continue;
            };
            let ca = &issuer.tbs_certificate;
            if ca.subject != tbs.issuer {
                continue;
            }
            let key = &ca.subject_public_key_info;
            let Some(bytes) = key.subject_public_key.as_bytes() else {
                continue;
            };
            let algorithm: &dyn signature::VerificationAlgorithm =
                match (key.algorithm.oid, cert.signature_algorithm.oid) {
                    (RSA, RSA_SHA1) => &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
                    (RSA, RSA_SHA256) => &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                    (RSA, RSA_SHA384) => &signature::RSA_PKCS1_2048_8192_SHA384,
                    (RSA, RSA_SHA512) => &signature::RSA_PKCS1_2048_8192_SHA512,
                    (EC, EC_SHA256) => &signature::ECDSA_P256_SHA256_ASN1,
                    (EC, EC_SHA384) => &signature::ECDSA_P384_SHA384_ASN1,
                    _ => continue,
                };
            if signature::UnparsedPublicKey::new(algorithm, bytes)
                .verify(&data, sig)
                .is_err()
            {
                continue;
            }
            let Ok(spki) = key.to_der() else { continue };
            let ms_key = MICROSOFT_ISSUERS.contains(&crate::model::sha256(&spki).as_str());
            if ms_key && org.as_deref() == Some("Microsoft Corporation") {
                publisher.group = "Microsoft";
            } else if !ms_key && !publisher.name.to_ascii_lowercase().contains("microsoft") {
                publisher.group = "Other";
            }
            break;
        }
        publisher
    }
}
