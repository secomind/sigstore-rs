//
// Copyright 2022 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use const_oid::db::rfc5280::ID_KP_CODE_SIGNING;
use pki_types::{CertificateDer, TrustAnchor, UnixTime};
use webpki::{EndEntityCert, KeyUsage, VerifiedPath};

use crate::errors::{Result as SigstoreResult, SigstoreError};

/// A collection of trusted root certificates.
#[derive(Default, Debug)]
pub(crate) struct CertificatePool {
    trusted_roots: Vec<TrustAnchor<'static>>,
    intermediates: Vec<CertificateDer<'static>>,
}

impl CertificatePool {
    /// Builds a `CertificatePool` instance using the provided list of [`Certificate`].
    pub(crate) fn from_certificates<'r, 'i, R, I>(
        trusted_roots: R,
        untrusted_intermediates: I,
    ) -> SigstoreResult<CertificatePool>
    where
        R: IntoIterator<Item = CertificateDer<'r>>,
        I: IntoIterator<Item = CertificateDer<'i>>,
    {
        Ok(CertificatePool {
            trusted_roots: trusted_roots
                .into_iter()
                .map(|x| Ok(webpki::anchor_from_trusted_cert(&x)?.to_owned()))
                .collect::<std::result::Result<Vec<_>, webpki::Error>>()?,
            intermediates: untrusted_intermediates
                .into_iter()
                .map(|i| i.into_owned())
                .collect(),
        })
    }

    /// Ensures the given certificate has been issued by one of the trusted root certificates
    /// An `Err` is returned when the verification fails.
    ///
    /// **Note well:** certificates issued by Fulcio are, by design, valid only
    /// for a really limited amount of time.
    /// Because of that the validity checks performed by this method are more
    /// relaxed. The validity checks are done inside of
    /// [`crate::crypto::verify_validity`] and [`crate::crypto::verify_expiration`].
    pub(crate) fn verify_pem_cert(
        &self,
        cert_pem: &[u8],
        verification_time: Option<UnixTime>,
    ) -> SigstoreResult<()> {
        let cert_pem = pem::parse(cert_pem)?;
        if cert_pem.tag() != "CERTIFICATE" {
            return Err(SigstoreError::CertificatePoolError(
                "PEM file is not a certificate".into(),
            ));
        }

        self.verify_der_cert(cert_pem.contents(), verification_time)
    }

    /// Ensures the given certificate has been issued by one of the trusted root certificates
    /// An `Err` is returned when the verification fails.
    ///
    /// **Note well:** certificates issued by Fulcio are, by design, valid only
    /// for a really limited amount of time.
    /// Because of that the validity checks performed by this method are more
    /// relaxed. The validity checks are done inside of
    /// [`crate::crypto::verify_validity`] and [`crate::crypto::verify_expiration`].
    pub(crate) fn verify_der_cert(
        &self,
        der: &[u8],
        verification_time: Option<UnixTime>,
    ) -> SigstoreResult<()> {
        let der = CertificateDer::from(der);
        let cert = EndEntityCert::try_from(&der)?;
        let time = std::time::Duration::from_secs(chrono::Utc::now().timestamp() as u64);

        self.verify_cert_with_time(
            &cert,
            verification_time.unwrap_or(UnixTime::since_unix_epoch(time)),
        )?;

        Ok(())
    }

    pub(crate) fn verify_cert_with_time<'a, 'cert>(
        &'a self,
        cert: &'cert EndEntityCert<'cert>,
        verification_time: UnixTime,
    ) -> Result<VerifiedPath<'cert>, webpki::Error>
    where
        'a: 'cert,
    {
        self.verify_cert_with_intermediates(cert, verification_time, self.intermediates.as_slice())
    }

    /// Like [`verify_cert_with_time`](CertificatePool::verify_cert_with_time),
    /// but building the chain with `intermediates` as the untrusted
    /// intermediate set instead of this pool's own. Backs
    /// [`ChainedCertificatePool`]; exposed crate-internally so the wrapper
    /// never has to clone the pool (trusted roots included) to add
    /// per-bundle intermediates.
    pub(crate) fn verify_cert_with_intermediates<'a, 'cert>(
        &'a self,
        cert: &'cert EndEntityCert<'cert>,
        verification_time: UnixTime,
        intermediates: &'a [CertificateDer<'a>],
    ) -> Result<VerifiedPath<'cert>, webpki::Error>
    where
        'a: 'cert,
    {
        let signing_algs = super::backend::verification_algs();
        let eku_code_signing = ID_KP_CODE_SIGNING.as_bytes();

        // `required_if_present`, not `required`: webpki applies this one
        // validator to every certificate in the path, leaf and
        // intermediates alike. Intermediates commonly carry no EKU
        // extension at all (RFC 5280: absent EKU means valid for all
        // purposes — e.g. the intermediate CA in a private cosign CA
        // hierarchy), and `required` would reject such chains outright.
        // A leaf that *does* carry an EKU is still held to codeSigning
        // here; a leaf with no EKU extension is rejected by every caller
        // of this pool, which separately enforces codeSigning EKU on the
        // leaf (`verify_key_usages` / `is_leaf` / `is_trusted`).
        cert.verify_for_usage(
            signing_algs,
            &self.trusted_roots,
            intermediates,
            verification_time,
            KeyUsage::required_if_present(eku_code_signing),
            None,
            None,
        )
    }
}

/// A [`CertificatePool`] viewed together with extra untrusted
/// intermediates, without cloning the pool.
///
/// This is used for Sigstore bundles carrying an `X509CertificateChain`
/// verification material (`cosign sign --certificate/--certificate-chain`,
/// verified with `--allow-certificate-chain`): the bundle conveys the leaf
/// plus its intermediates, but — per the bundle spec — not the root, which
/// must come from the trusted root independently. The wrapper borrows the
/// pool (trusted roots) and the intermediate DER bytes; the only
/// allocation is the combined slice of [`CertificateDer`] descriptors
/// (thin `(ptr, len)` views), never a copy of any certificate.
pub(crate) struct ChainedCertificatePool<'a> {
    pool: &'a CertificatePool,
    intermediates: Vec<CertificateDer<'a>>,
}

impl<'a> ChainedCertificatePool<'a> {
    pub(crate) fn new(pool: &'a CertificatePool, intermediates: &'a [Vec<u8>]) -> Self {
        Self {
            pool,
            intermediates: pool
                .intermediates
                .iter()
                .cloned()
                .chain(
                    intermediates
                        .iter()
                        .map(|der| CertificateDer::from(der.as_slice())),
                )
                .collect(),
        }
    }

    /// Ensures the given certificate chains to one of the wrapped pool's
    /// trusted roots, considering the wrapped intermediates (in addition
    /// to the pool's own) as untrusted intermediates.
    pub(crate) fn verify_der_cert(
        &self,
        der: &[u8],
        verification_time: Option<UnixTime>,
    ) -> SigstoreResult<()> {
        let der = CertificateDer::from(der);
        let cert = EndEntityCert::try_from(&der)?;
        let time = std::time::Duration::from_secs(chrono::Utc::now().timestamp() as u64);

        self.pool.verify_cert_with_intermediates(
            &cert,
            verification_time.unwrap_or(UnixTime::since_unix_epoch(time)),
            self.intermediates.as_slice(),
        )?;

        Ok(())
    }
}
