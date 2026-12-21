//! Mach-O signing boundary. Portable ad-hoc Mach-O signing.

use std::path::Path;

use crate::model::Result;

/// Signs and verifies Mach-O files. [`AppleSigner`] is the implementation used by the library.
pub trait SigningBackend {
    /// Signs the file in place without a certificate, using the file name as the
    /// identifier, then verifies it.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read, signed, written or verified.
    fn sign_ad_hoc(&self, staged: &Path) -> Result<()>;
    /// Verifies the signature. Ad-hoc signatures are accepted. This does not
    /// establish who signed the file.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read or the signature is absent or invalid.
    fn verify(&self, path: &Path) -> Result<()>;
}

/// Portable signing and code-directory verification using apple-codesign.
pub struct AppleSigner;

impl SigningBackend for AppleSigner {
    fn sign_ad_hoc(&self, staged: &Path) -> Result<()> {
        let data =
            std::fs::read(staged).map_err(|e| crate::plan::io_error("read Mach-O", staged, e))?;
        let mut settings = apple_codesign::SigningSettings::default();
        settings.set_binary_identifier(
            apple_codesign::SettingsScope::Main,
            crate::plan::basename(staged)?,
        );
        let signer = apple_codesign::MachOSigner::new(&data).map_err(|e| {
            crate::model::Error::new(format!("prepare signing {}: {e}", staged.display()))
        })?;
        let mut signed = Vec::new();
        signer
            .write_signed_binary(&settings, &mut signed)
            .map_err(|e| crate::model::Error::new(format!("sign {}: {e}", staged.display())))?;
        std::fs::write(staged, signed)
            .map_err(|e| crate::plan::io_error("write signature", staged, e))?;
        self.verify(staged)
    }

    fn verify(&self, path: &Path) -> Result<()> {
        let data =
            std::fs::read(path).map_err(|e| crate::plan::io_error("read signature", path, e))?;
        let mut problems = apple_codesign::verify_macho_data(&data);
        // apple-codesign's generic verifier expects a CMS blob even on
        // ad-hoc signatures. Accept its CMS-only diagnostic strictly when
        // the CodeDirectory is explicitly ad-hoc and the CMS is empty.
        if let Ok(macho) = apple_codesign::MachOBinary::parse(&data)
            && let Ok(Some(signature)) = macho.code_signature()
            && let Ok(Some(cd)) = signature.code_directory()
            && cd.flags.contains(apple_codesign::CodeSignatureFlags::ADHOC)
            && signature
                .signature_data()
                .is_ok_and(|cms| cms.is_none_or(|data| data.is_empty()))
        {
            problems.retain(|p| {
                !matches!(
                    p.problem,
                    apple_codesign::VerificationProblemType::NoCryptographicSignature
                        | apple_codesign::VerificationProblemType::CmsError(_)
                )
            });
        }
        if !problems.is_empty() {
            let mut error = crate::model::Error::new(format!(
                "invalid or absent Mach-O signature: {problems:?}"
            ));
            error.0.binary = Some(path.to_path_buf());
            return Err(error);
        }
        Ok(())
    }
}

/// Check every architecture because thinning also removes signatures on slices.
pub(crate) fn loses_significant_signature(path: &Path) -> Result<bool> {
    let data =
        std::fs::read(path).map_err(|e| crate::plan::io_error("read Mach-O signature", path, e))?;
    let parsed = apple_codesign::MachFile::parse(&data)
        .map_err(|e| crate::model::Error::new(format!("inspect Mach-O signature: {e}")))?;
    for macho in parsed.iter_macho() {
        let signature = macho
            .code_signature()
            .map_err(|e| crate::model::Error::new(format!("inspect Mach-O signature: {e}")))?;
        if let Some(signature) = signature {
            let directory = signature.code_directory().map_err(|e| {
                crate::model::Error::new(format!("inspect Mach-O code directory: {e}"))
            })?;
            let adhoc = directory
                .is_some_and(|cd| cd.flags.contains(apple_codesign::CodeSignatureFlags::ADHOC));
            let cms = signature
                .signature_data()
                .map_err(|e| crate::model::Error::new(format!("inspect Mach-O CMS: {e}")))?
                .is_some_and(|data| !data.is_empty());
            let entitlements = signature
                .entitlements()
                .map_err(|e| crate::model::Error::new(format!("inspect Mach-O entitlements: {e}")))?
                .is_some()
                || signature
                    .entitlements_der()
                    .map_err(|e| {
                        crate::model::Error::new(format!("inspect Mach-O entitlements: {e}"))
                    })?
                    .is_some();
            if significant(adhoc, cms, entitlements) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn significant(adhoc: bool, cms: bool, entitlements: bool) -> bool {
    !adhoc || cms || entitlements
}

#[cfg(test)]
mod tests {
    #[test]
    fn significant_signature_requires_consent() {
        assert!(!super::significant(true, false, false));
        assert!(super::significant(false, false, false));
        assert!(super::significant(true, true, false));
        assert!(super::significant(true, false, true));
    }
}
