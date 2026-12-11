//! Mach-O signing boundary. Portable ad-hoc Mach-O signing.

use std::path::Path;

use crate::model::Result;

pub trait SigningBackend {
    fn sign_ad_hoc(&self, staged: &Path) -> Result<()>;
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
