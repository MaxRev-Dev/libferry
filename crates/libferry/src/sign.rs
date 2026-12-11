//! Mach-O signing boundary. The apple-codesign implementation is added in US3.

use std::path::Path;

use crate::model::Result;

pub trait SigningBackend {
    fn sign_ad_hoc(&self, staged: &Path) -> Result<()>;
    fn verify(&self, path: &Path) -> Result<()>;
}
