//! Inspection and editing boundary for native binary formats.

use std::path::Path;

use crate::model::{BinaryMetadata, Edits, Result, Target};

pub trait EditingBackend {
    /// Inspect one requested target architecture without executing the input.
    fn inspect(&self, path: &Path, target: Target) -> Result<BinaryMetadata>;

    /// Check whether the recorded edits are representable for this input.
    fn check_capability(&self, path: &Path, target: Target, edits: &Edits) -> Result<()>;

    /// Edit a staged copy, re-parse it and verify the requested changes and
    /// retained architecture/import invariants before returning success.
    fn edit(&self, staged: &Path, target: Target, edits: &Edits) -> Result<()>;
}
