//! Native dependency bundling library.

// Dependencies for the staged implementation, kept in the workspace build.
use apple_codesign as _;
use lief as _;
use serde as _;
use serde_json as _;
use sha2 as _;
use tempfile as _;
use toml as _;
