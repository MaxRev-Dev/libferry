//! Checks on files outside this crate. Not part of the published package.

use std::{fs, path::Path};

/// Line endings can differ between checkouts.
fn read(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::read_to_string(root.join(path))
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .replace("\r\n", "\n")
}

#[test]
fn packages_have_the_licenses_of_the_repository() {
    for name in ["LICENSE-MIT", "LICENSE-APACHE"] {
        for package in ["libferry", "libferry-cli"] {
            let copy = format!("crates/{package}/{name}");
            assert!(read(&copy) == read(name), "copy {name} to {copy} again");
        }
    }
}

#[test]
fn command_line_needs_the_library_of_the_same_version() {
    let manifest: toml::Table = read("crates/libferry-cli/Cargo.toml").parse().unwrap();
    assert_eq!(
        manifest["dependencies"]["libferry"]["version"].as_str(),
        Some(env!("CARGO_PKG_VERSION")),
        "update the version in crates/libferry-cli/Cargo.toml"
    );
}
