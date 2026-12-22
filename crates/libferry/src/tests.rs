//! Workflow tests that also inspect, edit or sign files directly. The backends
//! are private, so these cannot be integration tests.

mod elf;
mod macho;
mod pe;
mod presets;
mod real_world_gdal;
mod rename;
mod search_path;
