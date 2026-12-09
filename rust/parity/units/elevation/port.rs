//! Wrapper over rust/crates/sr-elevation.
#![forbid(unsafe_code)]

pub fn elevation_active(elevated_until: String) -> Result<bool, String> {
    sr_elevation::elevation_active(&elevated_until)
}
