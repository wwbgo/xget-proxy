use anyhow::Result;

pub(super) fn replace_system_hosts(expected: &str, replacement: &str) -> Result<()> {
    let output = crate::macos::write_system_hosts(expected, replacement)?;
    if !output.trim().is_empty() {
        tracing::warn!(detail = %output.trim(), "Could not fully flush macOS DNS caches");
    }
    Ok(())
}
