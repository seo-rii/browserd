#[path = "support/kitesurf_read.rs"]
mod read;
use read::{FixtureConfig, TestResult, assert_fixture_reads};

impl FixtureConfig {
    fn read_private(path: &std::path::Path) -> TestResult<Self> {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != nix::unistd::geteuid().as_raw()
            || meta.mode() & 0o777 != 0o600
        {
            return Err(
                "native fixture configuration must be an owned mode-0600 regular file".into(),
            );
        }
        let mut bytes = Vec::new();
        file.take(16385).read_to_end(&mut bytes)?;
        if bytes.len() > 16384 {
            return Err("native fixture configuration exceeds the byte limit".into());
        }
        let config: Self =
            serde_json::from_slice(&bytes).map_err(|_| "malformed native fixture configuration")?;
        if config.title.is_empty() || config.main_text.is_empty() {
            return Err("missing native fixture observation markers".into());
        }
        Ok(config)
    }
}

#[test]
#[ignore = "requires the matching native policy service, wrapped engine and private broker-issued fixture config"]
fn authenticated_router_reads_native_policy_fixture() -> TestResult<()> {
    let path = std::env::var_os("BROWSERD_NATIVE_FIXTURE_CONFIG")
        .ok_or("missing private native fixture configuration")?;
    let config = FixtureConfig::read_private(std::path::Path::new(&path))?;
    let runtime = tokio::runtime::Runtime::new()?;
    assert_fixture_reads(&config, &runtime)
}

#[test]
fn private_configuration_refuses_shared_files_and_redacts_parse_errors() -> TestResult<()> {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::NamedTempFile::new()?;
    std::fs::write(temp.path(), br#"{"private-test-value": true}"#)?;
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o640))?;
    let shared = FixtureConfig::read_private(temp.path())
        .err()
        .ok_or("accepted shared configuration")?;
    assert!(shared.to_string().contains("mode-0600"));
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o600))?;
    let malformed = FixtureConfig::read_private(temp.path())
        .err()
        .ok_or("accepted malformed configuration")?;
    assert_eq!(
        malformed.to_string(),
        "malformed native fixture configuration"
    );
    Ok(())
}
