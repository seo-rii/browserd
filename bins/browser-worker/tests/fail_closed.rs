use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use browserd_chromium::{
    ArtifactFile, ChromiumArtifactIdentity, CompatibilityArtifact, Sha256Digest,
};
use sha2::{Digest, Sha256};

fn private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new().mode(0o700).create(path)
}

fn compatibility_artifact(directory: &Path) -> Option<PathBuf> {
    let root = directory.join("chromium-artifact");
    private_dir(&root).ok()?;
    let write = |name: &str, bytes: &[u8]| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(name))?
            .write_all(bytes)
    };
    let binary = b"verified browserd chromium fixture";
    write("chromium", binary).ok()?;
    let binary_digest = Sha256Digest::from_hex(&hex::encode(Sha256::digest(binary))).ok()?;
    let bundle_digest = Sha256Digest::from_hex(&"33".repeat(32)).ok()?;
    let catalog = serde_json::to_vec(&serde_json::json!({
        "schema_version":1,"icu_data":"icudtl.dat",
        "locales":[{"locale":"ko-KR","pak":"ko.pak"}],"time_zones":["Asia/Seoul"]
    }))
    .ok()?;
    let icu = b"fixture ICU metadata; no real Chromium qualification";
    let pak = b"fixture locale metadata; no real Chromium qualification";
    write("native-process-profiles.json", &catalog).ok()?;
    write("icudtl.dat", icu).ok()?;
    write("ko.pak", pak).ok()?;
    let catalog_digest = Sha256Digest::from_hex(&hex::encode(Sha256::digest(&catalog))).ok()?;
    let icu_digest = Sha256Digest::from_hex(&hex::encode(Sha256::digest(icu))).ok()?;
    let pak_digest = Sha256Digest::from_hex(&hex::encode(Sha256::digest(pak))).ok()?;
    let artifact = CompatibilityArtifact {
        identity: ChromiumArtifactIdentity {
            binary_digest,
            product_version: "149.0.7827.55".to_owned(),
            chromium_revision: "r1234567".to_owned(),
            browser_protocol_schema_digest: bundle_digest,
            js_protocol_schema_digest: bundle_digest,
            launch_profile_digest: catalog_digest,
            extension_bundle_digest: bundle_digest,
            font_bundle_digest: bundle_digest,
            certificate_runtime_bundle_digest: bundle_digest,
        },
        files: vec![
            ArtifactFile::new("chromium", binary_digest),
            ArtifactFile::new("native-process-profiles.json", catalog_digest),
            ArtifactFile::new("icudtl.dat", icu_digest),
            ArtifactFile::new("ko.pak", pak_digest),
        ],
    };
    let manifest = serde_json::to_vec(&artifact).ok()?;
    write("compatibility.json", &manifest).ok()?;
    Some(root)
}

#[test]
fn production_binary_requires_runtime_safety_before_epoch_or_readiness() {
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir();
    assert!(directory.is_ok());
    let Some(directory) = directory.ok() else {
        return;
    };
    let journal_directory = directory.path().join("actions");
    assert!(private_dir(&journal_directory).is_ok());
    let artifact_root = compatibility_artifact(directory.path());
    assert!(artifact_root.is_some());
    let Some(artifact_root) = artifact_root else {
        return;
    };
    let worker_socket = directory.path().join("worker.sock");
    let sandbox_socket = directory.path().join("sandbox.sock");
    let artifact_storage = directory.path().join("artifacts");
    assert!(private_dir(&artifact_storage).is_ok());
    let output = Command::new(env!("CARGO_BIN_EXE_browser-worker"))
        .env_remove("BROWSERD_REDIS_URL")
        .env_remove("BROWSERD_REDIS_PREFIX")
        .env("BROWSERD_WORKER_ID", "worker-production-test")
        .env(
            "BROWSERD_WORKER_EPOCH_FILE",
            directory.path().join("worker.epoch"),
        )
        .env(
            "BROWSERD_INTERNAL_ENDPOINT",
            format!("unix:{}", worker_socket.display()),
        )
        .env("BROWSERD_INTERNAL_PEER", "gateway-production-test")
        .env("BROWSERD_ACTION_JOURNAL_DIR", journal_directory)
        .env("BROWSERD_SANDBOX_SOCKET", sandbox_socket)
        .env("BROWSERD_SANDBOX_EXPECTED_SERVER_UID", "0")
        .env("BROWSERD_SANDBOXD_EPOCH", "1")
        .env(
            "BROWSERD_CONTROL_EVENT_JOURNAL_FILE",
            directory.path().join("control-events.json"),
        )
        .env(
            "BROWSERD_AUDIT_WAL_FILE",
            directory.path().join("audit.wal"),
        )
        .env("BROWSERD_CHROMIUM_ARTIFACT_ROOT", artifact_root)
        .env("BROWSERD_ARTIFACT_ROOT", artifact_storage)
        .env("BROWSERD_ARTIFACT_MAX_FILE_BYTES", "1048576")
        .env("BROWSERD_ARTIFACT_MAX_WORKER_BYTES", "8388608")
        .env("BROWSERD_ARTIFACT_MAX_WORKER_IN_FLIGHT_BYTES", "2097152")
        .env("BROWSERD_ARTIFACT_MAX_SESSION_BYTES", "4194304")
        .env("BROWSERD_ARTIFACT_MAX_SESSION_IN_FLIGHT_BYTES", "1048576")
        .env("BROWSERD_ARTIFACT_MAX_RETAINED_ARTIFACTS", "128")
        .env("BROWSERD_ARTIFACT_MAX_OPERATIONS", "8")
        .env("BROWSERD_ARTIFACT_CHUNK_BYTES", "65536")
        .env("BROWSERD_ARTIFACT_OPERATION_TIMEOUT_MS", "1000")
        .env("BROWSERD_EGRESS_POLICY_PROFILE", "strict")
        .env("BROWSERD_EGRESS_POLICY_DIGEST", "44".repeat(32))
        .output();
    assert!(output.is_ok());
    let Some(output) = output.ok() else {
        return;
    };
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("BROWSERD_REDIS_URL is required"),
        "unexpected startup error: {stderr}"
    );
    assert!(!directory.path().join("worker.epoch").exists());
    assert!(!worker_socket.exists());
}

#[test]
fn production_binary_rejects_non_internal_tcp_endpoint_before_startup() {
    let directory = tempfile::tempdir();
    assert!(directory.is_ok());
    let Some(directory) = directory.ok() else {
        return;
    };
    let journal_directory = directory.path().join("actions");
    assert!(private_dir(&journal_directory).is_ok());
    let output = Command::new(env!("CARGO_BIN_EXE_browser-worker"))
        .env("BROWSERD_WORKER_ID", "worker-production-test")
        .env(
            "BROWSERD_WORKER_EPOCH_FILE",
            directory.path().join("worker.epoch"),
        )
        .env("BROWSERD_INTERNAL_ENDPOINT", "0.0.0.0:19010")
        .env("BROWSERD_INTERNAL_PEER", "gateway-production-test")
        .env("BROWSERD_ACTION_JOURNAL_DIR", journal_directory)
        .output();
    assert!(output.is_ok());
    let Some(output) = output.ok() else {
        return;
    };
    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .ok()
            .is_some_and(|stderr| stderr.contains("invalid internal endpoint"))
    );
}

#[test]
fn production_binary_rejects_relative_action_journal_directory() {
    let directory = tempfile::tempdir();
    assert!(directory.is_ok());
    let Some(directory) = directory.ok() else {
        return;
    };
    let output = Command::new(env!("CARGO_BIN_EXE_browser-worker"))
        .current_dir(directory.path())
        .env("BROWSERD_WORKER_ID", "worker-production-test")
        .env(
            "BROWSERD_WORKER_EPOCH_FILE",
            directory.path().join("worker.epoch"),
        )
        .env("BROWSERD_INTERNAL_ENDPOINT", "127.0.0.1:19010")
        .env("BROWSERD_INTERNAL_PEER", "gateway-production-test")
        .env("BROWSERD_ACTION_JOURNAL_DIR", "actions")
        .output();
    assert!(output.is_ok());
    let Some(output) = output.ok() else {
        return;
    };
    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .ok()
            .is_some_and(|stderr| stderr.contains("action journal directory must be absolute"))
    );
}

#[test]
fn production_binary_rejects_relative_epoch_state_before_mutation() {
    let directory = tempfile::tempdir();
    assert!(directory.is_ok());
    let Some(directory) = directory.ok() else {
        return;
    };
    let output = Command::new(env!("CARGO_BIN_EXE_browser-worker"))
        .current_dir(directory.path())
        .env("BROWSERD_WORKER_ID", "worker-production-test")
        .env("BROWSERD_WORKER_EPOCH_FILE", "worker.epoch")
        .env("BROWSERD_INTERNAL_ENDPOINT", "127.0.0.1:19010")
        .env("BROWSERD_INTERNAL_PEER", "gateway-production-test")
        .output();
    assert!(output.is_ok());
    let Some(output) = output.ok() else {
        return;
    };
    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .ok()
            .is_some_and(|stderr| stderr.contains("epoch file must be absolute"))
    );
    assert!(!directory.path().join("worker.epoch").exists());
    assert!(!directory.path().join("worker.epoch.lock").exists());
}

#[test]
fn production_binary_rejects_loopback_rpc_before_epoch_mutation() {
    let directory = tempfile::tempdir();
    assert!(directory.is_ok());
    let Some(directory) = directory.ok() else {
        return;
    };
    let journal_directory = directory.path().join("actions");
    assert!(private_dir(&journal_directory).is_ok());
    let epoch_path = directory.path().join("worker.epoch");
    let output = Command::new(env!("CARGO_BIN_EXE_browser-worker"))
        .env("BROWSERD_WORKER_ID", "worker-production-test")
        .env("BROWSERD_WORKER_EPOCH_FILE", &epoch_path)
        .env("BROWSERD_INTERNAL_ENDPOINT", "127.0.0.1:19010")
        .env("BROWSERD_INTERNAL_PEER", "gateway-production-test")
        .env("BROWSERD_ACTION_JOURNAL_DIR", journal_directory)
        .output();
    assert!(output.is_ok());
    let Some(output) = output.ok() else {
        return;
    };

    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .ok()
            .is_some_and(|stderr| stderr.contains("worker RPC endpoint must be unix"))
    );
    assert!(!epoch_path.exists());
    assert!(!directory.path().join("worker.epoch.lock").exists());
}

#[test]
fn production_binary_requires_sandbox_rpc_before_epoch_mutation() {
    let directory = tempfile::tempdir();
    assert!(directory.is_ok());
    let Some(directory) = directory.ok() else {
        return;
    };
    let journal_directory = directory.path().join("actions");
    assert!(private_dir(&journal_directory).is_ok());
    let epoch_path = directory.path().join("worker.epoch");
    let output = Command::new(env!("CARGO_BIN_EXE_browser-worker"))
        .env("BROWSERD_WORKER_ID", "worker-production-test")
        .env("BROWSERD_WORKER_EPOCH_FILE", &epoch_path)
        .env(
            "BROWSERD_INTERNAL_ENDPOINT",
            format!("unix:{}", directory.path().join("worker.sock").display()),
        )
        .env("BROWSERD_INTERNAL_PEER", "gateway-production-test")
        .env("BROWSERD_ACTION_JOURNAL_DIR", journal_directory)
        .output();
    assert!(output.is_ok());
    let Some(output) = output.ok() else {
        return;
    };

    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .ok()
            .is_some_and(|stderr| stderr.contains("BROWSERD_SANDBOX_SOCKET is required"))
    );
    assert!(!epoch_path.exists());
    assert!(!directory.path().join("worker.epoch.lock").exists());
}

#[test]
fn production_binary_requires_chromium_artifact_before_epoch_mutation() {
    let directory = tempfile::tempdir();
    assert!(directory.is_ok());
    let Some(directory) = directory.ok() else {
        return;
    };
    let journal_directory = directory.path().join("actions");
    assert!(private_dir(&journal_directory).is_ok());
    let epoch_path = directory.path().join("worker.epoch");
    let output = Command::new(env!("CARGO_BIN_EXE_browser-worker"))
        .env("BROWSERD_WORKER_ID", "worker-production-test")
        .env("BROWSERD_WORKER_EPOCH_FILE", &epoch_path)
        .env(
            "BROWSERD_INTERNAL_ENDPOINT",
            format!("unix:{}", directory.path().join("worker.sock").display()),
        )
        .env("BROWSERD_INTERNAL_PEER", "gateway-production-test")
        .env("BROWSERD_ACTION_JOURNAL_DIR", journal_directory)
        .env(
            "BROWSERD_SANDBOX_SOCKET",
            directory.path().join("sandbox.sock"),
        )
        .env("BROWSERD_SANDBOX_EXPECTED_SERVER_UID", "0")
        .env("BROWSERD_SANDBOXD_EPOCH", "1")
        .env(
            "BROWSERD_CONTROL_EVENT_JOURNAL_FILE",
            directory.path().join("control-events.json"),
        )
        .env(
            "BROWSERD_AUDIT_WAL_FILE",
            directory.path().join("audit.wal"),
        )
        .output();
    assert!(output.is_ok());
    let Some(output) = output.ok() else {
        return;
    };

    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .ok()
            .is_some_and(|stderr| stderr.contains("BROWSERD_CHROMIUM_ARTIFACT_ROOT is required"))
    );
    assert!(!epoch_path.exists());
    assert!(!directory.path().join("worker.epoch.lock").exists());
}

#[test]
fn production_binary_rejects_tampered_chromium_artifact_before_epoch_mutation() {
    let directory = tempfile::tempdir();
    assert!(directory.is_ok());
    let Some(directory) = directory.ok() else {
        return;
    };
    let artifact_root = compatibility_artifact(directory.path());
    assert!(artifact_root.is_some());
    let Some(artifact_root) = artifact_root else {
        return;
    };
    assert!(std::fs::write(artifact_root.join("chromium"), b"tampered").is_ok());
    let journal_directory = directory.path().join("actions");
    assert!(private_dir(&journal_directory).is_ok());
    let epoch_path = directory.path().join("worker.epoch");
    let output = Command::new(env!("CARGO_BIN_EXE_browser-worker"))
        .env("BROWSERD_WORKER_ID", "worker-production-test")
        .env("BROWSERD_WORKER_EPOCH_FILE", &epoch_path)
        .env(
            "BROWSERD_INTERNAL_ENDPOINT",
            format!("unix:{}", directory.path().join("worker.sock").display()),
        )
        .env("BROWSERD_INTERNAL_PEER", "gateway-production-test")
        .env("BROWSERD_ACTION_JOURNAL_DIR", journal_directory)
        .env(
            "BROWSERD_SANDBOX_SOCKET",
            directory.path().join("sandbox.sock"),
        )
        .env("BROWSERD_SANDBOX_EXPECTED_SERVER_UID", "0")
        .env("BROWSERD_SANDBOXD_EPOCH", "1")
        .env(
            "BROWSERD_CONTROL_EVENT_JOURNAL_FILE",
            directory.path().join("control-events.json"),
        )
        .env(
            "BROWSERD_AUDIT_WAL_FILE",
            directory.path().join("audit.wal"),
        )
        .env("BROWSERD_CHROMIUM_ARTIFACT_ROOT", artifact_root)
        .env("BROWSERD_EGRESS_POLICY_PROFILE", "strict")
        .env("BROWSERD_EGRESS_POLICY_DIGEST", "44".repeat(32))
        .output();
    assert!(output.is_ok());
    let Some(output) = output.ok() else {
        return;
    };

    assert!(!output.status.success());
    assert!(!epoch_path.exists());
    assert!(!directory.path().join("worker.epoch.lock").exists());
    assert!(String::from_utf8(output.stderr).ok().is_some_and(|stderr| {
        stderr.contains("Chromium compatibility artifact verification failed")
    }));
}

#[test]
fn production_binary_rejects_invalid_chromium_identity_before_epoch_mutation() {
    let directory = tempfile::tempdir();
    assert!(directory.is_ok());
    let Some(directory) = directory.ok() else {
        return;
    };
    let artifact_root = compatibility_artifact(directory.path());
    assert!(artifact_root.is_some());
    let Some(artifact_root) = artifact_root else {
        return;
    };
    let manifest_path = artifact_root.join("compatibility.json");
    let manifest = std::fs::read(&manifest_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<CompatibilityArtifact>(&bytes).ok());
    assert!(manifest.is_some());
    let Some(mut manifest) = manifest else {
        return;
    };
    manifest.identity.product_version.clear();
    assert!(
        serde_json::to_vec(&manifest)
            .ok()
            .is_some_and(|bytes| std::fs::write(&manifest_path, bytes).is_ok())
    );
    let journal_directory = directory.path().join("actions");
    assert!(private_dir(&journal_directory).is_ok());
    let epoch_path = directory.path().join("worker.epoch");
    let output = Command::new(env!("CARGO_BIN_EXE_browser-worker"))
        .env("BROWSERD_WORKER_ID", "worker-production-test")
        .env("BROWSERD_WORKER_EPOCH_FILE", &epoch_path)
        .env(
            "BROWSERD_INTERNAL_ENDPOINT",
            format!("unix:{}", directory.path().join("worker.sock").display()),
        )
        .env("BROWSERD_INTERNAL_PEER", "gateway-production-test")
        .env("BROWSERD_ACTION_JOURNAL_DIR", journal_directory)
        .env(
            "BROWSERD_SANDBOX_SOCKET",
            directory.path().join("sandbox.sock"),
        )
        .env("BROWSERD_SANDBOX_EXPECTED_SERVER_UID", "0")
        .env("BROWSERD_SANDBOXD_EPOCH", "1")
        .env(
            "BROWSERD_CONTROL_EVENT_JOURNAL_FILE",
            directory.path().join("control-events.json"),
        )
        .env(
            "BROWSERD_AUDIT_WAL_FILE",
            directory.path().join("audit.wal"),
        )
        .env("BROWSERD_CHROMIUM_ARTIFACT_ROOT", artifact_root)
        .env("BROWSERD_EGRESS_POLICY_PROFILE", "strict")
        .env("BROWSERD_EGRESS_POLICY_DIGEST", "44".repeat(32))
        .output();
    assert!(output.is_ok());
    let Some(output) = output.ok() else {
        return;
    };

    assert!(!output.status.success());
    assert!(!epoch_path.exists());
    assert!(!directory.path().join("worker.epoch.lock").exists());
    assert!(String::from_utf8(output.stderr).ok().is_some_and(|stderr| {
        stderr.contains("Chromium compatibility artifact verification failed")
    }));
}
