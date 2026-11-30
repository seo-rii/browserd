//! Finalize a generated capture against the worker's admitted artifact reservation.
use crate::{
    DependencyError, GeneratedArtifactRequest, GeneratedArtifactSink, GeneratedCaptureResult,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use browserd_artifacts::{ArtifactChecksum, ArtifactContentSource};
use browserd_features::{CAPTURE_CHUNK_BYTES, CaptureDelivery, MAX_INLINE_CAPTURE_BYTES};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

pub(crate) fn inline_result(value: Value) -> Result<GeneratedCaptureResult, DependencyError> {
    let result = serde_json::to_vec(&value).map_err(|_| DependencyError::Rejected)?;
    if result.len() > 64 * 1024 {
        return Err(DependencyError::Rejected);
    }
    Ok(GeneratedCaptureResult {
        result,
        receipt: None,
        cleanup: None,
    })
}
pub(crate) async fn abort_sink(sink: &mut Box<dyn GeneratedArtifactSink>) {
    let _ = tokio::time::timeout(Duration::from_secs(2), sink.abort()).await;
}
pub(crate) async fn capture_chunk_limit(
    sink: &mut Box<dyn GeneratedArtifactSink>,
) -> Result<usize, DependencyError> {
    let limit = sink.max_chunk_bytes().min(CAPTURE_CHUNK_BYTES);
    if limit == 0 {
        abort_sink(sink).await;
        return Err(DependencyError::Rejected);
    }
    Ok(limit)
}
pub(crate) async fn write_sink(
    sink: &mut Box<dyn GeneratedArtifactSink>,
    bytes: &[u8],
    deadline: Instant,
) -> Result<(), DependencyError> {
    tokio::time::timeout_at(deadline.into(), sink.write_chunk(bytes))
        .await
        .map_err(|_| DependencyError::Rejected)?
        .map_err(|_| DependencyError::Rejected)
}
pub(crate) async fn finish_sink(
    mut sink: Box<dyn GeneratedArtifactSink>,
    request: &GeneratedArtifactRequest,
    size: u64,
    checksum: [u8; 32],
    metadata: Value,
    deadline: Instant,
) -> Result<GeneratedCaptureResult, DependencyError> {
    let receipt = match tokio::time::timeout_at(deadline.into(), sink.finish()).await {
        Ok(Ok(receipt)) => receipt,
        _ => {
            abort_sink(&mut sink).await;
            return Err(DependencyError::Rejected);
        }
    };
    if receipt.key() != request.key()
        || receipt.source() != ArtifactContentSource::Generated
        || receipt.size_bytes() != size
        || size == 0
        || size > request.max_bytes()
        || receipt.checksum() != &ArtifactChecksum::new(checksum)
        || receipt.detected_content_type() != request.content_type()
        || receipt.scan_verdict().is_some()
        || receipt
            .object_generation()
            .as_bytes()
            .iter()
            .all(|byte| *byte == 0)
    {
        abort_sink(&mut sink).await;
        return Err(DependencyError::Rejected);
    }
    let result=serde_json::to_vec(&json!({"artifact_id":request.key().artifact_id(),"content_type":request.content_type(),"size_bytes":size,"capture":metadata}))
        .map_err(|_|DependencyError::Rejected)?;
    Ok(GeneratedCaptureResult {
        result,
        receipt: Some(receipt),
        cleanup: Some(sink),
    })
}
pub(crate) async fn store_bytes(
    mut sink: Box<dyn GeneratedArtifactSink>,
    request: GeneratedArtifactRequest,
    bytes: &[u8],
    metadata: Value,
    deadline: Instant,
) -> Result<GeneratedCaptureResult, DependencyError> {
    if bytes.len() as u64 > request.max_bytes() {
        abort_sink(&mut sink).await;
        return Err(DependencyError::Rejected);
    }
    let chunk_limit = capture_chunk_limit(&mut sink).await?;
    for chunk in bytes.chunks(chunk_limit) {
        if write_sink(&mut sink, chunk, deadline).await.is_err() {
            abort_sink(&mut sink).await;
            return Err(DependencyError::Rejected);
        }
    }
    finish_sink(
        sink,
        &request,
        bytes.len() as u64,
        Sha256::digest(bytes).into(),
        metadata,
        deadline,
    )
    .await
}

/// Finalize a PNG or JPEG using the same reservation, delivery limit and store receipts on every backend.
pub async fn finish_screenshot(
    mut sink: Box<dyn GeneratedArtifactSink>,
    request: GeneratedArtifactRequest,
    bytes: &[u8],
    delivery: CaptureDelivery,
    mut metadata: Value,
    deadline: Instant,
) -> Result<GeneratedCaptureResult, DependencyError> {
    if bytes.is_empty() || bytes.len() as u64 > request.max_bytes() || Instant::now() >= deadline {
        abort_sink(&mut sink).await;
        return Err(DependencyError::Rejected);
    }
    let use_inline = delivery == CaptureDelivery::Inline && bytes.len() <= MAX_INLINE_CAPTURE_BYTES;
    metadata["screenshot_inline_fallback"] =
        json!(delivery == CaptureDelivery::Inline && !use_inline);
    if use_inline {
        capture_chunk_limit(&mut sink).await?;
        abort_sink(&mut sink).await;
        return inline_result(json!({
            "screenshot_inline": STANDARD.encode(bytes), "content_type": request.content_type(), "capture": metadata
        }));
    }
    store_bytes(sink, request, bytes, metadata, deadline).await
}
