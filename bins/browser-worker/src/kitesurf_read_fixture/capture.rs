use super::*;
use browserd_features::{CaptureCommand, ScreenshotFormat, ScreenshotOptions};
use browserd_worker::{
    GeneratedArtifactRequest, GeneratedCaptureResult, SandboxClient, generated_capture,
};
use serde_json::json;

impl KitesurfDriver {
    pub(super) fn screenshot_geometry(
        &self,
        guard: &FixtureReadGuard,
        options: &ScreenshotOptions,
        deadline: Instant,
    ) -> Result<(u32, u32), ApprovedActionError> {
        if self.isolation != WorkerIsolationProfile::DedicatedProcess
            || !options.validate()
            || options.format != ScreenshotFormat::Png
            || options.omit_background
        {
            return Err(ApprovedActionError::DispatchRevoked);
        }
        let (width, height) = guard
            .viewport_width
            .zip(guard.viewport_height)
            .ok_or(ApprovedActionError::DispatchRevoked)?;
        if width == 0
            || height == 0
            || width > 2560
            || height > 2560
            || u64::from(width) * u64::from(height) > 2560 * 1440
            || options.clip.is_some_and(|c| {
                c.x.saturating_add(c.width) > width || c.y.saturating_add(c.height) > height
            })
        {
            return Err(ApprovedActionError::DispatchRevoked);
        }
        if options.full_page {
            let reader = Arc::clone(&self.reader);
            self.wait(deadline, async move {
                reader
                    .lock()
                    .await
                    .full_page_dimensions()
                    .await
                    .map_err(|_| ApprovedActionError::DispatchRevoked)
            })?;
        }
        Ok((width, height))
    }

    pub(super) fn capture_screenshot(
        &self,
        expected: &TypedApprovalObservation,
        command: CaptureCommand,
        request: GeneratedArtifactRequest,
        store: Arc<dyn SandboxClient>,
        deadline: Instant,
        authorize_and_commit: &mut dyn FnMut(
            &TypedApprovalObservation,
        ) -> Result<(), ApprovedActionError>,
    ) -> Result<GeneratedCaptureResult, ApprovedActionError> {
        let CaptureCommand::Screenshot { options } = command else {
            return Err(ApprovedActionError::DispatchRevoked);
        };
        if expected.tenant_id != self.tenant
            || expected.session_id != self.session
            || expected.page_id.as_ref() != Some(&self.page)
            || expected.fence != self.fence
            || request.key().tenant_id() != &self.tenant
            || request.key().session_id() != &self.session
            || request.fence() != &self.fence
            || request.content_type() != options.content_type()
        {
            return Err(ApprovedActionError::DispatchRevoked);
        }
        let (guard, current) = self.inspect(deadline)?;
        let (viewport_width, viewport_height) =
            self.screenshot_geometry(&guard, &options, deadline)?;
        if let Some(reason) = expected.live.stale_reason(&current.live) {
            return Err(ApprovedActionError::ApprovalStale(reason));
        }
        if expected != &current || Instant::now() >= deadline {
            return Err(ApprovedActionError::DispatchRevoked);
        }
        authorize_and_commit(&current)?;
        let owner = Arc::clone(&self.reader);
        let clip = options.clip.map(|c| (c.x, c.y, c.width, c.height));
        let (png, width, height) = self.wait(deadline, async move {
            let mut reader = owner.lock().await;
            if options.full_page {
                return reader
                    .session_full_page_screenshot(&guard)
                    .await
                    .map_err(|_| ApprovedActionError::Unavailable);
            }
            let png = reader
                .session_screenshot(&guard, clip)
                .await
                .map_err(|_| ApprovedActionError::Unavailable)?;
            let (width, height) = options
                .clip
                .map(|c| (c.width, c.height))
                .unwrap_or((viewport_width, viewport_height));
            Ok((png, width, height))
        })?;
        if png.len() as u64 > request.max_bytes() || Instant::now() >= deadline {
            return Err(ApprovedActionError::Unavailable);
        }
        let metadata = json!({"width":width,"height":height,"device_scale_factor":1,"viewport":{"width":viewport_width,"height":viewport_height}});
        let sink = store
            .begin_generated_artifact(&request)
            .map_err(|_| ApprovedActionError::Unavailable)?;
        crate::artifact_store::run(
            &self.runtime,
            generated_capture::finish_screenshot(
                sink,
                request,
                &png,
                options.delivery,
                metadata,
                deadline,
            ),
        )
        .map_err(|_| ApprovedActionError::Unavailable)?
        .map_err(|_| ApprovedActionError::Unavailable)
    }
}
