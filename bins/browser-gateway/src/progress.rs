//! Process counters for asynchronous work. Scrapes never call a store or a worker.
use super::{GatewayFleetPass, GatewayReadiness, WebhookDeliveryPass};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

#[derive(Default, Debug, Clone, Copy)]
pub struct CustodyProgress {
    pub examined: usize,
    pub acknowledged: usize,
    pub more: bool,
}

impl CustodyProgress {
    #[must_use]
    pub fn delay(&self) -> Duration {
        // A copy can create a release even at the end of a scan. Don't park it
        // for a whole monitoring interval, or spin on unavailable workers.
        if self.acknowledged != 0 {
            Duration::from_millis(25)
        } else if self.more {
            Duration::from_millis(250)
        } else {
            Duration::from_secs(1)
        }
    }
}

macro_rules! counters {
    ($($name:ident),+ $(,)?) => {
        #[derive(Default)]
        pub(super) struct Progress {
            $($name: AtomicUsize,)+
        }
        impl Progress {
            pub(super) const fn new() -> Self {
                Self { $($name:AtomicUsize::new(0),)+ }
            }
            pub(super) fn render(&self) -> String {
                let mut text = String::new();
                $(text.push_str(&format!(concat!("# TYPE browserd_gateway_", stringify!($name), "_total counter\nbrowserd_gateway_", stringify!($name), "_total {}\n"), self.$name.load(Relaxed)));)+
                text
            }
        }
    };
}
counters!(
    custody_examined,
    custody_advanced,
    custody_deferred,
    custody_scan_errors,
    webhook_examined,
    webhook_claimed,
    webhook_finished,
    webhook_capacity_deferred,
    webhook_scan_errors,
    webhook_finish_errors,
    webhook_maintenance_errors,
    fleet_examined,
    fleet_leases_renewed,
    fleet_scan_errors,
);

impl GatewayReadiness {
    pub fn record_custody(&self, page: Option<CustodyProgress>) {
        let p = &self.progress;
        if let Some(page) = page {
            p.custody_examined.fetch_add(page.examined, Relaxed);
            p.custody_advanced.fetch_add(page.acknowledged, Relaxed);
            p.custody_deferred
                .fetch_add(page.examined.saturating_sub(page.acknowledged), Relaxed);
        } else {
            p.custody_scan_errors.fetch_add(1, Relaxed);
        }
    }
    pub fn record_webhooks(&self, page: Option<WebhookDeliveryPass>) {
        let p = &self.progress;
        if let Some(page) = page {
            p.webhook_examined.fetch_add(page.examined, Relaxed);
            p.webhook_claimed.fetch_add(page.claimed, Relaxed);
            p.webhook_finished.fetch_add(page.finished, Relaxed);
            p.webhook_capacity_deferred
                .fetch_add(page.deferred, Relaxed);
            p.webhook_scan_errors.fetch_add(page.failed, Relaxed);
            p.webhook_finish_errors
                .fetch_add(page.claimed.saturating_sub(page.finished), Relaxed);
            p.webhook_maintenance_errors
                .fetch_add(page.maintenance_failed, Relaxed);
        } else {
            p.webhook_scan_errors.fetch_add(1, Relaxed);
        }
    }
    pub fn record_fleet(&self, page: Option<GatewayFleetPass>) {
        let p = &self.progress;
        if let Some(page) = page {
            p.fleet_examined
                .fetch_add(page.admissions_examined, Relaxed);
            p.fleet_leases_renewed
                .fetch_add(page.leases_renewed, Relaxed);
        } else {
            p.fleet_scan_errors.fetch_add(1, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use browserd_http::Readiness;
    #[test]
    fn copy_and_release_drain_a_burst_without_busy_polling_an_offline_worker() {
        let mut page = CustodyProgress {
            examined: 8,
            acknowledged: 8,
            more: true,
        };
        assert!(page.delay() * 2 * 16 < Duration::from_secs(1));
        page.more = false;
        assert!(page.delay() < Duration::from_millis(100));
        page.acknowledged = 0;
        assert_eq!(page.delay(), Duration::from_secs(1));
    }
    #[test]
    fn progress_distinguishes_capacity_from_store_and_rpc_failures() {
        let state = GatewayReadiness::new();
        state.record_custody(Some(CustodyProgress {
            examined: 4,
            acknowledged: 1,
            more: false,
        }));
        state.record_webhooks(Some(WebhookDeliveryPass {
            examined: 5,
            claimed: 2,
            finished: 1,
            deferred: 2,
            failed: 1,
            maintenance_failed: 0,
        }));
        state.record_fleet(None);
        let rendered = state.progress_metrics();
        assert!(rendered.contains("custody_deferred_total 3\n"));
        assert!(rendered.contains("webhook_capacity_deferred_total 2\n"));
        assert!(rendered.contains("webhook_finish_errors_total 1\n"));
        assert!(rendered.contains("fleet_scan_errors_total 1\n"));
        assert!(!rendered.contains('{'));
    }
}
