use super::{
    engine::{self, Mutation, Operation, TenantState},
    *,
};
use crate::{PostgresEventOutbox, StoreConfig, event_outbox::WebhookOutboxSource};
use sqlx::{
    Postgres, Row, SqlSafeStr, Transaction,
    migrate::{Migration, MigrationType, Migrator},
};
use std::borrow::Cow;

const MAX_STATE_BYTES: usize = 32 * 1024 * 1024;
#[derive(Clone)]
pub struct PostgresWebhookStore {
    outbox: PostgresEventOutbox,
    config: WebhookStoreConfig,
}
impl PostgresWebhookStore {
    pub fn new(outbox: PostgresEventOutbox, config: WebhookStoreConfig) -> Result<Self, Error> {
        config.validate()?;
        Ok(Self { outbox, config })
    }
    pub async fn connect(
        database_url: &str,
        max_connections: u32,
        config: WebhookStoreConfig,
    ) -> Result<Self, Error> {
        Self::new(
            PostgresEventOutbox::connect(database_url, max_connections, StoreConfig::default())
                .await
                .map_err(|_| Error::Unavailable)?,
            config,
        )
    }
    pub async fn migrate(&self) -> Result<(), Error> {
        self.outbox
            .migrate()
            .await
            .map_err(|_| Error::Unavailable)?;
        let migration = Migration::new(
            5,
            Cow::Borrowed("webhook registry and delivery"),
            MigrationType::Simple,
            include_str!("../../migrations/outbox/0005_webhook_delivery.sql").into_sql_str(),
            false,
        );
        let history = Migration::new(
            6,
            Cow::Borrowed("webhook receipt history and active accounting"),
            MigrationType::Simple,
            include_str!("../../migrations/outbox/0006_webhook_history.sql").into_sql_str(),
            false,
        );
        let mut migrator = Migrator::with_migrations(vec![migration, history]);
        migrator.dangerous_set_table_name("_browserd_webhook_migrations");
        migrator
            .run(self.outbox.pool())
            .await
            .map_err(|_| Error::Unavailable)?;
        Ok(())
    }
    async fn namespace(&self, tx: &mut Transaction<'_, Postgres>) -> Result<(), Error> {
        let digest = self.config.digest();
        let known: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT config_sha256 FROM browserd_webhook_namespace WHERE singleton",
        )
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| Error::Unavailable)?;
        let bound = match known {
            Some(value)=>value,
            None=>sqlx::query_scalar("UPDATE browserd_webhook_namespace SET config_sha256=COALESCE(config_sha256,$1) WHERE singleton RETURNING config_sha256")
                .bind(digest.as_slice()).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?,
        };
        if bound != digest {
            return Err(Error::InvalidConfiguration);
        }
        Ok(())
    }

    async fn load(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant: &TenantId,
    ) -> Result<Option<TenantState>, Error> {
        let row=sqlx::query("SELECT state_json,observed_at,archived_bytes FROM browserd_webhook_authority LEFT JOIN browserd_webhook_clock USING(tenant_id) WHERE tenant_id=$1")
            .bind(tenant.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        let Some(row) = row else { return Ok(None) };
        let raw: String = row.try_get("state_json").map_err(|_| Error::Unavailable)?;
        if raw.len() > MAX_STATE_BYTES {
            return Err(Error::Unavailable);
        }
        let mut state: TenantState = serde_json::from_str(&raw).map_err(|_| Error::Unavailable)?;
        let observed: DateTime<Utc> = row.try_get("observed_at").map_err(|_| Error::Unavailable)?;
        state.advance_floor(observed)?;
        let bytes: i64 = row
            .try_get("archived_bytes")
            .map_err(|_| Error::Unavailable)?;
        state.archived_bytes = usize::try_from(bytes).map_err(|_| Error::Unavailable)?;
        state.validate(tenant, &self.config)?;
        Ok(Some(state))
    }

    async fn prepare_history(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant: &TenantId,
        state: &mut TenantState,
        op: Operation,
    ) -> Result<(), Error> {
        if op.reclaims() {
            let (count,bytes):(i64,i64)=sqlx::query_as(
                "WITH expired AS (
                    SELECT attempt_id FROM browserd_webhook_ack_payload
                    WHERE tenant_id=$1 AND expires_at<=$2 ORDER BY expires_at,attempt_id LIMIT $3
                ), removed AS (
                    DELETE FROM browserd_webhook_ack_payload WHERE tenant_id=$1 AND attempt_id IN (SELECT attempt_id FROM expired)
                    RETURNING octet_length(payload) AS bytes
                ) SELECT count(*),COALESCE(sum(bytes),0) FROM removed")
                .bind(tenant.as_uuid()).bind(state.floor).bind(i64::try_from(self.config.max_acknowledged_per_tenant).map_err(|_|Error::Unavailable)?)
                .fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
            state.reclaimed = usize::try_from(count).map_err(|_| Error::Unavailable)?;
            state.archived_bytes = state
                .archived_bytes
                .checked_sub(usize::try_from(bytes).map_err(|_| Error::Unavailable)?)
                .ok_or(Error::Unavailable)?;
        }
        if let Operation::Finish(id) = op {
            let row:Option<(String,i32,Vec<u8>)>=sqlx::query_as("SELECT receipt_json,octet_length(payload),payload_sha256 FROM browserd_webhook_ack_payload WHERE tenant_id=$1 AND attempt_id=$2 AND expires_at>$3")
                .bind(tenant.as_uuid()).bind(id).bind(state.floor).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?;
            if let Some((raw, len, digest)) = row {
                let record: engine::Acknowledged =
                    serde_json::from_str(&raw).map_err(|_| Error::Unavailable)?;
                if record.attempt_id != id
                    || usize::try_from(len).ok() != Some(record.body_len)
                    || digest != record.body_sha256
                {
                    return Err(Error::Unavailable);
                }
                state.receipt = Some(record);
                state.validate(tenant, &self.config)?;
            }
        }
        Ok(())
    }

    async fn persist(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant: &TenantId,
        state: &TenantState,
        was_live: bool,
    ) -> Result<(), Error> {
        state.validate(tenant, &self.config)?;
        let raw = serde_json::to_string(state).map_err(|_| Error::Unavailable)?;
        if raw.len() > MAX_STATE_BYTES {
            return Err(Error::Capacity);
        }
        if state.live() != was_live {
            let delta: i64 = if was_live { -1 } else { 1 };
            let updated=sqlx::query("UPDATE browserd_webhook_namespace SET endpoint_count=endpoint_count+$1 WHERE singleton AND ($1<0 OR endpoint_count<$2)")
                .bind(delta).bind(i64::try_from(self.config.max_endpoints).map_err(|_|Error::Unavailable)?).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
            if updated.rows_affected() != 1 {
                return Err(Error::Capacity);
            }
        }
        sqlx::query("INSERT INTO browserd_webhook_authority(tenant_id,state_json) VALUES($1,$2) ON CONFLICT(tenant_id) DO UPDATE SET state_json=EXCLUDED.state_json")
            .bind(tenant.as_uuid()).bind(raw).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        if let Some(record) = &state.receipt
            && let Some(body) = &record.payload
        {
            sqlx::query("INSERT INTO browserd_webhook_ack_payload(tenant_id,attempt_id,payload,payload_sha256,acknowledged_at,expires_at,receipt_json) VALUES($1,$2,$3,$4,$5,$6,$7)")
                .bind(tenant.as_uuid()).bind(record.attempt_id).bind(body.as_bytes()).bind(body.sha256.as_slice()).bind(record.result.finished_at)
                .bind(engine::after(record.result.finished_at,WEBHOOK_ACK_RETENTION)?).bind(serde_json::to_string(record).map_err(|_|Error::Unavailable)?)
                .execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        }
        Ok(())
    }
    async fn apply<T>(
        &self,
        tenant: &TenantId,
        op: Operation,
        f: impl FnOnce(&mut TenantState, &WebhookOutboxSource, DateTime<Utc>) -> Result<T, Error> + Send,
    ) -> Result<T, Error> {
        let mut tx = self
            .outbox
            .pool()
            .begin()
            .await
            .map_err(|_| Error::Unavailable)?;
        self.outbox
            .lock_webhook_source(&mut tx, tenant)
            .await
            .map_err(|_| Error::Unavailable)?;
        self.namespace(&mut tx).await?;
        let stored = self.load(&mut tx, tenant).await?;
        if stored.is_none() && !matches!(op, Operation::Put) {
            return Err(Error::NotFound);
        }
        let was_present = stored.is_some();
        let mut current = stored.unwrap_or_default();
        let db_now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        let now = current.advance_floor(db_now)?;
        self.prepare_history(&mut tx, tenant, &mut current, op)
            .await?;
        let after = current
            .endpoint
            .as_ref()
            .map(WebhookEndpointSnapshot::cursor);
        let source = self
            .outbox
            .source_in_transaction(&mut tx, tenant, after, now)
            .await
            .map_err(|_| Error::Unavailable)?;
        let was_live = current.live();
        let previous_bytes = current.archived_bytes;
        let result = f(&mut current, &source, now);
        if result.is_ok() && !matches!(op, Operation::Read) {
            self.persist(&mut tx, tenant, &current, was_live).await?;
        }
        if result.is_ok() || was_present {
            let bytes = if result.is_ok() {
                current.archived_bytes
            } else {
                previous_bytes
            };
            sqlx::query("INSERT INTO browserd_webhook_clock(tenant_id,observed_at,archived_bytes) VALUES($1,$2,$3)
                         ON CONFLICT(tenant_id) DO UPDATE SET observed_at=EXCLUDED.observed_at,archived_bytes=EXCLUDED.archived_bytes")
                .bind(tenant.as_uuid()).bind(now).bind(i64::try_from(bytes).map_err(|_|Error::Unavailable)?)
                .execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        result
    }
    async fn keys(
        &self,
        cursor: &WebhookDeliveryCursor,
        limit: usize,
    ) -> Result<Vec<TenantId>, Error> {
        cursor.validate()?;
        if !(1..=MAX_WEBHOOK_EXAMINED).contains(&limit) {
            return Err(Error::InvalidConfiguration);
        }
        let after = cursor.after.as_ref().map(TenantId::as_uuid);
        let rows=sqlx::query("SELECT tenant_id FROM browserd_webhook_authority WHERE ($1::UUID IS NULL OR tenant_id>$1) ORDER BY tenant_id LIMIT $2").bind(after).bind(i64::try_from(limit).map_err(|_|Error::Unavailable)?).fetch_all(self.outbox.pool()).await.map_err(|_|Error::Unavailable)?;
        rows.into_iter()
            .map(|r| {
                let id: Uuid = r.try_get("tenant_id").map_err(|_| Error::Unavailable)?;
                TenantId::from_uuid(id).map_err(|_| Error::Unavailable)
            })
            .collect()
    }
    async fn mutate(
        &self,
        expected: &WebhookEndpointRef,
        binding: WebhookMutationBinding,
        mutation: Mutation,
    ) -> Result<WebhookEndpointSnapshot, Error> {
        if expected.tenant_id() != binding.tenant_id() {
            return Err(Error::InvalidMutation);
        }
        self.apply(
            binding.tenant_id(),
            Operation::Change,
            |state, source, now| {
                state.mutation(&binding, mutation, None, source, now, &self.config)
            },
        )
        .await
    }
}
#[async_trait]
impl WebhookStore for PostgresWebhookStore {
    async fn put_endpoint(
        &self,
        request: WebhookPutRequest,
    ) -> Result<WebhookEndpointSnapshot, Error> {
        request.validate()?;
        self.apply(
            request.binding.tenant_id(),
            Operation::Put,
            |state, source, now| {
                state.mutation(
                    &request.binding,
                    Mutation::Put {
                        expected_revision: request.expected_revision,
                        endpoint_url: request.spec.endpoint_url.clone(),
                    },
                    Some(&request.spec),
                    source,
                    now,
                    &self.config,
                )
            },
        )
        .await
    }
    async fn get_endpoint(
        &self,
        tenant: &TenantId,
    ) -> Result<Option<WebhookEndpointSnapshot>, Error> {
        match self
            .apply(tenant, Operation::Read, |state, source, _| {
                Ok(state.observed_endpoint(source))
            })
            .await
        {
            Err(Error::NotFound) => Ok(None),
            result => result,
        }
    }
    async fn delete_endpoint(
        &self,
        expected: &WebhookEndpointRef,
        binding: WebhookMutationBinding,
    ) -> Result<WebhookEndpointSnapshot, Error> {
        self.mutate(
            expected,
            binding,
            Mutation::Delete {
                expected: expected.clone(),
            },
        )
        .await
    }
    async fn suspend_endpoint(
        &self,
        expected: &WebhookEndpointRef,
        binding: WebhookMutationBinding,
    ) -> Result<WebhookEndpointSnapshot, Error> {
        self.mutate(
            expected,
            binding,
            Mutation::Suspend {
                expected: expected.clone(),
            },
        )
        .await
    }
    async fn resume_endpoint(
        &self,
        expected: &WebhookEndpointRef,
        binding: WebhookMutationBinding,
        mode: WebhookResumeMode,
    ) -> Result<WebhookEndpointSnapshot, Error> {
        self.mutate(
            expected,
            binding,
            Mutation::Resume {
                expected: expected.clone(),
                mode,
            },
        )
        .await
    }
    async fn claim_due_attempts(
        &self,
        cursor: WebhookDeliveryCursor,
        limit: usize,
        max_attempts: usize,
        lease_ttl: Duration,
    ) -> Result<WebhookAttemptPage, Error> {
        engine::scan_bounds(&cursor, limit, max_attempts)?;
        engine::lease_ttl(lease_ttl)?;
        let keys = self.keys(&cursor, limit).await?;
        let mut attempts = Vec::new();
        let mut examined = 0;
        let mut failed = 0;
        let mut deferred = 0;
        for tenant in &keys {
            if attempts.len() == max_attempts {
                break;
            }
            examined += 1;
            let lease = match self
                .apply(tenant, Operation::Claim, |state, source, now| {
                    state.claim(source, now, lease_ttl, &self.config)
                })
                .await
            {
                Ok(lease) => lease,
                Err(Error::Capacity | Error::AuditCapacity) => {
                    deferred += 1;
                    continue;
                }
                Err(_) => {
                    failed += 1;
                    continue;
                }
            };
            if let Some(lease) = lease {
                attempts.push(lease)
            }
        }
        let complete = examined == keys.len() && keys.len() < limit;
        let next_cursor = if complete {
            WebhookDeliveryCursor::default()
        } else {
            WebhookDeliveryCursor {
                schema_version: 1,
                after: keys.get(examined.saturating_sub(1)).cloned(),
            }
        };
        Ok(WebhookAttemptPage {
            attempts,
            next_cursor,
            complete,
            examined,
            failed,
            deferred,
        })
    }
    async fn finish_attempt(
        &self,
        lease: &WebhookAttemptLease,
        outcome: WebhookAttemptOutcome,
    ) -> Result<WebhookAttemptResult, Error> {
        self.apply(
            lease.endpoint_ref.tenant_id(),
            Operation::Finish(lease.attempt_id),
            |state, _, now| state.finish(lease, outcome, now, &self.config),
        )
        .await
    }
    async fn maintain(
        &self,
        cursor: WebhookDeliveryCursor,
        limit: usize,
    ) -> Result<WebhookMaintenancePage, Error> {
        let keys = self.keys(&cursor, limit).await?;
        let mut reclaimed = 0;
        let mut failed = 0;
        for tenant in &keys {
            match self
                .apply(tenant, Operation::Maintain, |state, _, now| {
                    state.prune(now)
                })
                .await
            {
                Ok(count) => reclaimed += count,
                Err(_) => failed += 1,
            }
        }
        let complete = keys.len() < limit;
        let next_cursor = if complete {
            WebhookDeliveryCursor::default()
        } else {
            WebhookDeliveryCursor {
                schema_version: 1,
                after: keys.last().cloned(),
            }
        };
        Ok(WebhookMaintenancePage {
            next_cursor,
            complete,
            examined: keys.len(),
            reclaimed,
            failed,
        })
    }
}
