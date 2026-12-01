use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use super::{
    LeaseId, WorkerRetainedArtifactScope, WorkerRpcFailure, WorkerRpcFailureCode,
    WorkerSessionFence,
};
use crate::ArtifactPublication;
use crate::ArtifactReadStream;

enum StreamScope {
    Live(WorkerSessionFence),
    Retained {
        scope: WorkerRetainedArtifactScope,
        publication: Box<ArtifactPublication>,
    },
}

impl StreamScope {
    fn live(&self, fence: &WorkerSessionFence) -> bool {
        matches!(self, Self::Live(owner) if owner == fence)
    }

    fn retained(&self, scope: &WorkerRetainedArtifactScope) -> bool {
        matches!(self, Self::Retained { scope: owner, .. } if owner == scope)
    }
}

struct Stream {
    scope: StreamScope,
    cursor: Mutex<Option<StreamCursor>>,
}
struct StreamCursor {
    reader: Box<dyn ArtifactReadStream>,
    next_sequence: u64,
    expires: Instant,
}

type StreamTable = HashMap<LeaseId, Arc<Stream>>;

pub(super) struct ArtifactStreams {
    streams: Mutex<StreamTable>,
    capacity: usize,
    ttl: Duration,
}

fn failure() -> WorkerRpcFailure {
    WorkerRpcFailure::new(
        WorkerRpcFailureCode::Dependency,
        "artifact stream unavailable",
    )
}

impl ArtifactStreams {
    fn live_streams(&self) -> Result<MutexGuard<'_, StreamTable>, WorkerRpcFailure> {
        let mut streams = self.streams.lock().map_err(|_| failure())?;
        let now = Instant::now();
        streams.retain(|_, stream| match stream.cursor.try_lock() {
            Ok(cursor) => cursor.as_ref().is_some_and(|active| active.expires > now),
            // Active reads retain their capacity without delaying registry operations.
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Poisoned(_)) => false,
        });
        Ok(streams)
    }

    pub(super) fn prune(&self) -> Result<(), WorkerRpcFailure> {
        drop(self.live_streams()?);
        Ok(())
    }
    pub(super) fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            streams: Mutex::new(HashMap::new()),
            capacity,
            ttl,
        }
    }

    pub(super) fn open(
        &self,
        fence: WorkerSessionFence,
        reader: Box<dyn ArtifactReadStream>,
    ) -> Result<LeaseId, WorkerRpcFailure> {
        self.insert(StreamScope::Live(fence), reader, self.ttl)
    }

    fn insert(
        &self,
        scope: StreamScope,
        reader: Box<dyn ArtifactReadStream>,
        ttl: Duration,
    ) -> Result<LeaseId, WorkerRpcFailure> {
        let mut streams = self.live_streams()?;
        if streams.len() >= self.capacity {
            return Err(failure());
        }
        let id = LeaseId::new();
        streams.insert(
            id.clone(),
            Arc::new(Stream {
                scope,
                cursor: Mutex::new(Some(StreamCursor {
                    reader,
                    next_sequence: 0,
                    expires: Instant::now() + ttl,
                })),
            }),
        );
        Ok(id)
    }

    pub(super) fn open_retained(
        &self,
        scope: WorkerRetainedArtifactScope,
        publication: ArtifactPublication,
        reader: Box<dyn ArtifactReadStream>,
        now_unix_millis: u64,
    ) -> Result<LeaseId, WorkerRpcFailure> {
        publication.validate().map_err(|_| failure())?;
        if scope.worker_id != *publication.original_fence().worker_id()
            || scope.worker_epoch == 0
            || scope.tenant_id != *publication.key().tenant_id()
            || scope.session_id != *publication.key().session_id()
            || now_unix_millis < publication.published_at_unix_millis()
            || now_unix_millis >= publication.expires_at_unix_millis()
        {
            return Err(failure());
        }
        let ttl = self.ttl.min(Duration::from_millis(
            publication.expires_at_unix_millis() - now_unix_millis,
        ));
        self.insert(
            StreamScope::Retained {
                scope,
                publication: Box::new(publication),
            },
            reader,
            ttl,
        )
    }

    pub(super) fn read(
        &self,
        fence: &WorkerSessionFence,
        id: &LeaseId,
        sequence: u64,
    ) -> Result<Option<Vec<u8>>, WorkerRpcFailure> {
        self.read_scoped(id, sequence, None, |scope| scope.live(fence))
    }
    pub(super) fn read_retained(
        &self,
        scope: &WorkerRetainedArtifactScope,
        id: &LeaseId,
        sequence: u64,
        now_unix_millis: u64,
    ) -> Result<Option<Vec<u8>>, WorkerRpcFailure> {
        self.read_scoped(id, sequence, Some(now_unix_millis), |candidate| {
            candidate.retained(scope)
        })
    }

    fn read_scoped(
        &self,
        id: &LeaseId,
        sequence: u64,
        now_unix_millis: Option<u64>,
        matches: impl FnOnce(&StreamScope) -> bool,
    ) -> Result<Option<Vec<u8>>, WorkerRpcFailure> {
        let stream = self
            .streams
            .lock()
            .map_err(|_| failure())?
            .get(id)
            .cloned()
            .ok_or_else(failure)?;
        if !matches(&stream.scope) {
            return Err(failure());
        }
        let mut active = stream.cursor.lock().map_err(|_| failure())?;
        let cursor = active.as_mut().ok_or_else(failure)?;
        let now = Instant::now();
        if cursor.expires <= now {
            self.retire(id, &mut active)?;
            return Err(failure());
        }
        let ttl = match (&stream.scope, now_unix_millis) {
            (StreamScope::Live(_), None) => self.ttl,
            (StreamScope::Retained { publication, .. }, Some(utc))
                if utc >= publication.published_at_unix_millis()
                    && utc < publication.expires_at_unix_millis() =>
            {
                self.ttl.min(Duration::from_millis(
                    publication.expires_at_unix_millis() - utc,
                ))
            }
            _ => {
                self.retire(id, &mut active)?;
                return Err(failure());
            }
        };
        // A lost response fails the download; never silently skip a chunk on retry.
        if sequence != cursor.next_sequence {
            return Err(failure());
        }
        match cursor.reader.next_chunk() {
            Ok(Some(bytes)) if !bytes.is_empty() && bytes.len() <= 64 * 1024 => {
                cursor.next_sequence = cursor.next_sequence.checked_add(1).ok_or_else(failure)?;
                cursor.expires = now + ttl;
                Ok(Some(bytes))
            }
            Ok(None) => {
                self.retire(id, &mut active)?;
                Ok(None)
            }
            _ => {
                self.retire(id, &mut active)?;
                Err(failure())
            }
        }
    }

    fn retire(
        &self,
        id: &LeaseId,
        cursor: &mut Option<StreamCursor>,
    ) -> Result<(), WorkerRpcFailure> {
        // A request that already looked up this stream may still be waiting for its cursor.
        *cursor = None;
        self.streams.lock().map_err(|_| failure())?.remove(id);
        Ok(())
    }

    pub(super) fn close(
        &self,
        fence: &WorkerSessionFence,
        id: &LeaseId,
    ) -> Result<(), WorkerRpcFailure> {
        self.close_scoped(id, |scope| scope.live(fence))
    }
    pub(super) fn close_retained(
        &self,
        owner: &WorkerRetainedArtifactScope,
        id: &LeaseId,
    ) -> Result<(), WorkerRpcFailure> {
        self.close_scoped(id, |scope| scope.retained(owner))
    }
    fn close_scoped(
        &self,
        id: &LeaseId,
        matches: impl FnOnce(&StreamScope) -> bool,
    ) -> Result<(), WorkerRpcFailure> {
        let Some(stream) = self.streams.lock().map_err(|_| failure())?.get(id).cloned() else {
            return Ok(());
        };
        if !matches(&stream.scope) {
            return Err(failure());
        }
        let mut cursor = stream.cursor.lock().map_err(|_| failure())?;
        self.retire(id, &mut cursor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DependencyError;
    use browserd_core::{SessionId, TenantId};

    struct Reader(Option<Vec<u8>>);
    impl ArtifactReadStream for Reader {
        fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, DependencyError> {
            Ok(self.0.take())
        }
    }
    fn fence() -> WorkerSessionFence {
        WorkerSessionFence {
            tenant_id: TenantId::new(),
            session_id: SessionId::new(),
            worker_epoch: 1,
            placement_version: 1,
            session_incarnation: 1,
        }
    }

    #[test]
    fn stream_requires_exact_namespace_and_sequence_and_releases_capacity()
    -> Result<(), WorkerRpcFailure> {
        let streams = ArtifactStreams::new(1, Duration::from_secs(10));
        let owner = fence();
        let id = streams.open(owner.clone(), Box::new(Reader(Some(vec![1, 2]))))?;
        assert!(streams.open(owner.clone(), Box::new(Reader(None))).is_err());
        assert!(streams.read(&fence(), &id, 0).is_err());
        assert!(streams.close(&fence(), &id).is_err());
        assert!(streams.read(&owner, &id, 1).is_err());
        assert_eq!(streams.read(&owner, &id, 0)?, Some(vec![1, 2]));
        assert!(streams.read(&owner, &id, 0).is_err());
        assert_eq!(streams.read(&owner, &id, 1)?, None);
        assert!(streams.open(owner, Box::new(Reader(None))).is_ok());
        Ok(())
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn an_active_storage_read_does_not_block_other_streams_or_worker_pruning()
    -> Result<(), WorkerRpcFailure> {
        use std::sync::mpsc;

        struct PausedReader {
            started: mpsc::Sender<()>,
            resume: mpsc::Receiver<()>,
        }
        impl ArtifactReadStream for PausedReader {
            fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, DependencyError> {
                self.started
                    .send(())
                    .map_err(|_| DependencyError::Unavailable)?;
                self.resume
                    .recv_timeout(Duration::from_secs(15))
                    .map_err(|_| DependencyError::Unavailable)?;
                Ok(None)
            }
        }

        let streams = ArtifactStreams::new(2, Duration::from_secs(60));
        let owner = fence();
        let other = fence();
        let (started, reading) = mpsc::channel();
        let (resume, resumed) = mpsc::channel();
        let paused = streams.open(
            owner.clone(),
            Box::new(PausedReader {
                started,
                resume: resumed,
            }),
        )?;
        let ready = streams.open(other.clone(), Box::new(Reader(Some(vec![7]))))?;
        std::thread::scope(|scope| {
            let first = scope.spawn(|| streams.read(&owner, &paused, 0));
            reading
                .recv_timeout(Duration::from_secs(5))
                .expect("storage read started");
            let (sent, received) = mpsc::channel();
            let registry = &streams;
            let other = &other;
            scope.spawn(move || {
                let result = registry.prune().and_then(|()| {
                    let capacity_held = registry
                        .open(other.clone(), Box::new(Reader(None)))
                        .is_err();
                    let bytes = registry.read(other, &ready, 0)?;
                    Ok((capacity_held, bytes))
                });
                let _ = sent.send(result);
            });
            let concurrent_read = received.recv_timeout(Duration::from_secs(5));
            resume.send(()).expect("resume original reader");
            assert_eq!(first.join().expect("first read completed")?, None);
            assert_eq!(
                concurrent_read.expect("independent read finished while storage was paused")?,
                (true, Some(vec![7]))
            );
            Ok(())
        })
    }

    #[test]
    fn oversized_chunk_fails_and_expired_streams_release_their_readers()
    -> Result<(), WorkerRpcFailure> {
        let owner = fence();
        let streams = ArtifactStreams::new(1, Duration::from_secs(10));
        let id = streams.open(owner.clone(), Box::new(Reader(Some(vec![0; 65_537]))))?;
        assert!(streams.read(&owner, &id, 0).is_err());
        assert!(streams.open(owner.clone(), Box::new(Reader(None))).is_ok());
        let expired = ArtifactStreams::new(1, Duration::ZERO);
        let id = expired.open(owner.clone(), Box::new(Reader(None)))?;
        assert!(expired.read(&owner, &id, 0).is_err());
        assert!(expired.open(owner, Box::new(Reader(None))).is_ok());
        Ok(())
    }
    #[allow(clippy::expect_used)]
    fn retained(owner: &WorkerSessionFence) -> (WorkerRetainedArtifactScope, ArtifactPublication) {
        use browserd_artifacts::{
            ArtifactChecksum, ArtifactContentMetadata, ArtifactContentSource, ArtifactKey,
            ArtifactObjectGeneration,
        };
        use browserd_session::OwnershipFence;
        let worker_id = browserd_core::WorkerId::new("retained-worker").expect("worker");
        let scope = WorkerRetainedArtifactScope {
            worker_id: worker_id.clone(),
            worker_epoch: 5,
            tenant_id: owner.tenant_id.clone(),
            session_id: owner.session_id.clone(),
        };
        let publication = ArtifactPublication::new(
            ArtifactKey::new(
                owner.tenant_id.clone(),
                owner.session_id.clone(),
                browserd_core::ArtifactId::new(),
            ),
            OwnershipFence::new(worker_id, 1, 2, 3),
            ArtifactContentMetadata::new(
                2,
                ArtifactChecksum::new([3; 32]),
                "text/plain",
                ArtifactContentSource::Generated,
                "browserd-capture",
            )
            .expect("metadata"),
            ArtifactObjectGeneration::new([4; 32]),
            None,
            Some("retained.txt".to_owned()),
            1000,
            2000,
        )
        .expect("publication");
        (scope, publication)
    }
    #[test]
    #[allow(clippy::expect_used)]
    fn retained_and_live_tokens_share_capacity_but_never_authority() -> Result<(), WorkerRpcFailure>
    {
        let streams = ArtifactStreams::new(1, Duration::from_secs(60));
        let owner = fence();
        let (scope, publication) = retained(&owner);
        let id = streams.open_retained(
            scope.clone(),
            publication.clone(),
            Box::new(Reader(Some(vec![1, 2]))),
            1000,
        )?;
        assert!(streams.open(owner.clone(), Box::new(Reader(None))).is_err());
        assert!(streams.read(&owner, &id, 0).is_err());
        assert!(streams.close(&owner, &id).is_err());
        let mut foreign = scope.clone();
        foreign.worker_epoch = 6;
        assert!(streams.read_retained(&foreign, &id, 0, 1000).is_err());
        assert!(streams.close_retained(&foreign, &id).is_err());
        assert_eq!(
            streams.read_retained(&scope, &id, 0, 1000)?,
            Some(vec![1, 2])
        );
        assert!(streams.read_retained(&scope, &id, 0, 1000).is_err());
        assert_eq!(streams.read_retained(&scope, &id, 1, 1000)?, None);
        let live = streams.open(owner.clone(), Box::new(Reader(None)))?;
        assert!(streams.read_retained(&scope, &live, 0, 1000).is_err());
        assert!(streams.close_retained(&scope, &live).is_err());
        streams.close(&owner, &live)?;
        assert!(
            streams
                .open_retained(scope, publication, Box::new(Reader(None)), 1000)
                .is_ok()
        );
        Ok(())
    }
    #[test]
    #[allow(clippy::expect_used)]
    fn publication_expiry_prevents_chunk_and_releases_global_capacity()
    -> Result<(), WorkerRpcFailure> {
        let streams = ArtifactStreams::new(1, Duration::from_secs(60));
        let owner = fence();
        let (scope, publication) = retained(&owner);
        let id = streams.open_retained(
            scope.clone(),
            publication.clone(),
            Box::new(Reader(Some(vec![1, 2]))),
            1000,
        )?;
        assert!(
            streams
                .read_retained(&scope, &id, 0, publication.expires_at_unix_millis())
                .is_err()
        );
        assert!(streams.open(owner.clone(), Box::new(Reader(None))).is_ok());
        let shorter = ArtifactStreams::new(1, Duration::from_secs(60));
        let id = shorter.open_retained(scope.clone(), publication, Box::new(Reader(None)), 1999)?;
        std::thread::sleep(Duration::from_millis(3));
        assert!(shorter.read_retained(&scope, &id, 0, 1999).is_err());
        assert!(shorter.open(owner, Box::new(Reader(None))).is_ok());
        Ok(())
    }
}
