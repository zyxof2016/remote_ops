//! A bounded, single-owner durable outbox. A broker PUBACK cannot remove a row.
use crate::Sampling;
use anyhow::{ensure, Result};
use chrono::{DateTime, Utc};
use ops_protocol::{Ack, Body, Event, Health, Origin, Service, Window, MAX_SEQ};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use std::path::Path;
use uuid::Uuid;

const MAX_WINDOWS: i64 = 512;
const MAX_EVENTS: i64 = 1024;
fn id() -> String {
    Uuid::new_v4().simple().to_string()
}

pub struct Journal(Connection);
#[derive(Debug)]
pub struct Pending {
    pub id: String,
    pub body: Body,
    pub historical: bool,
}

impl Pending {
    pub fn origin(&self) -> &Origin {
        match &self.body {
            Body::Event(e) => e.key().0,
            Body::Window(w) => &w.origin,
            _ => unreachable!(),
        }
    }
    pub fn matches(&self, ack: &Ack) -> bool {
        match (&self.body, ack) {
            (
                Body::Event(e),
                Ack::Event {
                    origin_epoch,
                    event_id,
                    event_seq,
                },
            ) => {
                let (o, id, n, ..) = e.key();
                o.identity_epoch == *origin_epoch && id == event_id && n == *event_seq
            }
            (
                Body::Window(w),
                Ack::Metrics {
                    origin_epoch,
                    window_id,
                },
            ) => w.origin.identity_epoch == *origin_epoch && self.id == *window_id,
            _ => false,
        }
    }
}
fn next_event(tx: &Transaction<'_>) -> Result<u64> {
    let seq: u64 = tx.query_row("UPDATE state SET seq=seq+1 RETURNING seq", [], |r| r.get(0))?;
    ensure!(seq <= MAX_SEQ, "event sequence exhausted");
    Ok(seq)
}
fn enqueue(tx: &Transaction<'_>, event: &Event, historical: bool) -> Result<()> {
    tx.execute(
        "INSERT INTO pending(id,kind,body,historical,at) VALUES(?1,'event',?2,?3,?4)",
        params![
            event.key().1,
            serde_json::to_string(event)?,
            historical,
            event.key().3.timestamp()
        ],
    )?;
    Ok(())
}
impl Journal {
    pub fn open(dir: &Path, device: &str, deployment: &str) -> Result<Self> {
        Self::open_profile(dir, device, deployment, None)
    }
    pub fn open_profile(
        dir: &Path,
        device: &str,
        deployment: &str,
        previous: Option<&str>,
    ) -> Result<Self> {
        let path = dir.join("telemetry.sqlite3");
        let marker = dir.join("journal.initialized");
        let initialized = marker.try_exists()?;
        ensure!(
            !initialized || path.try_exists()?,
            "missing telemetry journal, verify device identity"
        );
        let mut db = Connection::open(path)?;
        db.execute_batch("PRAGMA synchronous=FULL;
          PRAGMA journal_mode=DELETE;
          PRAGMA cache_size=-1024;
          CREATE TABLE IF NOT EXISTS state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),device TEXT, deployment TEXT,seq INTEGER,dropped INTEGER,gap INTEGER);
          CREATE TABLE IF NOT EXISTS health(target TEXT PRIMARY KEY, value TEXT NOT NULL, revision INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS pending(id TEXT NOT NULL UNIQUE,kind TEXT NOT NULL,body TEXT NOT NULL,historical INTEGER NOT NULL,at INTEGER NOT NULL);
          CREATE INDEX IF NOT EXISTS queue_kind ON pending(kind);
          CREATE TABLE IF NOT EXISTS sampling_v1(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
             deployment TEXT NOT NULL, body TEXT NOT NULL);")?;
        if !initialized {
            db.execute(
                "INSERT OR IGNORE INTO state VALUES(1,?1,?2,0,0,NULL)",
                params![device, deployment],
            )?;
        }
        if let Some(old) = previous {
            let tx = db.transaction()?;
            if tx.execute("UPDATE state SET deployment=?3 WHERE device=?1 AND deployment=?2 AND deployment<>?3",params![device,old,deployment])?==1{
                tx.execute("UPDATE pending SET historical=1",[])?;
                // A legacy binary may have run in between. Its windows must
                // never be overwritten by an older checkpoint on re-upgrade.
                tx.execute("DELETE FROM sampling_v1 WHERE deployment<>?1",[old])?;
                tx.execute("UPDATE sampling_v1 SET deployment=?1",[deployment])?;
            }
            tx.commit()?;
        }
        ensure!(
            db.query_row(
                "SELECT device=?1 AND deployment=?2 FROM state",
                params![device, deployment],
                |r| r.get::<_, bool>(0)
            )?,
            "outbox belongs to another device or deployment"
        );
        if !initialized {
            std::fs::File::create_new(marker)?.sync_all()?;
            #[cfg(unix)]
            std::fs::File::open(dir)?.sync_all()?;
        }
        Ok(Self(db))
    }
    pub fn dropped(&self) -> Result<u64> {
        Ok(self
            .0
            .query_row("SELECT dropped FROM state", [], |r| r.get(0))?)
    }
    pub fn count(&self, events: bool) -> Result<usize> {
        Ok(self.0.query_row(
            "SELECT count(*) FROM pending WHERE kind=?1",
            [if events { "event" } else { "metric" }],
            |r| r.get(0),
        )?)
    }
    pub fn window(&mut self, w: &Window, historical: bool) -> Result<()> {
        let tx = self.0.transaction()?;
        Self::enqueue_window(&tx, w, historical)?;
        tx.commit()?;
        Ok(())
    }

    /// An interval is either in the checkpoint or in the durable outbox,
    /// never in both. A failed write leaves the prior checkpoint intact.
    pub fn checkpoint(
        &mut self,
        sampling: &Sampling,
        ready: &[Window],
        historical: bool,
    ) -> Result<()> {
        let body = serde_json::to_string(sampling)?;
        ensure!(
            body.len() <= ops_protocol::MAX_BYTES,
            "oversized sampling checkpoint"
        );
        let tx = self.0.transaction()?;
        for w in ready {
            Self::enqueue_window(&tx, w, historical)?;
        }
        ensure!(tx.execute("INSERT OR REPLACE INTO sampling_v1 SELECT 1,deployment,?1 FROM state WHERE singleton=1",[body])?==1);
        tx.commit()?;
        Ok(())
    }

    pub fn resume(&mut self, next: &Origin, config: u64, now: DateTime<Utc>) -> Result<Sampling> {
        let raw: Option<String> = self
            .0
            .query_row(
                "SELECT CASE WHEN length(CAST(c.body AS BLOB))<=?1 THEN c.body ELSE '' END
             FROM sampling_v1 c JOIN state s ON c.deployment=s.deployment WHERE c.singleton=1",
                [ops_protocol::MAX_BYTES],
                |r| r.get(0),
            )
            .optional()?;
        let Some(raw) = raw else {
            return Ok(Sampling::new(config));
        };
        let mut sampling = match serde_json::from_str::<Sampling>(&raw) {
            Ok(s) if s.valid(next, now) => s,
            _ => {
                eprintln!("discarding invalid or unrelated sampling checkpoint");
                Sampling::new(config)
            }
        };
        let windows = sampling.resume(now, config);
        self.checkpoint(&sampling, &windows, true)?;
        self.expire(now)?;
        Ok(sampling)
    }

    fn enqueue_window(tx: &Transaction<'_>, w: &Window, historical: bool) -> Result<()> {
        let encoded = serde_json::to_string(w)?;
        ensure!(
            encoded.len() <= ops_protocol::MAX_BYTES - 1024,
            "window above outbox limit"
        );
        tx.execute(
            "INSERT INTO pending VALUES(?1,'metric',?2,?3,?4)",
            params![
                id(),
                encoded,
                historical,
                w.window_start.timestamp() + w.window_s as i64
            ],
        )?;
        let dropped = tx.execute(
            "DELETE FROM pending WHERE rowid IN
            (SELECT rowid FROM pending WHERE kind='metric' ORDER BY rowid DESC LIMIT -1 OFFSET ?1)",
            [MAX_WINDOWS],
        )?;
        if dropped != 0 {
            tx.execute("UPDATE state SET dropped=dropped+?1", [dropped])?;
        }
        Ok(())
    }
    /// Store the new revision and change event in one transaction. A first healthy
    /// reading establishes the baseline. A first failure is actionable immediately.
    pub fn observe(
        &mut self,
        origin: &Origin,
        target: &str,
        health: Health,
        at: DateTime<Utc>,
        historical: bool,
    ) -> Result<Service> {
        ensure!(ops_protocol::valid_id(target), "invalid probe id");
        let before: Option<(String, u64)> = self
            .0
            .query_row(
                "SELECT value,revision FROM health WHERE target=?1",
                [target],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let value = serde_json::to_string(&health)?;
        let changed = before.as_ref().is_none_or(|(old, _)| old != &value);
        let revision = before.as_ref().map_or(1, |(_, n)| n + u64::from(changed));
        let service = Service {
            target: target.to_owned(),
            health,
            checked_at: at,
            revision,
        };
        if !changed {
            return Ok(service);
        }
        let tx = self.0.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO health VALUES(?1,?2,?3)",
            params![target, value, revision],
        )?;
        if before.is_some() || health == Health::Unhealthy {
            let n = next_event(&tx)?;
            let count: i64 =
                tx.query_row("SELECT count(*) FROM pending WHERE kind='event'", [], |r| {
                    r.get(0)
                })?;
            if count >= MAX_EVENTS {
                tx.execute(
                    "UPDATE state SET gap=coalesce(gap,?1),dropped=dropped+1",
                    [n],
                )?;
            } else {
                enqueue(
                    &tx,
                    &Event::ServiceChanged {
                        origin: origin.clone(),
                        event_id: id(),
                        event_seq: n,
                        occurred_at: at,
                        clock_trusted: true,
                        service: service.clone(),
                    },
                    historical,
                )?;
            }
        }
        tx.commit()?;
        Ok(service)
    }
    pub fn pending(&self, events: bool, now: DateTime<Utc>) -> Result<Option<Pending>> {
        // Events are FIFO. Send current windows ahead of a large historical backlog.
        let query = if events {
            "SELECT id,body,historical,at FROM pending WHERE kind='event' ORDER BY rowid LIMIT 1"
        } else {
            "SELECT id,body,historical,at FROM pending WHERE kind='metric' AND at<=?1 ORDER BY historical,at DESC,rowid LIMIT 1"
        };
        let row: Option<(String, String, bool, i64)> = self
            .0
            .query_row(
                query,
                rusqlite::params_from_iter((!events).then_some(now.timestamp())),
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((id, data, historical, at)) = row else {
            return Ok(None);
        };
        let body = if events {
            Body::Event(serde_json::from_str(&data)?)
        } else {
            Body::Window(serde_json::from_str(&data)?)
        };
        Ok(Some(Pending {
            id,
            body,
            historical: historical || now.timestamp() - at > if events { 90 } else { 15 },
        }))
    }
    /// Only the exact in-flight receipt on this connection reaches this method.
    pub fn confirm(
        &mut self,
        p: &Pending,
        ack: &Ack,
        origin: &Origin,
        at: DateTime<Utc>,
    ) -> Result<bool> {
        if !p.matches(ack) {
            return Ok(false);
        }
        let tx = self.0.transaction()?;
        let removed = tx.execute("DELETE FROM pending WHERE id=?1", [&p.id])? == 1;
        if removed && matches!(p.body, Body::Event(_)) {
            let (gap, last): (Option<u64>, u64) =
                tx.query_row("SELECT gap,seq FROM state", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            if let Some(first) = gap {
                let event = Event::DataGap {
                    origin: origin.clone(),
                    event_id: id(),
                    event_seq: next_event(&tx)?,
                    occurred_at: at,
                    clock_trusted: true,
                    first_missing: first,
                    last_missing: last,
                    reason: "queue_full".into(),
                };
                enqueue(&tx, &event, true)?;
                tx.execute("UPDATE state SET gap=NULL", [])?;
            }
        }
        tx.commit()?;
        Ok(removed)
    }
    pub fn expire(&mut self, now: DateTime<Utc>) -> Result<()> {
        let tx = self.0.transaction()?;
        let removed = tx.execute(
            "DELETE FROM pending WHERE kind='metric' AND at<=?1",
            [now.timestamp() - 604790],
        )?;
        if removed > 0 {
            tx.execute("UPDATE state SET dropped=dropped+?1", [removed])?;
        }
        tx.commit()?;
        Ok(())
    }
    /// Reserve event numbers for the isolated incident simulator, which shares the test identity.
    pub fn simulator_pair(&mut self) -> Result<u64> {
        let tx = self.0.transaction()?;
        let first = next_event(&tx)?;
        next_event(&tx)?;
        tx.commit()?;
        Ok(first)
    }
}
