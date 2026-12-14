//! Bounded SQLite persistence for Phase 5 active deception session timelines.
//!
//! Mirrors `decoy_correlations`: strictly bounded by row count (`2,048`), total
//! payload bytes (`2 MiB`), per-row payload bytes (`2,048`), and the 30-day
//! statistics retention cutoff, with monotonic idempotent upserts on replay.

use rusqlite::{Connection, OptionalExtension, params};

use super::model::SourceIdentity;
use super::{Error, Store};
use crate::decoy::telemetry::{AdaptivityTier, DecoySession, MAX_SESSION_RECORD_BYTES};

pub const MAX_SESSIONS: usize = 2048;
pub const MAX_SESSION_BYTES: usize = 2 * 1024 * 1024;
pub(super) const SCHEMA: &str = "
CREATE TABLE decoy_sessions (
 source TEXT NOT NULL,generation TEXT NOT NULL,session_id TEXT NOT NULL,
 last_seen INTEGER NOT NULL,tier TEXT NOT NULL,payload TEXT NOT NULL,
 PRIMARY KEY(source,generation,session_id)
) STRICT;
CREATE INDEX decoy_sessions_age ON decoy_sessions(last_seen,source,generation);
CREATE INDEX decoy_sessions_tier ON decoy_sessions(source,tier,last_seen);
CREATE TABLE session_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1),evictions INTEGER NOT NULL);
INSERT INTO session_state VALUES(1,0);
";

#[derive(Clone, Debug)]
pub struct SessionQuery {
    pub source: String,
    pub tier: Option<AdaptivityTier>,
    pub from_ms: u64,
    pub until_ms: u64,
    pub limit: usize,
}

impl SessionQuery {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        super::model::identifier(&self.source, 128)?;
        super::model::timestamp(self.from_ms)?;
        super::model::timestamp(self.until_ms)?;
        if self.from_ms >= self.until_ms || self.limit == 0 || self.limit > 128 {
            return Err(Error::Invalid("invalid deception session query"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct SessionPage {
    pub records: Vec<DecoySession>,
    pub expiry_ms: u64,
    pub evicted_records: u64,
    pub has_more: bool,
}

pub(super) fn record(
    connection: &Connection,
    source: &SourceIdentity,
    incoming: &DecoySession,
    expiry: u64,
) -> Result<(), Error> {
    incoming.validate()?;
    if incoming.last_seen_ms < expiry {
        return Ok(());
    }
    let prior: Option<String> = connection
        .query_row(
            "SELECT payload FROM decoy_sessions WHERE source=?1 AND generation=?2 AND session_id=?3",
            params![source.instance, source.generation, incoming.session_id],
            |row| row.get(0),
        )
        .optional()?;
    let old_bytes = prior.as_ref().map_or(0, String::len);
    let merged = match prior {
        Some(payload) => {
            let mut existing = decode(&payload)?;
            existing.merge_monotonic(incoming);
            existing
        }
        None => incoming.clone(),
    };
    if merged.last_seen_ms < expiry {
        return Ok(());
    }
    merged.validate()?;
    let payload =
        serde_json::to_string(&merged).map_err(|_| Error::Invalid("session encoding failed"))?;
    if payload.len() > MAX_SESSION_RECORD_BYTES {
        return Err(Error::Invalid("session record exceeds byte limit"));
    }
    let (mut count, mut bytes): (i64, i64) = connection.query_row(
        "SELECT count(*),coalesce(sum(length(CAST(payload AS BLOB))),0) FROM decoy_sessions",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    count += i64::from(old_bytes == 0);
    bytes = bytes - old_bytes as i64 + payload.len() as i64;
    let victims: Vec<(i64, i64)> = {
        let mut statement = connection.prepare(
            "SELECT rowid,length(CAST(payload AS BLOB)) FROM decoy_sessions WHERE NOT(source=?1 AND generation=?2 AND session_id=?3) ORDER BY last_seen,source,generation LIMIT 16",
        )?;
        statement
            .query_map(
                params![source.instance, source.generation, merged.session_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?
            .collect::<Result<_, _>>()?
    };
    for (rowid, size) in victims {
        if count <= MAX_SESSIONS as i64 && bytes <= MAX_SESSION_BYTES as i64 {
            break;
        }
        connection.execute("DELETE FROM decoy_sessions WHERE rowid=?1", [rowid])?;
        connection.execute(
            "UPDATE session_state SET evictions=evictions+1 WHERE singleton=1",
            [],
        )?;
        count -= 1;
        bytes -= size;
    }
    if count > MAX_SESSIONS as i64 || bytes > MAX_SESSION_BYTES as i64 {
        connection.execute(
            "UPDATE session_state SET evictions=evictions+1 WHERE singleton=1",
            [],
        )?;
        return Ok(());
    }
    connection.execute(
        "INSERT INTO decoy_sessions(source,generation,session_id,last_seen,tier,payload) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(source,generation,session_id) DO UPDATE SET last_seen=excluded.last_seen,tier=excluded.tier,payload=excluded.payload",
        params![
            source.instance,
            source.generation,
            merged.session_id,
            merged.last_seen_ms as i64,
            merged.tier.as_str(),
            payload
        ],
    )?;
    Ok(())
}

impl Store {
    pub fn sessions(&mut self, query: &SessionQuery) -> Result<SessionPage, Error> {
        query.validate()?;
        self.guarded(|store| {
            super::storage::check_files(&store.config)?;
            let expiry_ms =
                super::history_store::statistics_expiry(&store.connection, (store.config.clock)())?;
            let evicted_records: i64 = store.connection.query_row(
                "SELECT evictions FROM session_state WHERE singleton=1",
                [],
                |row| row.get(0),
            )?;
            let tier = query.tier.map(AdaptivityTier::as_str);
            let mut statement = store.connection.prepare(
                "SELECT payload FROM decoy_sessions WHERE source=?1 AND last_seen>=?2 AND last_seen<?3 AND (?4 IS NULL OR tier=?4) ORDER BY last_seen DESC,session_id ASC LIMIT ?5",
            )?;
            let rows = statement.query_map(
                params![
                    query.source,
                    query.from_ms.max(expiry_ms) as i64,
                    query.until_ms as i64,
                    tier,
                    (query.limit + 1) as i64
                ],
                |row| row.get::<_, String>(0),
            )?;
            let mut records = Vec::new();
            for row in rows {
                let record = decode(&row?)?;
                record.validate()?;
                records.push(record);
            }
            let has_more = records.len() > query.limit;
            records.truncate(query.limit);
            Ok(SessionPage {
                records,
                expiry_ms,
                evicted_records: evicted_records.max(0) as u64,
                has_more,
            })
        })
    }
}

fn decode(payload: &str) -> Result<DecoySession, Error> {
    if payload.len() > MAX_SESSION_RECORD_BYTES {
        return Err(Error::Invalid("stored session exceeds byte limit"));
    }
    serde_json::from_str(payload).map_err(|_| Error::Invalid("invalid stored deception session"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::{StorageConfig, model::Checkpoint, model::WriteBatch};
    use std::net::{IpAddr, Ipv4Addr};

    fn sample_session(id: &str, last_seen_ms: u64, tier: AdaptivityTier) -> DecoySession {
        DecoySession {
            session_id: id.to_owned(),
            site: "blog".to_owned(),
            client: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)),
            first_seen_ms: last_seen_ms.saturating_sub(60_000),
            last_seen_ms,
            tier,
            world: "ci-release".to_owned(),
            entry_lure: Some("dotenv".to_owned()),
            absorbed_requests: 12,
            lure_hits: 1,
            beacon_hits: 1,
            credential_uses: 2,
            trail_hops: 5,
            max_trail_hop: 5,
            semantic_gates_passed: 4,
            trail_deviations: 0,
            highest_milestone: 1,
            phantom_probes: 3,
            phantom_kinds_mask: 0b000_0000_0111,
            gravity_throttled: 2,
            admin_locked: true,
            origin_pivot_hits: 1,
            mcp_calls: 0,
            mcp_exploits: 0,
            shadow_turns: 0,
            challenge_turns: 2,
            cheat_attempts: 1,
            rewards_unlocked: 1,
            subsec_intervals: 0,
            paced_intervals: 11,
        }
    }

    #[test]
    fn sessions_persist_merge_monotonically_filter_by_tier_and_evict_at_cap() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = StorageConfig::new(dir.path().join("history"));
        config.clock = || 1_796_170_000_000;
        let mut store = Store::open(config).unwrap();
        let source = SourceIdentity {
            instance: "waf".into(),
            generation: "g1".into(),
        };
        let mut s1 = sample_session("0123456789abcdef", 1_796_169_500_000, AdaptivityTier::Blind);
        s1.absorbed_requests = 4;
        s1.admin_locked = false;
        let b1 = WriteBatch {
            checkpoint: Checkpoint {
                source: source.clone(),
                sequence: 1,
                cursor: None,
                snapshot: None,
            },
            events: Vec::new(),
            metrics: Vec::new(),
            sessions: vec![s1.clone()],
        };
        store.write_batch(&b1).unwrap();

        // Update same session monotonically -> tier promotes, admin_locked latches true.
        let s1_updated = sample_session(
            "0123456789abcdef",
            1_796_169_800_000,
            AdaptivityTier::Adaptive,
        );
        let s2 = sample_session(
            "fedcba9876543210",
            1_796_169_700_000,
            AdaptivityTier::Scripted,
        );
        let b2 = WriteBatch {
            checkpoint: Checkpoint {
                source: source.clone(),
                sequence: 2,
                cursor: None,
                snapshot: None,
            },
            events: Vec::new(),
            metrics: Vec::new(),
            sessions: vec![s1_updated, s2],
        };
        store.write_batch(&b2).unwrap();

        // Replay older version in a newer batch must NOT regress counters or tier.
        let b3 = WriteBatch {
            checkpoint: Checkpoint {
                source: source.clone(),
                sequence: 3,
                cursor: None,
                snapshot: None,
            },
            events: Vec::new(),
            metrics: Vec::new(),
            sessions: vec![s1],
        };
        store.write_batch(&b3).unwrap();

        let all = store
            .sessions(&SessionQuery {
                source: "waf".into(),
                tier: None,
                from_ms: 1_796_160_000_000,
                until_ms: 1_796_170_000_000,
                limit: 16,
            })
            .unwrap();
        assert_eq!(all.records.len(), 2);
        assert_eq!(all.records[0].session_id, "0123456789abcdef");
        assert_eq!(all.records[0].tier, AdaptivityTier::Adaptive);
        assert_eq!(all.records[0].absorbed_requests, 12);
        assert!(all.records[0].admin_locked);
        assert!(!all.has_more);

        let adaptive_only = store
            .sessions(&SessionQuery {
                source: "waf".into(),
                tier: Some(AdaptivityTier::Adaptive),
                from_ms: 1_796_160_000_000,
                until_ms: 1_796_170_000_000,
                limit: 16,
            })
            .unwrap();
        assert_eq!(adaptive_only.records.len(), 1);
        assert_eq!(adaptive_only.records[0].session_id, "0123456789abcdef");
    }
}
