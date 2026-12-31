//! Time-limited opening and closing of administrative application functions.
//!
//! Home servers usually expose a small administrative surface to exactly one
//! owner. The configuration declares administrative functions (path groups)
//! and a default state for them. `open` and `close` commands create bounded,
//! in-memory overrides, optionally scoped to one client address or one
//! function, that revert to the configured default when they expire. Requests
//! that match a declared function are allowed or denied from that effective
//! state, and every allowed request is still evaluated by the rules and the
//! other inspection layers.
//!
//! Overrides are issued through the loopback admin listener, so the owner can
//! open or close access from an administrative channel such as SSH for the
//! time it takes to use it. The table resets when the process restarts.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use regex::Regex;
use serde::Deserialize;

use crate::request_view::without_segment_noise;

/// Default lifetime of an override when the caller does not pass one.
pub const DEFAULT_TTL: Duration = Duration::from_secs(10 * 60);
/// Longest lifetime an override may be set for.
pub const MAX_TTL: Duration = Duration::from_secs(60 * 60);
/// Default bound on the number of overrides held at once.
pub const DEFAULT_MAX_OVERRIDES: usize = 64;
/// Bound on the number of per-source automatic decoy lockdowns held at once.
/// Isolated from `admin_access.max_overrides` so decoy events can never exhaust
/// manual operator override capacity.
pub const MAX_DECOY_ADMIN_LOCKS: usize = 1024;

/// Which automatic decoy lockdown bucket applies under the active config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyLockCheck {
    Source(IpAddr),
    Global,
}

/// Effective access state of a matching administrative function.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessState {
    #[default]
    Open,
    Close,
}

impl AccessState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Close => "close",
        }
    }
}

/// A built-in administrative function preset. Presets are loaded when
/// `admin_access.enabled` is true and `admin_access.presets` is not disabled;
/// a `functions` entry with the same name replaces the preset.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AdminFunctionPreset {
    pub name: &'static str,
    pub paths: &'static [&'static str],
    pub exclude: &'static [&'static str],
}

/// Built-in functions for administrative interfaces commonly found on home
/// servers and small deployments.
///
/// The patterns are deliberately conservative: role-like path segments are
/// root-anchored so public static directories such as `/static/admin/` stay
/// open, while product-specific names and WordPress paths also match a
/// subdirectory install. Spring Actuator keeps its health and info endpoints
/// public for monitoring; WordPress keeps `admin-ajax.php` and `admin-post.php`
/// public for logged-out themes and form handlers. Override a preset by name
/// to narrow or widen it, or set `admin_access.presets: false` to start from
/// only your own functions.
pub(crate) const DEFAULT_FUNCTIONS: &[AdminFunctionPreset] = &[
    AdminFunctionPreset {
        name: "wordpress-admin",
        paths: &[
            r"(?i)(?:^|/)wp-admin(?:/|$)",
            r"(?i)(?:^|/)wp-login\.php(?:/|$)",
            r"(?i)(?:^|/)xmlrpc\.php(?:/|$)",
        ],
        exclude: &[
            r"(?i)(?:^|/)wp-admin/admin-ajax\.php$",
            r"(?i)(?:^|/)wp-admin/admin-post\.php$",
        ],
    },
    AdminFunctionPreset {
        name: "rails-admin",
        paths: &[
            r"(?i)(?:^|/)rails/(?:info|mailers|conductor)(?:/|$)",
            r"(?i)(?:^|/)letter_opener(?:/|$)",
            r"(?i)(?:^|/)(?:sidekiq|pghero|flipper|blazer|delayed_job|good_job)(?:/|$)",
            r"(?i)(?:^|/)(?:active_admin|rails_admin|avo|administrate)(?:/|$)",
        ],
        exclude: &[],
    },
    AdminFunctionPreset {
        name: "laravel-admin",
        paths: &[
            r"(?i)(?:^|/)(?:horizon|telescope|nova|pulse|log-viewer|clockwork)(?:/|$)",
            r"(?i)(?:^|/)_debugbar(?:/|$)",
        ],
        exclude: &[],
    },
    AdminFunctionPreset {
        name: "generic-admin",
        paths: &[
            r"(?i)^/admin(?:\.php)?(?:/|$)",
            r"(?i)^/administrator(?:/|$)",
            r"(?i)^/adm(?:/|$)",
            r"(?i)^/api/(?:v\d+/)?admin(?:/|$)",
            r"(?i)^/rest/(?:v\d+/)?admin(?:/|$)",
            r"(?i)^/_next/data/[^/]+/admin(?:\.json|/|$)",
            r"(?i)^/admin/__data\.json$",
            r"(?i)^/admin/_payload\.json$",
            r"(?i)^/-/admin(?:/|$)",
        ],
        exclude: &[],
    },
    AdminFunctionPreset {
        name: "phpmyadmin",
        paths: &[r"(?i)(?:^|/)(?:phpmyadmin|pma)(?:/|$)"],
        exclude: &[],
    },
    AdminFunctionPreset {
        name: "adminer",
        paths: &[r"(?i)(?:^|/)adminer(?:\.php)?(?:/|$)"],
        exclude: &[],
    },
    AdminFunctionPreset {
        name: "tomcat-manager",
        paths: &[r"(?i)^/manager(?:/|$)", r"(?i)^/host-manager(?:/|$)"],
        exclude: &[],
    },
    AdminFunctionPreset {
        name: "java-console",
        paths: &[
            r"(?i)(?:^|/)(?:jmx-console|web-console)(?:/|$)",
            r"(?i)(?:^|/)(?:axis2/)?axis2-admin(?:/|$)",
        ],
        exclude: &[],
    },
    AdminFunctionPreset {
        name: "solr-admin",
        paths: &[r"(?i)(?:^|/)solr(?:/|$)"],
        exclude: &[],
    },
    AdminFunctionPreset {
        name: "spring-actuator",
        paths: &[r"(?i)(?:^|/)actuator(?:/|$)"],
        exclude: &[r"(?i)(?:^|/)actuator/(?:health|info)(?:/|$)"],
    },
    AdminFunctionPreset {
        name: "nextcloud-admin",
        paths: &[r"(?i)(?:^|/)(?:index\.php/)?settings/admin(?:/|$)"],
        exclude: &[],
    },
    AdminFunctionPreset {
        name: "ghost-admin",
        paths: &[r"(?i)(?:^|/)ghost(?:/|$)"],
        exclude: &[],
    },
    AdminFunctionPreset {
        name: "typo3-admin",
        paths: &[r"(?i)(?:^|/)typo3(?:/|$)"],
        exclude: &[],
    },
    AdminFunctionPreset {
        name: "nodejs-admin",
        paths: &[r"(?i)^/(?:admin/)?queues(?:/|$)", r"(?i)^/graphiql(?:/|$)"],
        exclude: &[],
    },
    AdminFunctionPreset {
        name: "headless-cms-admin",
        paths: &[
            r"(?i)^/content-manager(?:/|$)",
            r"(?i)^/studio(?:/|$)",
            r"(?i)^/console(?:/|$)",
            r"(?i)^/_(?:/|$)",
        ],
        exclude: &[],
    },
];

/// One administrative function: a name used by overrides, the path patterns
/// that identify it, and optional path patterns that stay outside the gate.
#[derive(Debug)]
pub struct AdminFunction {
    pub name: String,
    paths: Vec<Regex>,
    exclude: Vec<Regex>,
}

impl AdminFunction {
    pub fn new(name: String, paths: Vec<Regex>, exclude: Vec<Regex>) -> Self {
        Self {
            name,
            paths,
            exclude,
        }
    }

    /// A request is gated when a decoded or normalized form of its path matches
    /// and that form is not excluded. An upstream that decodes differently from
    /// Kunato must not receive an administrative request through a form this
    /// function did not cover, so a single non-excluded matching form is enough
    /// to apply the effective open or close state. Servlet matrix parameters
    /// (`/manager;jsessionid=...`) and segment-boundary control, space, or
    /// trailing-dot padding (`/admin%09`, `/admin%20`, `/admin.`) are removed
    /// before the match because routers and filesystems can strip them before
    /// dispatch; the same stripped form is used for exclusions, so a public
    /// `/actuator;x/health` stays public. An exclusion only applies to the form
    /// that matches it, so a differently encoded form of a public path cannot
    /// hide an administrative one.
    pub fn matches(&self, path_forms: &[Cow<'_, str>]) -> bool {
        path_forms.iter().any(|form| {
            if self.matches_form(form) {
                return true;
            }
            if !has_segment_noise(form) {
                return false;
            }
            let stripped = without_segment_noise(form);
            if stripped != form.as_ref() {
                if self.matches_form(&stripped) {
                    return true;
                }
                if let Some(normalized) = crate::decoding::normalize_path(&stripped)
                    && normalized != stripped
                    && self.matches_form(&normalized)
                {
                    return true;
                }
            }
            false
        })
    }

    fn matches_form(&self, form: &str) -> bool {
        self.paths.iter().any(|path| path.is_match(form))
            && !self.exclude.iter().any(|exclude| exclude.is_match(form))
    }
}

fn has_segment_noise(form: &str) -> bool {
    form.bytes().any(|b| b == b';' || b <= 0x20 || b == 0x7f)
        || form.ends_with('.')
        || form.contains("./")
}

/// Compiled `admin_access` configuration. A disabled policy (or one without
/// functions) gates nothing.
#[derive(Debug)]
pub struct AdminAccess {
    pub enabled: bool,
    pub default: AccessState,
    pub default_ttl: Duration,
    pub max_ttl: Duration,
    pub max_overrides: usize,
    pub functions: Vec<AdminFunction>,
}

impl Default for AdminAccess {
    fn default() -> Self {
        Self {
            enabled: false,
            default: AccessState::Open,
            default_ttl: DEFAULT_TTL,
            max_ttl: MAX_TTL,
            max_overrides: DEFAULT_MAX_OVERRIDES,
            functions: Vec::new(),
        }
    }
}

impl AdminAccess {
    pub fn function(&self, name: &str) -> Option<&AdminFunction> {
        self.functions.iter().find(|function| function.name == name)
    }

    /// Return the first configured administrative function covering `path_forms`.
    pub fn matched_function<'a>(&'a self, path_forms: &[Cow<'_, str>]) -> Option<&'a str> {
        if !self.enabled {
            return None;
        }
        self.functions
            .iter()
            .find(|function| function.matches(path_forms))
            .map(|function| function.name.as_str())
    }

    /// Return whether `client` holds an explicit per-client manual `open`
    /// override (`--client <ip>`) covering every matching function for `path_forms`.
    pub fn has_client_open_override(
        &self,
        state: &AdminAccessState,
        client: IpAddr,
        path_forms: &[Cow<'_, str>],
        now: Instant,
    ) -> bool {
        if !self.enabled {
            return false;
        }
        let mut matched_any = false;
        for function in &self.functions {
            if !function.matches(path_forms) {
                continue;
            }
            matched_any = true;
            if !matches!(
                state.state_with_meta(client, &function.name, now),
                Some((AccessState::Open, _, true))
            ) {
                return false;
            }
        }
        matched_any
    }

    /// Return whether `client` currently holds an active manual per-client
    /// `open` override (`--client <ip>`) that exempts operator sessions from
    /// bulk email response DLP.
    ///
    /// - When `path_forms` matches one or more configured admin functions,
    ///   every matching function must resolve to a client-scoped `open`
    ///   override.
    /// - When `path_forms` falls outside preset admin paths (for example SPA
    ///   backend data routes such as `/api/Users`), returns `true` when
    ///   `client` holds any active per-client `open` override that has not
    ///   been superseded by a newer `close` override. Broad non-client `open`
    ///   overrides and `default: open` never qualify.
    pub fn has_operator_open_override(
        &self,
        state: &AdminAccessState,
        client: IpAddr,
        path_forms: &[Cow<'_, str>],
        now: Instant,
    ) -> bool {
        if !self.enabled {
            return false;
        }
        let mut matched_any = false;
        for function in &self.functions {
            if !function.matches(path_forms) {
                continue;
            }
            matched_any = true;
            if !matches!(
                state.state_with_meta(client, &function.name, now),
                Some((AccessState::Open, _, true))
            ) {
                return false;
            }
        }
        if matched_any {
            return true;
        }
        state.has_active_client_open(client, now)
    }

    /// Resolve the effective state for every matching function using manual
    /// overrides and the configured default only (no automatic decoy locks).
    pub fn decide<'a>(
        &'a self,
        state: &AdminAccessState,
        client: IpAddr,
        path_forms: &[Cow<'_, str>],
        now: Instant,
    ) -> Decision<'a> {
        self.decide_with_decoy(state, client, None, path_forms, now)
    }

    /// Resolve the effective state for every matching function, optionally
    /// honoring automatic decoy lockdowns for `decoy_key`.
    ///
    /// Precedence per matching function:
    /// 1. Explicit manual per-client `open` (`--client <ip>`) always wins over
    ///    any automatic decoy lock (past or future).
    /// 2. Explicit manual `close` always denies.
    /// 3. Broad manual `open` yields to a newer decoy lock (`lock_seq > manual_seq`),
    ///    and stays open if issued at or after the decoy lock.
    /// 4. With no manual override: `default: close` denies normally; `default: open`
    ///    denies with `DeniedByDecoy` while a matching global or source decoy lock is active.
    pub fn decide_with_decoy<'a>(
        &'a self,
        state: &AdminAccessState,
        client: IpAddr,
        decoy_lock: Option<DecoyLockCheck>,
        path_forms: &[Cow<'_, str>],
        now: Instant,
    ) -> Decision<'a> {
        if !self.enabled {
            return Decision::NotGated;
        }
        let mut first = None;
        for function in &self.functions {
            if !function.matches(path_forms) {
                continue;
            }
            if first.is_none() {
                first = Some(function.name.as_str());
            }
            match state.state_with_meta(client, &function.name, now) {
                Some((AccessState::Open, _, true)) => {}
                Some((AccessState::Close, _, _)) => return Decision::Denied(&function.name),
                Some((AccessState::Open, manual_seq, false)) => {
                    if decoy_lock
                        .and_then(|check| state.decoy_lock_for(check, now))
                        .is_some_and(|lock_seq| lock_seq > manual_seq)
                    {
                        return Decision::DeniedByDecoy(&function.name);
                    }
                }
                None => {
                    if self.default == AccessState::Close {
                        return Decision::Denied(&function.name);
                    }
                    if decoy_lock
                        .and_then(|check| state.decoy_lock_for(check, now))
                        .is_some()
                    {
                        return Decision::DeniedByDecoy(&function.name);
                    }
                }
            }
        }
        match first {
            Some(function) => Decision::Allowed(function),
            None => Decision::NotGated,
        }
    }
}

/// Result of comparing a request path with the configured functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision<'a> {
    /// No administrative function covers this path.
    NotGated,
    /// Every matching function resolves to the open state.
    Allowed(&'a str),
    /// A matching function resolves to the closed state via policy default or
    /// manual override.
    Denied(&'a str),
    /// A matching function was closed by an active automatic decoy lockdown.
    DeniedByDecoy(&'a str),
}

/// One unexpired open or close override, as reported to the admin listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveOverride {
    pub client: Option<IpAddr>,
    pub function: Option<String>,
    pub state: AccessState,
    pub remaining: Duration,
}

/// One unexpired automatic decoy lockdown, as reported to the admin listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveDecoyLock {
    pub client: Option<IpAddr>,
    pub remaining: Duration,
}

/// Why an override was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideError {
    /// The bounded override table is full.
    Capacity,
    /// The lifetime does not fit in the monotonic clock.
    Overflow,
}

impl fmt::Display for OverrideError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capacity => formatter.write_str("override table is full"),
            Self::Overflow => formatter.write_str("override lifetime is too long"),
        }
    }
}

/// Process-wide override table. It is deliberately independent of the
/// hot-reloaded configuration: overrides keep their absolute expiry across a
/// reload, and the functions they name are resolved against the new
/// configuration on every request.
type OverrideKey = (Option<IpAddr>, Option<String>);
type OverrideMap = BTreeMap<OverrideKey, OverrideEntry>;

#[derive(Debug, Default)]
pub struct AdminAccessState {
    overrides: Mutex<OverrideMap>,
    sequence: AtomicU64,
    decoy_locks: Mutex<DecoyLockTable>,
}

#[derive(Debug, Default)]
struct DecoyLockTable {
    global: Option<DecoyLockEntry>,
    sources: HashMap<IpAddr, DecoyLockEntry>,
}

#[derive(Debug, Clone, Copy)]
struct DecoyLockEntry {
    expires: Instant,
    sequence: u64,
}

#[derive(Debug, Clone, Copy)]
struct OverrideEntry {
    state: AccessState,
    expires: Instant,
    sequence: u64,
}

impl AdminAccessState {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, OverrideMap> {
        self.overrides
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_decoys(&self) -> std::sync::MutexGuard<'_, DecoyLockTable> {
        self.decoy_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Return the active override for this client and function. The most
    /// recently issued matching override wins, so a broad `close` closes
    /// existing narrow opens and a later narrow `open` can reopen one device.
    pub fn state_for(&self, client: IpAddr, function: &str, now: Instant) -> Option<AccessState> {
        self.state_with_meta(client, function, now)
            .map(|(state, _, _)| state)
    }

    /// Return whether `client` holds at least one unexpired per-client `open`
    /// override (`--client <ip>`) that is not superseded by a newer matching
    /// or broader `close` override.
    pub fn has_active_client_open(&self, client: IpAddr, now: Instant) -> bool {
        let overrides = self.lock();
        overrides
            .iter()
            .any(|((override_client, override_function), entry)| {
                if *override_client != Some(client)
                    || entry.state != AccessState::Open
                    || entry.expires <= now
                {
                    return false;
                }
                let superseded =
                    overrides
                        .iter()
                        .any(|((close_client, close_function), close_entry)| {
                            close_entry.state == AccessState::Close
                                && close_entry.expires > now
                                && close_entry.sequence > entry.sequence
                                && close_client.is_none_or(|c| c == client)
                                && (close_function.is_none() || close_function == override_function)
                        });
                !superseded
            })
    }

    fn state_with_meta(
        &self,
        client: IpAddr,
        function: &str,
        now: Instant,
    ) -> Option<(AccessState, u64, bool)> {
        let overrides = self.lock();
        let mut best: Option<(u64, u8, AccessState, bool)> = None;
        let mut best_client_open_seq: Option<u64> = None;
        let mut best_close_seq: Option<u64> = None;
        for ((override_client, override_function), entry) in overrides.iter() {
            if entry.expires <= now {
                continue;
            }
            if override_client.is_some_and(|value| value != client) {
                continue;
            }
            if let Some(name) = override_function
                && name.as_str() != function
            {
                continue;
            }
            let client_scoped = override_client.is_some();
            if client_scoped && entry.state == AccessState::Open {
                best_client_open_seq = Some(
                    best_client_open_seq.map_or(entry.sequence, |prior| prior.max(entry.sequence)),
                );
            }
            if entry.state == AccessState::Close {
                best_close_seq =
                    Some(best_close_seq.map_or(entry.sequence, |prior| prior.max(entry.sequence)));
            }
            let rank = u8::from(client_scoped) * 2 + u8::from(override_function.is_some());
            let candidate = (entry.sequence, rank, entry.state, client_scoped);
            if best.is_none_or(|current| (candidate.0, candidate.1) > (current.0, current.1)) {
                best = Some(candidate);
            }
        }
        best.map(|(seq, _, state, best_client_scoped)| {
            let client_scoped = state == AccessState::Open
                && (best_client_scoped
                    || best_client_open_seq.is_some_and(|open_seq| {
                        best_close_seq.is_none_or(|close_seq| open_seq > close_seq)
                    }));
            (state, seq, client_scoped)
        })
    }

    fn decoy_lock_for(&self, check: DecoyLockCheck, now: Instant) -> Option<u64> {
        let table = self.lock_decoys();
        match check {
            DecoyLockCheck::Global => table
                .global
                .filter(|entry| entry.expires > now)
                .map(|entry| entry.sequence),
            DecoyLockCheck::Source(key) => table
                .sources
                .get(&key)
                .filter(|entry| entry.expires > now)
                .map(|entry| entry.sequence),
        }
    }

    /// Arm or extend an automatic decoy lockdown. Pass `None` for a global
    /// lockdown or `Some(tracking_key)` for a source-scoped lockdown. Returns
    /// `true` when the lock transitions from inactive/expired to active.
    pub fn set_decoy_lock(&self, key: Option<IpAddr>, ttl: Duration, now: Instant) -> bool {
        let Some(expires) = now.checked_add(ttl) else {
            return false;
        };
        let mut table = self.lock_decoys();
        match key {
            None => {
                if let Some(existing) = table.global.as_mut()
                    && existing.expires > now
                {
                    existing.expires = existing.expires.max(expires);
                    return false;
                }
                let sequence = self
                    .sequence
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                table.global = Some(DecoyLockEntry { expires, sequence });
                true
            }
            Some(client_key) => {
                if let Some(existing) = table.sources.get_mut(&client_key)
                    && existing.expires > now
                {
                    existing.expires = existing.expires.max(expires);
                    return false;
                }
                if !table.sources.contains_key(&client_key)
                    && table.sources.len() >= MAX_DECOY_ADMIN_LOCKS
                {
                    table.sources.retain(|_, entry| entry.expires > now);
                    if table.sources.len() >= MAX_DECOY_ADMIN_LOCKS
                        && let Some(oldest_key) = table
                            .sources
                            .iter()
                            .min_by_key(|(_, entry)| entry.expires)
                            .map(|(&k, _)| k)
                    {
                        table.sources.remove(&oldest_key);
                    }
                }
                let sequence = self
                    .sequence
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                table
                    .sources
                    .insert(client_key, DecoyLockEntry { expires, sequence });
                true
            }
        }
    }

    /// List active automatic decoy lockdowns, pruning expired entries. Global
    /// lockdown appears first if active, followed by source locks in IP order.
    pub fn list_decoy_locks(&self, now: Instant) -> Vec<ActiveDecoyLock> {
        let mut table = self.lock_decoys();
        if table.global.is_some_and(|entry| entry.expires <= now) {
            table.global = None;
        }
        table.sources.retain(|_, entry| entry.expires > now);
        let mut listed =
            Vec::with_capacity(table.sources.len() + usize::from(table.global.is_some()));
        if let Some(global) = table.global {
            listed.push(ActiveDecoyLock {
                client: None,
                remaining: global.expires.saturating_duration_since(now),
            });
        }
        let mut sources: Vec<(IpAddr, Duration)> = table
            .sources
            .iter()
            .map(|(&ip, entry)| (ip, entry.expires.saturating_duration_since(now)))
            .collect();
        sources.sort_by_key(|(ip, _)| *ip);
        for (ip, remaining) in sources {
            listed.push(ActiveDecoyLock {
                client: Some(ip),
                remaining,
            });
        }
        listed
    }

    /// Add or replace an override and return its lifetime. Expired entries are
    /// pruned first, so they never prevent a new override.
    pub fn set(
        &self,
        client: Option<IpAddr>,
        function: Option<&str>,
        state: AccessState,
        ttl: Duration,
        max_overrides: usize,
        now: Instant,
    ) -> Result<Duration, OverrideError> {
        self.set_with_decoy_key(client, client, function, state, ttl, max_overrides, now)
    }

    /// Add or replace an override and return its lifetime, clearing any
    /// matching source decoy lock keyed by `decoy_key` (e.g. masked IPv6 `/64`)
    /// when opening access.
    #[allow(clippy::too_many_arguments)]
    pub fn set_with_decoy_key(
        &self,
        client: Option<IpAddr>,
        decoy_key: Option<IpAddr>,
        function: Option<&str>,
        state: AccessState,
        ttl: Duration,
        max_overrides: usize,
        now: Instant,
    ) -> Result<Duration, OverrideError> {
        let expires = now.checked_add(ttl).ok_or(OverrideError::Overflow)?;
        let sequence = self
            .sequence
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        {
            let mut overrides = self.lock();
            overrides.retain(|_, entry| entry.expires > now);
            let key = (client, function.map(str::to_owned));
            let is_new = !overrides.contains_key(&key);
            if is_new && overrides.len() >= max_overrides {
                return Err(OverrideError::Capacity);
            }
            overrides.insert(
                key,
                OverrideEntry {
                    state,
                    expires,
                    sequence,
                },
            );
        }
        if state == AccessState::Open {
            let mut decoys = self.lock_decoys();
            if client.is_none() && function.is_none() {
                decoys.global = None;
            } else if let Some(ip) = client {
                decoys.sources.remove(&ip);
                if let Some(key) = decoy_key {
                    decoys.sources.remove(&key);
                }
            }
        }
        Ok(ttl)
    }

    /// List the unexpired overrides, pruning expired entries. Sorted by
    /// function, client, and state for a stable admin response.
    pub fn list(&self, now: Instant) -> Vec<ActiveOverride> {
        let mut overrides = self.lock();
        overrides.retain(|_, entry| entry.expires > now);
        let mut listed: Vec<ActiveOverride> = overrides
            .iter()
            .map(|((client, function), entry)| ActiveOverride {
                client: *client,
                function: function.clone(),
                state: entry.state,
                remaining: entry.expires.saturating_duration_since(now),
            })
            .collect();
        listed.sort_by(|left, right| {
            left.function
                .cmp(&right.function)
                .then_with(|| left.client.cmp(&right.client))
                .then_with(|| left.state.as_str().cmp(right.state.as_str()))
        });
        listed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::request_view::path_forms;

    fn function(name: &str, patterns: &[&str]) -> AdminFunction {
        AdminFunction::new(
            name.to_owned(),
            patterns
                .iter()
                .map(|pattern| Regex::new(pattern).expect("regex"))
                .collect(),
            Vec::new(),
        )
    }

    fn policy() -> AdminAccess {
        AdminAccess {
            enabled: true,
            functions: vec![
                function("wordpress-admin", &[r"^/wp-admin(?:/|$)"]),
                function("plugin-install", &[r"^/wp-admin/plugin-install\.php$"]),
            ],
            ..AdminAccess::default()
        }
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("ip")
    }

    fn client() -> IpAddr {
        ip("192.0.2.10")
    }

    #[test]
    fn default_policy_gates_nothing() {
        let policy = AdminAccess::default();
        assert!(!policy.enabled);
        assert!(policy.functions.is_empty());
        assert_eq!(policy.default, AccessState::Open);
        assert_eq!(policy.default_ttl, DEFAULT_TTL);
        assert_eq!(policy.max_ttl, MAX_TTL);
        assert_eq!(policy.max_overrides, DEFAULT_MAX_OVERRIDES);
    }

    #[test]
    fn any_decoded_or_normalized_form_gates_the_request() {
        let policy = policy();
        let admin = policy.function("wordpress-admin").expect("function");
        for path in ["/wp-admin", "/wp-admin/options.php", "/%77p-admin"] {
            let forms = path_forms(path);
            assert!(admin.matches(&forms), "{path}: {forms:?}");
        }
        assert!(admin.matches(&path_forms("/wp-admin/../wp-admin/users.php")));
        assert!(!admin.matches(&path_forms("/public")));
        assert!(!admin.matches(&path_forms("/blog/wp-admin")));
    }

    #[test]
    fn matrix_parameters_are_stripped_before_dot_segment_resolution() {
        let admin = function("generic-admin", &[r"^/admin(?:/|$)"]);
        for path in ["/x/..;/admin", "/x/..;jsessionid=abc/admin", "/admin"] {
            assert!(admin.matches(&path_forms(path)), "{path}");
        }
        assert!(!admin.matches(&path_forms("/public")));
    }

    #[test]
    fn servlet_matrix_parameters_do_not_skip_the_gate() {
        let policy = policy();
        let admin = policy.function("wordpress-admin").expect("function");
        for path in [
            "/wp-admin;jsessionid=abc",
            "/wp-admin;jsessionid=abc/options.php",
            "/wp-admin%3bjsessionid=abc",
        ] {
            let forms = path_forms(path);
            assert!(admin.matches(&forms), "{path}: {forms:?}");
        }

        let actuator = AdminFunction::new(
            "spring-actuator".to_owned(),
            vec![Regex::new(r"(?i)(?:^|/)actuator(?:/|$)").expect("regex")],
            vec![Regex::new(r"(?i)(?:^|/)actuator/(?:health|info)(?:/|$)").expect("regex")],
        );
        assert!(actuator.matches(&path_forms("/actuator;x/env")));
        assert!(!actuator.matches(&path_forms("/actuator;x/health")));
    }

    #[test]
    fn trailing_controls_spaces_and_dots_do_not_bypass_the_gate() {
        let admin = function("generic-admin", &[r"(?i)^/admin(?:\.php)?(?:/|$)"]);
        for path in [
            "/admin%09",
            "/admin%2509",
            "/admin%20",
            "/admin.",
            "/admin%0b",
            "/%09admin",
            "/admin%09/users",
            "/x/..%09/admin",
            "/admin;jsessionid=1%09",
        ] {
            let forms = path_forms(path);
            assert!(admin.matches(&forms), "{path}: {forms:?}");
        }
        assert!(!admin.matches(&path_forms("/admin%20guide")));
        assert!(!admin.matches(&path_forms("/administrator-docs")));
    }

    #[test]
    fn requests_are_not_gated_without_an_enabled_policy() {
        let policy = AdminAccess::default();
        let state = AdminAccessState::new();
        assert_eq!(
            policy.decide(&state, client(), &path_forms("/wp-admin"), Instant::now()),
            Decision::NotGated
        );
    }

    #[test]
    fn the_default_state_applies_until_an_override_matches() {
        let policy = policy();
        let state = AdminAccessState::new();
        let now = Instant::now();

        assert_eq!(
            policy.decide(&state, client(), &path_forms("/wp-admin"), now),
            Decision::Allowed("wordpress-admin")
        );

        state
            .set(
                None,
                None,
                AccessState::Close,
                Duration::from_secs(60),
                8,
                now,
            )
            .expect("close everything");
        assert_eq!(
            policy.decide(&state, client(), &path_forms("/wp-admin"), now),
            Decision::Denied("wordpress-admin")
        );

        state
            .set(
                Some(client()),
                None,
                AccessState::Open,
                Duration::from_secs(60),
                8,
                now,
            )
            .expect("open one client");
        assert_eq!(
            policy.decide(&state, client(), &path_forms("/wp-admin"), now),
            Decision::Allowed("wordpress-admin")
        );
        assert_eq!(
            policy.decide(&state, ip("192.0.2.11"), &path_forms("/wp-admin"), now),
            Decision::Denied("wordpress-admin")
        );
    }

    #[test]
    fn a_closed_default_is_opened_by_an_override() {
        let mut policy = policy();
        policy.default = AccessState::Close;
        let state = AdminAccessState::new();
        let now = Instant::now();

        assert_eq!(
            policy.decide(&state, client(), &path_forms("/wp-admin"), now),
            Decision::Denied("wordpress-admin")
        );

        state
            .set(
                None,
                None,
                AccessState::Open,
                Duration::from_secs(60),
                8,
                now,
            )
            .expect("open everything");
        assert_eq!(
            policy.decide(&state, client(), &path_forms("/wp-admin"), now),
            Decision::Allowed("wordpress-admin")
        );

        state
            .set(
                None,
                Some("wordpress-admin"),
                AccessState::Close,
                Duration::from_secs(60),
                8,
                now,
            )
            .expect("close one function");
        assert_eq!(
            policy.decide(&state, client(), &path_forms("/wp-admin"), now),
            Decision::Denied("wordpress-admin")
        );
    }

    #[test]
    fn an_overlapping_closed_function_denies_the_request() {
        let policy = policy();
        let state = AdminAccessState::new();
        let now = Instant::now();
        state
            .set(
                None,
                Some("wordpress-admin"),
                AccessState::Close,
                Duration::from_secs(60),
                8,
                now,
            )
            .expect("close the broad function");

        // The narrow plugin-install function is still open by default, but a
        // request matching both must not slip past the closed one.
        assert_eq!(
            policy.decide(
                &state,
                client(),
                &path_forms("/wp-admin/plugin-install.php"),
                now
            ),
            Decision::Denied("wordpress-admin")
        );
    }

    #[test]
    fn overrides_expire_automatically() {
        let policy = policy();
        let state = AdminAccessState::new();
        let now = Instant::now();
        state
            .set(
                None,
                None,
                AccessState::Close,
                Duration::from_secs(10),
                8,
                now,
            )
            .expect("close everything");

        assert_eq!(
            policy.decide(&state, client(), &path_forms("/wp-admin"), now),
            Decision::Denied("wordpress-admin")
        );
        assert_eq!(
            policy.decide(
                &state,
                client(),
                &path_forms("/wp-admin"),
                now + Duration::from_secs(10)
            ),
            Decision::Allowed("wordpress-admin")
        );
        assert!(state.list(now + Duration::from_secs(11)).is_empty());
    }

    #[test]
    fn the_newest_matching_override_wins() {
        let state = AdminAccessState::new();
        let now = Instant::now();
        let permanent = Duration::from_secs(60);
        state
            .set(None, None, AccessState::Close, permanent, 8, now)
            .expect("global close");
        state
            .set(None, Some("one"), AccessState::Close, permanent, 8, now)
            .expect("function close");
        state
            .set(Some(client()), None, AccessState::Open, permanent, 8, now)
            .expect("client open");
        state
            .set(
                Some(client()),
                Some("one"),
                AccessState::Close,
                permanent,
                8,
                now,
            )
            .expect("exact close");

        assert_eq!(
            state.state_for(client(), "one", now),
            Some(AccessState::Close)
        );
        assert_eq!(
            state.state_for(client(), "two", now),
            Some(AccessState::Open)
        );
        assert_eq!(
            state.state_for(ip("192.0.2.11"), "one", now),
            Some(AccessState::Close)
        );
        assert_eq!(
            state.state_for(ip("192.0.2.11"), "two", now),
            Some(AccessState::Close)
        );

        // A later broad command overrides an earlier narrow one, which is what
        // `kunato admin-access close` without arguments is expected to do.
        state
            .set(None, None, AccessState::Close, permanent, 8, now)
            .expect("close everything");
        assert_eq!(
            state.state_for(client(), "one", now),
            Some(AccessState::Close)
        );

        // A later narrow command can reopen one device while the rest stays
        // closed.
        state
            .set(Some(client()), None, AccessState::Open, permanent, 8, now)
            .expect("open one client");
        assert_eq!(
            state.state_for(client(), "one", now),
            Some(AccessState::Open)
        );
        assert_eq!(
            state.state_for(ip("192.0.2.11"), "one", now),
            Some(AccessState::Close)
        );
    }

    #[test]
    fn set_replaces_the_same_scope_and_bounds_the_table() {
        let state = AdminAccessState::new();
        let now = Instant::now();
        assert_eq!(
            state
                .set(
                    Some(client()),
                    Some("one"),
                    AccessState::Close,
                    Duration::from_secs(60),
                    1,
                    now
                )
                .expect("first"),
            Duration::from_secs(60)
        );
        assert_eq!(
            state
                .set(
                    Some(client()),
                    Some("one"),
                    AccessState::Open,
                    Duration::from_secs(120),
                    1,
                    now
                )
                .expect("replace"),
            Duration::from_secs(120)
        );
        assert_eq!(
            state.state_for(client(), "one", now),
            Some(AccessState::Open)
        );
        assert_eq!(
            state.set(
                Some(client()),
                Some("two"),
                AccessState::Close,
                Duration::from_secs(60),
                1,
                now
            ),
            Err(OverrideError::Capacity)
        );
        assert_eq!(
            state.set(None, None, AccessState::Close, Duration::MAX, 8, now),
            Err(OverrideError::Overflow)
        );

        // An expired override does not hold a slot.
        assert_eq!(
            state
                .set(
                    Some(client()),
                    Some("two"),
                    AccessState::Close,
                    Duration::from_secs(60),
                    1,
                    now + Duration::from_secs(121)
                )
                .expect("expired entries are pruned"),
            Duration::from_secs(60)
        );
    }

    #[test]
    fn listing_is_sorted_and_reports_state() {
        let state = AdminAccessState::new();
        let now = Instant::now();
        state
            .set(
                Some(ip("192.0.2.12")),
                Some("beta"),
                AccessState::Close,
                Duration::from_secs(30),
                8,
                now,
            )
            .expect("set");
        state
            .set(
                None,
                Some("alpha"),
                AccessState::Open,
                Duration::from_secs(60),
                8,
                now,
            )
            .expect("set");
        state
            .set(
                Some(ip("192.0.2.10")),
                Some("alpha"),
                AccessState::Close,
                Duration::from_secs(60),
                8,
                now,
            )
            .expect("set");

        let listed = state.list(now + Duration::from_secs(10));
        let summary: Vec<(Option<String>, Option<IpAddr>, AccessState, u64)> = listed
            .into_iter()
            .map(|entry| {
                (
                    entry.function,
                    entry.client,
                    entry.state,
                    entry.remaining.as_secs(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (Some("alpha".to_owned()), None, AccessState::Open, 50),
                (
                    Some("alpha".to_owned()),
                    Some(ip("192.0.2.10")),
                    AccessState::Close,
                    50
                ),
                (
                    Some("beta".to_owned()),
                    Some(ip("192.0.2.12")),
                    AccessState::Close,
                    20
                ),
            ]
        );
    }

    fn preset(name: &str) -> AdminFunction {
        let preset = DEFAULT_FUNCTIONS
            .iter()
            .find(|preset| preset.name == name)
            .expect("known preset");
        AdminFunction::new(
            preset.name.to_owned(),
            preset
                .paths
                .iter()
                .map(|pattern| Regex::new(pattern).expect("preset path regex"))
                .collect(),
            preset
                .exclude
                .iter()
                .map(|pattern| Regex::new(pattern).expect("preset exclusion regex"))
                .collect(),
        )
    }

    #[test]
    fn default_presets_compile_and_have_unique_names() {
        let mut names = std::collections::BTreeSet::new();
        for preset in DEFAULT_FUNCTIONS {
            assert!(!preset.name.is_empty(), "a preset name is empty");
            assert!(
                names.insert(preset.name),
                "duplicate preset name `{}`",
                preset.name
            );
            assert!(!preset.paths.is_empty(), "`{}` has no paths", preset.name);
            for pattern in preset.paths.iter().chain(preset.exclude) {
                Regex::new(pattern).expect("preset regex");
            }
        }
    }

    #[test]
    fn default_presets_cover_common_administrative_paths() {
        for (name, path, expected) in [
            ("wordpress-admin", "/wp-admin/", true),
            ("wordpress-admin", "/blog/wp-admin/post.php", true),
            ("wordpress-admin", "/WP-ADMIN/", true),
            ("wordpress-admin", "/%77p-admin/", true),
            ("wordpress-admin", "/wp-login.php", true),
            ("wordpress-admin", "/blog/wp-login.php", true),
            ("wordpress-admin", "/xmlrpc.php", true),
            ("wordpress-admin", "/wp-admin/admin-ajax.php", false),
            ("wordpress-admin", "/blog/wp-admin/admin-ajax.php", false),
            ("wordpress-admin", "/wp-admin/admin-post.php", false),
            ("wordpress-admin", "/wp-content/themes/t/style.css", false),
            ("rails-admin", "/sidekiq/", true),
            ("rails-admin", "/blog/rails/info", true),
            ("rails-admin", "/active_admin", true),
            ("rails-admin", "/letter_opener", true),
            ("rails-admin", "/public", false),
            ("laravel-admin", "/horizon", true),
            ("laravel-admin", "/nova/", true),
            ("laravel-admin", "/login", false),
            ("generic-admin", "/admin", true),
            ("generic-admin", "/admin.php", true),
            ("generic-admin", "/administrator/", true),
            ("generic-admin", "/adm/", true),
            ("generic-admin", "/api/v1/admin", true),
            ("generic-admin", "/-/admin", true),
            ("generic-admin", "/api/v1/session", false),
            ("generic-admin", "/static/admin/css/base.css", false),
            ("phpmyadmin", "/phpmyadmin/", true),
            ("phpmyadmin", "/tools/pma", true),
            ("adminer", "/adminer.php", true),
            ("adminer", "/adminer", true),
            ("tomcat-manager", "/manager/html", true),
            ("tomcat-manager", "/host-manager/", true),
            ("java-console", "/jmx-console/", true),
            ("java-console", "/web-console", true),
            ("java-console", "/axis2-admin/login", true),
            ("solr-admin", "/solr/", true),
            ("spring-actuator", "/actuator", true),
            ("spring-actuator", "/actuator/env", true),
            ("spring-actuator", "/actuator/health", false),
            ("spring-actuator", "/actuator/health/liveness", false),
            ("spring-actuator", "/actuator/info", false),
            ("nextcloud-admin", "/settings/admin", true),
            (
                "nextcloud-admin",
                "/index.php/settings/admin/overview",
                true,
            ),
            ("nextcloud-admin", "/settings/user", false),
            ("ghost-admin", "/ghost/", true),
            ("typo3-admin", "/typo3/", true),
        ] {
            assert_eq!(
                preset(name).matches(&path_forms(path)),
                expected,
                "{name} {path}"
            );
        }
    }

    #[test]
    fn an_encoded_excluded_path_cannot_hide_an_administrative_form() {
        let wordpress = preset("wordpress-admin");
        // The raw form is not the literal admin-ajax path, so it must not be
        // excluded; the normalized form reaches an admin page.
        assert!(wordpress.matches(&path_forms("/wp-admin/admin-ajax.php%2f..%2fpost.php")));
        // The canonical public form is the only one that is excluded.
        assert!(!wordpress.matches(&path_forms("/wp-admin/admin-ajax.php")));
    }

    #[test]
    fn decoy_locks_respect_owner_precedence_and_isolate_manual_capacity() {
        let policy = policy();
        let state = AdminAccessState::new();
        let now = Instant::now();
        let owner = ip("198.51.100.5");
        let attacker = ip("203.0.113.9");
        let bystander = ip("203.0.113.10");
        let wp = path_forms("/wp-admin");

        // Case A: default open + source decoy lock denies only the engaged source.
        assert!(state.set_decoy_lock(Some(attacker), Duration::from_secs(600), now));
        assert!(!state.set_decoy_lock(Some(attacker), Duration::from_secs(900), now));
        assert_eq!(
            policy.decide_with_decoy(
                &state,
                attacker,
                Some(DecoyLockCheck::Source(attacker)),
                &wp,
                now
            ),
            Decision::DeniedByDecoy("wordpress-admin")
        );
        assert_eq!(
            policy.decide_with_decoy(
                &state,
                bystander,
                Some(DecoyLockCheck::Source(bystander)),
                &wp,
                now
            ),
            Decision::Allowed("wordpress-admin")
        );
        // Case B: decoy_lock = None (allowlist / disabled / detection mode) ignores decoy locks.
        assert_eq!(
            policy.decide_with_decoy(&state, attacker, None, &wp, now),
            Decision::Allowed("wordpress-admin")
        );

        // Case C: explicit manual --client open BEFORE a global decoy lock survives.
        state
            .set(
                Some(owner),
                None,
                AccessState::Open,
                Duration::from_secs(600),
                2,
                now,
            )
            .expect("owner open");
        assert!(state.set_decoy_lock(None, Duration::from_secs(600), now));
        assert_eq!(
            policy.decide_with_decoy(&state, owner, Some(DecoyLockCheck::Global), &wp, now),
            Decision::Allowed("wordpress-admin")
        );
        assert_eq!(
            policy.decide_with_decoy(&state, bystander, Some(DecoyLockCheck::Global), &wp, now),
            Decision::DeniedByDecoy("wordpress-admin")
        );
        // Switching scope to Source ignores the stale global lock immediately.
        assert_eq!(
            policy.decide_with_decoy(
                &state,
                bystander,
                Some(DecoyLockCheck::Source(bystander)),
                &wp,
                now
            ),
            Decision::Allowed("wordpress-admin")
        );

        // Case K: explicit manual broad close STILL overrides earlier manual --client open.
        state
            .set(
                None,
                None,
                AccessState::Close,
                Duration::from_secs(60),
                2,
                now,
            )
            .expect("manual broad close");
        assert_eq!(
            policy.decide_with_decoy(&state, owner, Some(DecoyLockCheck::Global), &wp, now),
            Decision::Denied("wordpress-admin")
        );

        // Case E: explicit manual broad open lifts active global decoy lock.
        state
            .set(
                None,
                None,
                AccessState::Open,
                Duration::from_secs(60),
                2,
                now,
            )
            .expect("manual broad open");
        assert_eq!(
            policy.decide_with_decoy(&state, bystander, Some(DecoyLockCheck::Global), &wp, now),
            Decision::Allowed("wordpress-admin")
        );
        // And a fresh global lock fired AFTER the broad open closes non-allowlisted clients again.
        assert!(state.set_decoy_lock(None, Duration::from_secs(600), now));
        assert_eq!(
            policy.decide_with_decoy(&state, bystander, Some(DecoyLockCheck::Global), &wp, now),
            Decision::DeniedByDecoy("wordpress-admin")
        );

        // Case D: explicit manual --client open AFTER a global decoy lock reopens only that client.
        state
            .set(
                Some(bystander),
                None,
                AccessState::Open,
                Duration::from_secs(60),
                4,
                now,
            )
            .expect("reopen bystander");
        assert_eq!(
            policy.decide_with_decoy(&state, bystander, Some(DecoyLockCheck::Global), &wp, now),
            Decision::Allowed("wordpress-admin")
        );

        // Case H: filling > MAX_DECOY_ADMIN_LOCKS source locks stays bounded and
        // consumes zero manual override slots.
        let fresh = AdminAccessState::new();
        for index in 0..(MAX_DECOY_ADMIN_LOCKS + 32) {
            let addr = IpAddr::V4(std::net::Ipv4Addr::new(
                198,
                18,
                (index / 256) as u8,
                (index % 256) as u8,
            ));
            fresh.set_decoy_lock(Some(addr), Duration::from_secs(60 + index as u64), now);
        }
        let listed = fresh.list_decoy_locks(now);
        assert_eq!(listed.len(), MAX_DECOY_ADMIN_LOCKS);
        // Manual override table with max_overrides=1 still has full capacity.
        fresh
            .set(
                Some(owner),
                None,
                AccessState::Open,
                Duration::from_secs(60),
                1,
                now,
            )
            .expect("decoy locks never exhaust manual override capacity");

        // Expiry clears decoy locks cleanly.
        assert!(
            fresh
                .list_decoy_locks(now + Duration::from_secs(MAX_DECOY_ADMIN_LOCKS as u64 + 120))
                .is_empty()
        );
    }

    #[test]
    fn wp_login_and_xmlrpc_match_trailing_slash_and_path_info() {
        let cfg = crate::config::parse("listen: 127.0.0.1:0\nupstream: http://127.0.0.1:1\n")
            .expect("default config");
        let policy = &cfg.admin_access;
        for path in [
            "/wp-login.php",
            "/wp-login.php/",
            "/wp-login.php/x",
            "/blog/wp-login.php/extra",
            "/xmlrpc.php",
            "/xmlrpc.php/",
            "/xmlrpc.php/x",
        ] {
            let forms = path_forms(path);
            assert_eq!(
                policy.matched_function(&forms),
                Some("wordpress-admin"),
                "expected wordpress-admin gate for {path}"
            );
        }
    }

    #[test]
    fn broad_open_does_not_shadow_unexpired_per_client_open_and_ipv6_decoy_key_clears_lock() {
        let policy = policy();
        let state = AdminAccessState::new();
        let now = Instant::now();
        let owner = ip("198.51.100.7");
        let wp = path_forms("/wp-admin");

        state
            .set(
                Some(owner),
                None,
                AccessState::Open,
                Duration::from_secs(3600),
                8,
                now,
            )
            .expect("client open");
        state
            .set(
                None,
                None,
                AccessState::Open,
                Duration::from_secs(600),
                8,
                now,
            )
            .expect("broad open");
        assert!(policy.has_client_open_override(&state, owner, &wp, now));
        assert!(state.set_decoy_lock(None, Duration::from_secs(1800), now));
        assert_eq!(
            policy.decide_with_decoy(&state, owner, Some(DecoyLockCheck::Global), &wp, now),
            Decision::Allowed("wordpress-admin")
        );

        state
            .set(
                None,
                None,
                AccessState::Close,
                Duration::from_secs(600),
                8,
                now,
            )
            .expect("broad close");
        assert!(!policy.has_client_open_override(&state, owner, &wp, now));
        assert_eq!(
            policy.decide_with_decoy(&state, owner, Some(DecoyLockCheck::Global), &wp, now),
            Decision::Denied("wordpress-admin")
        );

        let v6_state = AdminAccessState::new();
        let v6_client = ip("2001:db8:1:2::1234");
        let v6_prefix = ip("2001:db8:1:2::");
        assert!(v6_state.set_decoy_lock(Some(v6_prefix), Duration::from_secs(1800), now));
        assert_eq!(
            policy.decide_with_decoy(
                &v6_state,
                v6_client,
                Some(DecoyLockCheck::Source(v6_prefix)),
                &wp,
                now
            ),
            Decision::DeniedByDecoy("wordpress-admin")
        );
        v6_state
            .set_with_decoy_key(
                Some(v6_client),
                Some(v6_prefix),
                None,
                AccessState::Open,
                Duration::from_secs(60),
                8,
                now,
            )
            .expect("ipv6 client open");
        let after_override = now + Duration::from_secs(120);
        assert_eq!(
            policy.decide_with_decoy(
                &v6_state,
                v6_client,
                Some(DecoyLockCheck::Source(v6_prefix)),
                &wp,
                after_override
            ),
            Decision::Allowed("wordpress-admin")
        );
    }

    #[test]
    fn spa_and_meta_framework_admin_presets_match_expected_routes() {
        let find = |name: &str| {
            let preset = DEFAULT_FUNCTIONS
                .iter()
                .find(|p| p.name == name)
                .unwrap_or_else(|| panic!("missing preset {name}"));
            AdminFunction::new(
                preset.name.to_owned(),
                preset
                    .paths
                    .iter()
                    .map(|p| Regex::new(p).expect("valid preset regex"))
                    .collect(),
                preset
                    .exclude
                    .iter()
                    .map(|p| Regex::new(p).expect("valid exclude regex"))
                    .collect(),
            )
        };
        let generic = find("generic-admin");
        for path in [
            "/rest/admin/application-configuration",
            "/rest/v2/admin/users",
            "/_next/data/abc123/admin.json",
            "/_next/data/abc123/admin/settings.json",
            "/admin/__data.json",
            "/admin/_payload.json",
        ] {
            assert!(
                generic.matches(&path_forms(path)),
                "generic-admin must gate {path}"
            );
        }
        assert!(!generic.matches(&path_forms("/_next/data/abc123/products.json")));

        let nodejs = find("nodejs-admin");
        assert!(nodejs.matches(&path_forms("/queues")));
        assert!(nodejs.matches(&path_forms("/admin/queues/api/jobs")));
        assert!(nodejs.matches(&path_forms("/graphiql")));
        assert!(!nodejs.matches(&path_forms("/api/queues")));

        let cms = find("headless-cms-admin");
        for path in [
            "/content-manager/collection",
            "/studio/desk",
            "/console",
            "/_/",
        ] {
            assert!(
                cms.matches(&path_forms(path)),
                "headless-cms-admin must gate {path}"
            );
        }
        assert!(!cms.matches(&path_forms("/_next/static/app.js")));
    }

    #[test]
    fn operator_open_override_requires_per_client_open_and_honors_close_and_expiry() {
        let policy = AdminAccess {
            enabled: true,
            default: AccessState::Open,
            default_ttl: DEFAULT_TTL,
            max_ttl: MAX_TTL,
            max_overrides: 8,
            functions: vec![AdminFunction::new(
                "generic-admin".to_owned(),
                vec![Regex::new(r"(?i)^/admin(?:/|$)").unwrap()],
                Vec::new(),
            )],
        };
        let state = AdminAccessState::new();
        let now = Instant::now();
        let op: IpAddr = "198.51.100.5".parse().unwrap();
        let other: IpAddr = "203.0.113.9".parse().unwrap();
        let admin_path = path_forms("/admin/users");
        let api_path = path_forms("/api/Users");

        // `default: open` alone and broad non-client `open` never qualify.
        assert!(!policy.has_operator_open_override(&state, op, &admin_path, now));
        assert!(!policy.has_operator_open_override(&state, op, &api_path, now));
        state
            .set(
                None,
                None,
                AccessState::Open,
                Duration::from_secs(60),
                8,
                now,
            )
            .expect("broad open");
        assert!(!policy.has_operator_open_override(&state, op, &admin_path, now));
        assert!(!policy.has_operator_open_override(&state, op, &api_path, now));

        // Explicit per-client `--client <ip>` open exempts both admin and SPA API paths for `op` only.
        state
            .set(
                Some(op),
                None,
                AccessState::Open,
                Duration::from_secs(60),
                8,
                now,
            )
            .expect("client open");
        assert!(policy.has_operator_open_override(&state, op, &admin_path, now));
        assert!(policy.has_operator_open_override(&state, op, &api_path, now));
        assert!(!policy.has_operator_open_override(&state, other, &api_path, now));

        // Expires automatically after TTL.
        let expired = now + Duration::from_secs(61);
        assert!(!policy.has_operator_open_override(&state, op, &api_path, expired));

        // Superseded immediately by a newer `close`.
        state
            .set(
                Some(op),
                None,
                AccessState::Close,
                Duration::from_secs(60),
                8,
                now + Duration::from_secs(1),
            )
            .expect("client close");
        assert!(!policy.has_operator_open_override(
            &state,
            op,
            &admin_path,
            now + Duration::from_secs(2)
        ));
        assert!(!policy.has_operator_open_override(
            &state,
            op,
            &api_path,
            now + Duration::from_secs(2)
        ));
    }
}
