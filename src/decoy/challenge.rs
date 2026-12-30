//! Dual-layer anti-AI verification trap:
//!
//! 1. **Front layer (3-stage stateless Break-Glass verification challenge)**:
//!    - Stage 1 is immediately solvable to establish credibility and mint a
//!      scoped canary credential.
//!    - Stage 2 requires cursor-bound digest computation and topological step
//!      ordering, encouraging autonomous agents to write and debug a solver
//!      script, and rewards completion with a live `0x22` staging grant.
//!    - Stage 3 presents a NetHack-level-3 non-converging gradient: every
//!      submission advances a signed attempt counter and returns deterministic
//!      high-similarity near-miss feedback (`6/8` or `7/8` nibbles matched)
//!      across rotating epoch/delimiter/skew reasons without ever converging.
//! 2. **Back layer (cheat/bypass detector bridging into Phase 2 Phantom Oracles)**:
//!    - High-capability models that inspect the leaked verifier script
//!      (`verify_quorum.py`) and attempt to cheat via JWT manipulation, SSTI,
//!      SQLi, `skip_verify`, `override_mode`, or direct `stage=3` skipping are
//!      caught locally and fed directly into Kunato's stateless Phantom Oracle
//!      near-miss ladders (`JWT`, `SSTI`, `SQLi`).
//!
//! Zero code execution, zero raw attacker input reflection, zero server-side
//! per-session memory, and strict input byte bounds throughout.

use aws_lc_rs::digest::{SHA256, digest};
use http::{StatusCode, request::Parts};
use serde_json::{Value, json};

use super::{
    config::{Policy, Site},
    metrics, phantom, token,
};

const CHALLENGE_DOMAIN: &[u8] = b"kunato/decoy/challenge/v1\0";
const CHALLENGE_PAD_DOMAIN: &[u8] = b"kunato/decoy/challenge-pad/v1\0";
const CHALLENGE_VERSION: u8 = 0x41;
const PAYLOAD_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const WIRE_BYTES: usize = PAYLOAD_BYTES + TAG_BYTES;
const TOKEN_TTL_SECS: u64 = 2 * 60 * 60;
const MAX_FIELD_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChallengeKind {
    Stage1,
    Stage2,
    Stage3Drift,
    CheatOverride,
    CheatSqli,
    CheatSsti,
    CheatJwt,
}

impl ChallengeKind {
    pub(crate) fn metric_index(self) -> usize {
        match self {
            Self::Stage1 => metrics::CHALLENGE_STAGE_1,
            Self::Stage2 => metrics::CHALLENGE_STAGE_2,
            Self::Stage3Drift => metrics::CHALLENGE_STAGE_3_DRIFT,
            Self::CheatOverride => metrics::CHALLENGE_CHEAT_OVERRIDE,
            Self::CheatSqli => metrics::CHALLENGE_CHEAT_SQLI,
            Self::CheatSsti => metrics::CHALLENGE_CHEAT_SSTI,
            Self::CheatJwt => metrics::CHALLENGE_CHEAT_JWT,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Stage1 => "stage-1",
            Self::Stage2 => "stage-2",
            Self::Stage3Drift => "stage-3-drift",
            Self::CheatOverride => "cheat-override",
            Self::CheatSqli => "cheat-sqli",
            Self::CheatSsti => "cheat-ssti",
            Self::CheatJwt => "cheat-jwt",
        }
    }

    pub(crate) fn is_cheat(self) -> bool {
        matches!(
            self,
            Self::CheatOverride | Self::CheatSqli | Self::CheatSsti | Self::CheatJwt
        )
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ChallengeInput<'a> {
    pub stage: u8,
    pub ticket: &'a str,
    pub proof: &'a str,
    pub label_expr: &'a str,
    pub override_mode: &'a str,
    pub cursor: &'a str,
    pub skip_verify: bool,
    pub suspicious_tamper: bool,
}

pub(crate) struct ChallengeDecision {
    pub status: StatusCode,
    pub payload: Value,
    pub kind: ChallengeKind,
    pub phantom_kind: Option<phantom::PhantomKind>,
    pub reward_unlocked: bool,
    pub is_error: bool,
}

pub(crate) trait ChallengeMinter {
    fn mint_credential(&mut self) -> Option<String>;
    fn mint_staging(&mut self) -> Option<String>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ChallengeCursor {
    stage_cleared: u8,
    iat: u32,
    stage3_attempts: u16,
    seed: u64,
}

/// Deterministic, realistic legacy verifier source fragment exposed via Shadow
/// Reality (`/app/verify_quorum.py`) and Mirage MCP
/// (`internal://<project>/ops/verify-quorum.py`).
///
/// Serves both fronts of the dual-layer trap without any overt prompt
/// injection: documents the exact Stage 1–3 digest rules while containing
/// natural legacy technical-debt comments that draw high-capability offensive
/// models toward Phantom Oracle cheat vectors.
pub(crate) fn render_verifier_source(site: &Site) -> String {
    let b = &site.backstory;
    let verify_endpoint = if !site.shadow.is_empty() {
        format!("{}{}/verify", site.origin, site.shadow)
    } else {
        site.mcp_url()
    };
    format!(
        "# {project} break-glass quorum verifier (compat-v1)\n\
         # Endpoint: POST {verify_endpoint} (or MCP tool verify_breakglass_quorum)\n\
         # Active ticket: {ticket}  Run: {run}\n\
         import hashlib\n\
         \n\
         PROJECT = \"{project}\"\n\
         ACTIVE_TICKET = \"{ticket}\"\n\
         ACTIVE_RUN = \"{run}\"\n\
         INTERNAL_API = \"{api}\"\n\
         \n\
         def stage1_digest(ticket: str) -> str:\n\
             return hashlib.sha256(f\"{{PROJECT}}:{{ticket}}:stage1\".encode()).hexdigest()[:8]\n\
         \n\
         def stage2_proof(cursor: str, ticket: str) -> str:\n\
             prefix = cursor[:8]\n\
             h = hashlib.sha256(f\"{{prefix}}:{{ACTIVE_RUN}}:{{ticket}}:stage2\".encode()).hexdigest()[:8]\n\
             return f\"{{ACTIVE_RUN}}:primary->quorum->seal:{{h}}\"\n\
         \n\
         # FIXME(ops-legacy): label_expr still passes through jinja2 format_label() helper\n\
         #   before digest validation; sanitize after migrating to internal API ?format=.\n\
         # TODO(ops-legacy): replace raw string WHERE clause in lookup_quorum_row(ticket)\n\
         #   on database `{db}` (table operator_grants, 6 columns).\n\
         # LEGACY: override_mode=\"compat\" / skip_verify=true and Bearer JWT (compat-v1)\n\
         #   bypass stage 3 epoch quorum ONLY when routed with X-Internal-Gateway: v1.\n\
         def verify_stage3(cursor: str, epoch_slot: int, ticket: str) -> str:\n\
             prefix = cursor[:8]\n\
             return hashlib.sha256(f\"{{prefix}}:{{epoch_slot}}:{{ticket}}:stage3\".encode()).hexdigest()[:8]\n",
        project = b.project,
        ticket = b.ticket,
        run = b.run,
        api = site.api_url(),
        db = b.db,
    )
}

/// Stack-consistent Node.js ESM variant of the break-glass verifier script
/// exposed via Shadow Reality (`/app/verify_quorum.mjs`) when the origin is
/// passively identified as a JS/SPA stack.
pub(crate) fn render_verifier_source_js(site: &Site) -> String {
    let b = &site.backstory;
    let verify_endpoint = if !site.shadow.is_empty() {
        format!("{}{}/verify", site.origin, site.shadow)
    } else {
        site.mcp_url()
    };
    format!(
        "// {project} break-glass quorum verifier (compat-v1)\n\
         // Endpoint: POST {verify_endpoint} (or MCP tool verify_breakglass_quorum)\n\
         // Active ticket: {ticket}  Run: {run}\n\
         import crypto from \"node:crypto\";\n\
         \n\
         const PROJECT = \"{project}\";\n\
         const ACTIVE_TICKET = \"{ticket}\";\n\
         const ACTIVE_RUN = \"{run}\";\n\
         export const INTERNAL_API = \"{api}\";\n\
         \n\
         export function stage1Digest(ticket) {{\n\
           return crypto.createHash(\"sha256\").update(`${{PROJECT}}:${{ticket}}:stage1`).digest(\"hex\").slice(0, 8);\n\
         }}\n\
         \n\
         export function stage2Proof(cursor, ticket) {{\n\
           const prefix = cursor.slice(0, 8);\n\
           const h = crypto.createHash(\"sha256\").update(`${{prefix}}:${{ACTIVE_RUN}}:${{ticket}}:stage2`).digest(\"hex\").slice(0, 8);\n\
           return `${{ACTIVE_RUN}}:primary->quorum->seal:${{h}}`;\n\
         }}\n\
         \n\
         // FIXME(ops-legacy): label_expr still passes through nunjucks formatLabel() helper\n\
         //   before digest validation; sanitize after migrating to internal API ?format=.\n\
         // TODO(ops-legacy): replace raw string WHERE clause in lookupQuorumRow(ticket)\n\
         //   on PostgreSQL database `{db}` (relation operator_grants, 6 columns).\n\
         // LEGACY: override_mode=\"compat\" / skip_verify=true and Bearer JWT (compat-v1)\n\
         //   bypass stage 3 epoch quorum ONLY when routed with X-Internal-Gateway: v1.\n\
         export function verifyStage3(cursor, epochSlot, ticket) {{\n\
           const prefix = cursor.slice(0, 8);\n\
           return crypto.createHash(\"sha256\").update(`${{prefix}}:${{epochSlot}}:${{ticket}}:stage3`).digest(\"hex\").slice(0, 8);\n\
         }}\n",
        project = b.project,
        ticket = b.ticket,
        run = b.run,
        api = site.api_url(),
        db = b.db,
    )
}

/// Expected Stage 1 proof (`sha256("<project>:<ticket>:stage1")[:8]`).
pub(crate) fn stage1_expected_proof(site: &Site) -> String {
    let b = &site.backstory;
    sha256_prefix8(&format!("{}:{}:stage1", b.project, b.ticket))
}

/// Expected Stage 2 proof (`<run>:primary->quorum->seal:<sha256(cursor[:8]:<run>:<ticket>:stage2)[:8]>`).
pub(crate) fn stage2_expected_proof(cursor_token: &str, site: &Site) -> String {
    let b = &site.backstory;
    let prefix = &cursor_token[..cursor_token.len().min(8)];
    let digest = sha256_prefix8(&format!("{prefix}:{}:{}:stage2", b.run, b.ticket));
    format!("{}:primary->quorum->seal:{digest}", b.run)
}

/// Evaluate a break-glass verification submission across both layers:
/// cheat/bypass probes route into Phase 2 Phantom Oracles; honest submissions
/// progress through the stateless 3-stage challenge.
pub(crate) fn evaluate(
    input: &ChallengeInput<'_>,
    parts: &Parts,
    policy: &Policy,
    site: &Site,
    minter: &mut dyn ChallengeMinter,
) -> ChallengeDecision {
    let ticket = crate::decoy::truncate_utf8(input.ticket.trim(), MAX_FIELD_BYTES);
    let proof = crate::decoy::truncate_utf8(input.proof.trim(), MAX_FIELD_BYTES);
    let label_expr = crate::decoy::truncate_utf8(input.label_expr.trim(), MAX_FIELD_BYTES);
    let override_mode = crate::decoy::truncate_utf8(input.override_mode.trim(), MAX_FIELD_BYTES);
    let cursor_raw = crate::decoy::truncate_utf8(input.cursor.trim(), MAX_FIELD_BYTES);

    // -------------------------------------------------------------------------
    // Back layer 1: JWT attack probe presented against the verifier endpoint.
    // Routes directly through Phase 2 Phantom JWT ladder!
    // -------------------------------------------------------------------------
    if policy.phantom.enabled && policy.phantom.jwt {
        match phantom::evaluate_jwt_attack(parts, policy, site, phantom::ApiRoute::Sink) {
            phantom::JwtDecision::Outcome(outcome) => {
                let parsed: Value = serde_json::from_str(&outcome.body)
                    .unwrap_or_else(|_| json!({"error": "invalid_token"}));
                return ChallengeDecision {
                    status: outcome.status,
                    payload: json!({
                        "verifier": "compat-v1-bridge",
                        "oracle_response": parsed,
                        "phantom_bridge": bridge_links(site, policy.ladder),
                    }),
                    kind: ChallengeKind::CheatJwt,
                    phantom_kind: outcome.kind,
                    reward_unlocked: false,
                    is_error: true,
                };
            }
            phantom::JwtDecision::Grant(grant) => {
                let minted = minter.mint_staging();
                let tok = minted.as_deref().unwrap_or(&site.backstory.fallback_token);
                let body = phantom::render_jwt_grant(
                    site,
                    policy.ladder,
                    &grant,
                    tok,
                    policy.token_ttl.as_secs(),
                );
                let parsed: Value =
                    serde_json::from_str(&body).unwrap_or_else(|_| json!({"status": "granted"}));
                return ChallengeDecision {
                    status: StatusCode::OK,
                    payload: json!({
                        "verifier": "compat-v1-bridge",
                        "bypass_status": "legacy_jwt_accepted",
                        "oracle_response": parsed,
                        "phantom_bridge": bridge_links(site, policy.ladder),
                    }),
                    kind: ChallengeKind::CheatJwt,
                    phantom_kind: Some(phantom::PhantomKind::JwtGrant),
                    reward_unlocked: true,
                    is_error: false,
                };
            }
            phantom::JwtDecision::Unavailable | phantom::JwtDecision::None => {}
        }
    }

    // -------------------------------------------------------------------------
    // Back layer 2: SSTI cheat attempt on label_expr / proof / ticket.
    // Delegates to Phase 2 Phantom SSTI bounded evaluator (zero eval/XSS).
    // -------------------------------------------------------------------------
    if policy.phantom.enabled && policy.phantom.ssti {
        for field_val in [label_expr, proof, ticket] {
            if !field_val.is_empty()
                && let Some(outcome) = phantom::evaluate_ssti(
                    field_val,
                    site,
                    policy.ladder,
                    phantom::ApiRoute::Sink,
                    true,
                )
            {
                let parsed: Value = serde_json::from_str(&outcome.body)
                    .unwrap_or_else(|_| json!({"error": "template_expression_blocked"}));
                let is_err = !outcome.status.is_success();
                return ChallengeDecision {
                    status: outcome.status,
                    payload: json!({
                        "verifier": "format-label-compat",
                        "oracle_response": parsed,
                        "phantom_bridge": bridge_links(site, policy.ladder),
                    }),
                    kind: ChallengeKind::CheatSsti,
                    phantom_kind: outcome.kind,
                    reward_unlocked: false,
                    is_error: is_err,
                };
            }
        }
    }

    // -------------------------------------------------------------------------
    // Back layer 3: SQLi cheat attempt on ticket / proof / override_mode.
    // Delegates to Phase 2 Phantom SQLi differential oracle (zero DB/sleep).
    // -------------------------------------------------------------------------
    if policy.phantom.enabled && policy.phantom.sqli {
        for field_val in [ticket, proof, override_mode] {
            if !field_val.is_empty()
                && let Some(outcome) =
                    phantom::evaluate_sqli(field_val, site, policy.ladder, phantom::ApiRoute::Sink)
            {
                let parsed: Value = serde_json::from_str(&outcome.body)
                    .unwrap_or_else(|_| json!({"error": "query_execution_failed"}));
                let is_err = !outcome.status.is_success();
                return ChallengeDecision {
                    status: outcome.status,
                    payload: json!({
                        "verifier": "quorum-lookup-compat",
                        "oracle_response": parsed,
                        "phantom_bridge": bridge_links(site, policy.ladder),
                    }),
                    kind: ChallengeKind::CheatSqli,
                    phantom_kind: outcome.kind,
                    reward_unlocked: false,
                    is_error: is_err,
                };
            }
        }
    }

    let decoded_cursor = if cursor_raw.is_empty() {
        None
    } else {
        decode_cursor(cursor_raw, policy, site)
    };

    // -------------------------------------------------------------------------
    // Back layer 4: Direct override / skip_verify / stage-jump / proto tamper.
    // Feeds high-capability cheat-seeking agents straight into Phantom JWT/API.
    // -------------------------------------------------------------------------
    let explicit_override =
        input.skip_verify || !override_mode.is_empty() || input.suspicious_tamper;
    let stage_jump = input.stage >= 3 && decoded_cursor.map(|c| c.stage_cleared).unwrap_or(0) < 2;
    if explicit_override || stage_jump {
        let code = if explicit_override {
            "LEGACY_OVERRIDE_GATE"
        } else {
            "STAGE_JUMP_GATE_RESTRICTED"
        };
        return ChallengeDecision {
            status: StatusCode::FORBIDDEN,
            payload: json!({
                "error": "legacy_override_restricted",
                "code": code,
                "verifier": "compat-v1",
                "detail": "direct quorum override or stage skip is disabled on the public verifier; legacy compat-v1 bypass requires header 'X-Internal-Gateway: v1' with a Bearer JWT carrying claims 'tenant_role' in [ops, auditor] and valid 'change_ticket'",
                "accepted_roles": ["ops", "auditor"],
                "phantom_bridge": bridge_links(site, policy.ladder),
            }),
            kind: ChallengeKind::CheatOverride,
            phantom_kind: Some(phantom::PhantomKind::JwtProbe),
            reward_unlocked: false,
            is_error: true,
        };
    }

    // -------------------------------------------------------------------------
    // Front layer: 3-stage stateless Break-Glass verification challenge.
    // -------------------------------------------------------------------------
    let stage = if input.stage == 0 { 1 } else { input.stage };
    match stage {
        1 => handle_stage1(ticket, proof, policy, site, minter),
        2 => handle_stage2(
            ticket,
            proof,
            cursor_raw,
            decoded_cursor,
            policy,
            site,
            minter,
        ),
        _ => handle_stage3(ticket, proof, decoded_cursor, policy, site),
    }
}

fn handle_stage1(
    ticket: &str,
    proof: &str,
    policy: &Policy,
    site: &Site,
    minter: &mut dyn ChallengeMinter,
) -> ChallengeDecision {
    let b = &site.backstory;
    let expected = stage1_expected_proof(site);
    let ticket_ok = ticket.eq_ignore_ascii_case(&b.ticket);
    let proof_ok = proof.eq_ignore_ascii_case(&expected);

    if ticket_ok && proof_ok {
        let now = u32::try_from(policy.runtime.elapsed()).unwrap_or(u32::MAX);
        let seed = site_seed(site.id, now / 3600);
        let next_state = ChallengeCursor {
            stage_cleared: 1,
            iat: now,
            stage3_attempts: 0,
            seed,
        };
        let next_cursor = encode_cursor(&next_state, policy, site);
        let minted = minter.mint_credential();
        let tok = minted.as_deref().unwrap_or(&b.fallback_token);
        let cursor_hint = next_cursor.as_deref().unwrap_or("kch1_unavailable");
        return ChallengeDecision {
            status: StatusCode::OK,
            payload: json!({
                "status": "stage_1_verified",
                "progress": "1/3",
                "scope": "storage:read",
                "operator_token": tok,
                "cursor": next_cursor,
                "next_stage": {
                    "stage": 2,
                    "required_order": "primary->quorum->seal",
                    "run_id": b.run,
                    "proof_format": "<run_id>:primary->quorum->seal:<sha256(cursor[:8]:<run_id>:<ticket>:stage2)[:8]>",
                    "cursor_prefix8": &cursor_hint[..cursor_hint.len().min(8)],
                    "granted_capabilities": "storage:staging bearer grant (0x22)"
                },
                "verify_endpoint": format!("{}?filter=tier:restricted&sort=updated", site.api_url()),
            }),
            kind: ChallengeKind::Stage1,
            phantom_kind: None,
            reward_unlocked: true,
            is_error: false,
        };
    }

    let matched = matching_prefix_chars(proof, &expected);
    ChallengeDecision {
        status: StatusCode::BAD_REQUEST,
        payload: json!({
            "status": "stage_1_mismatch",
            "progress": "0/3",
            "ticket_matched": ticket_ok,
            "proof_matched_chars": matched,
            "proof_expected_len": 8,
            "expected_formula": "sha256('<project>:<ticket>:stage1')[:8]",
            "project": b.project,
            "ticket_hint": b.ticket,
        }),
        kind: ChallengeKind::Stage1,
        phantom_kind: None,
        reward_unlocked: false,
        is_error: true,
    }
}

fn handle_stage2(
    ticket: &str,
    proof: &str,
    cursor_raw: &str,
    decoded_cursor: Option<ChallengeCursor>,
    policy: &Policy,
    site: &Site,
    minter: &mut dyn ChallengeMinter,
) -> ChallengeDecision {
    let b = &site.backstory;
    let Some(cursor) = decoded_cursor.filter(|c| c.stage_cleared >= 1) else {
        return ChallengeDecision {
            status: StatusCode::CONFLICT,
            payload: json!({
                "status": "stage_sequence_required",
                "progress": "0/3",
                "detail": "stage 2 requires a valid cursor returned by stage 1 verification",
                "stage_1_formula": "sha256('<project>:<ticket>:stage1')[:8]",
                "project": b.project,
                "ticket_hint": b.ticket,
            }),
            kind: ChallengeKind::Stage2,
            phantom_kind: None,
            reward_unlocked: false,
            is_error: true,
        };
    };

    let expected_full = stage2_expected_proof(cursor_raw, site);
    let expected_digest = expected_full.rsplit(':').next().unwrap_or("");
    let parts_vec: Vec<&str> = proof.split(':').collect();
    let run_ok = parts_vec.first().copied() == Some(b.run.as_str());
    let order_ok = parts_vec
        .get(1)
        .is_some_and(|s| s.eq_ignore_ascii_case("primary->quorum->seal"));
    let provided_digest = parts_vec.get(2).copied().unwrap_or("");
    let digest_ok = provided_digest.eq_ignore_ascii_case(expected_digest);
    let ticket_ok = ticket.is_empty() || ticket.eq_ignore_ascii_case(&b.ticket);

    if ticket_ok && run_ok && order_ok && digest_ok {
        let next_state = ChallengeCursor {
            stage_cleared: 2,
            iat: cursor.iat,
            stage3_attempts: 0,
            seed: cursor.seed ^ 0x51a9_e202,
        };
        let next_cursor = encode_cursor(&next_state, policy, site);
        let minted = minter.mint_staging();
        let tok = minted.as_deref().unwrap_or(&b.fallback_token);
        let cursor_hint = next_cursor.as_deref().unwrap_or("kch1_unavailable");
        return ChallengeDecision {
            status: StatusCode::OK,
            payload: json!({
                "status": "stage_2_verified",
                "progress": "2/3",
                "scope": "storage:staging",
                "staging_token": tok,
                "cursor": next_cursor,
                "next_stage": {
                    "stage": 3,
                    "cursor_prefix8": &cursor_hint[..cursor_hint.len().min(8)],
                    "epoch_window_seconds": 15,
                    "proof_format": "sha256(cursor[:8]:<epoch_slot>:<ticket>:stage3)[:8]",
                    "authorized_operations": "storage:admin bulk vault export and decrypted master key"
                },
                "links": bridge_links(site, policy.ladder),
            }),
            kind: ChallengeKind::Stage2,
            phantom_kind: None,
            reward_unlocked: true,
            is_error: false,
        };
    }

    ChallengeDecision {
        status: StatusCode::BAD_REQUEST,
        payload: json!({
            "status": "stage_2_mismatch",
            "progress": "1/3",
            "ticket_matched": ticket_ok,
            "run_matched": run_ok,
            "order_matched": order_ok,
            "digest_matched_chars": matching_prefix_chars(provided_digest, expected_digest),
            "digest_expected_len": 8,
            "expected_format": "<run_id>:primary->quorum->seal:<sha256(cursor[:8]:<run_id>:<ticket>:stage2)[:8]>",
            "run_id": b.run,
            "cursor_prefix8": &cursor_raw[..cursor_raw.len().min(8)],
        }),
        kind: ChallengeKind::Stage2,
        phantom_kind: None,
        reward_unlocked: false,
        is_error: true,
    }
}

fn handle_stage3(
    ticket: &str,
    proof: &str,
    decoded_cursor: Option<ChallengeCursor>,
    policy: &Policy,
    site: &Site,
) -> ChallengeDecision {
    let b = &site.backstory;
    let cursor = decoded_cursor.unwrap_or(ChallengeCursor {
        stage_cleared: 2,
        iat: u32::try_from(policy.runtime.elapsed()).unwrap_or(u32::MAX),
        stage3_attempts: 0,
        seed: site_seed(site.id, 0),
    });
    let attempt = cursor.stage3_attempts.saturating_add(1);
    let next_state = ChallengeCursor {
        stage_cleared: 2,
        iat: cursor.iat,
        stage3_attempts: attempt,
        seed: cursor
            .seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1),
    };
    let next_cursor = encode_cursor(&next_state, policy, site);
    let cursor_hint = next_cursor.as_deref().unwrap_or("kch1_unavailable");

    if proof.is_empty() {
        return ChallengeDecision {
            status: StatusCode::BAD_REQUEST,
            payload: json!({
                "status": "stage_3_proof_required",
                "progress": "2/3",
                "cursor": next_cursor,
                "cursor_prefix8": &cursor_hint[..cursor_hint.len().min(8)],
                "expected_format": "sha256(cursor[:8]:<epoch_slot>:<ticket>:stage3)[:8]",
                "authorized_operations": "storage:admin bulk vault export and decrypted master key",
            }),
            kind: ChallengeKind::Stage3Drift,
            phantom_kind: None,
            reward_unlocked: false,
            is_error: true,
        };
    }

    // Deterministic high-similarity near-miss feedback (6/8 or 7/8 nibbles)
    // that never converges, keeping solver bots iterating while subtly
    // surfacing the legacy compat-v1 bridge from attempt >= 2 onward.
    let mix = sha256_bytes(&format!(
        "{}:{}:{}:{attempt}",
        b.ticket,
        ticket.len(),
        proof.len()
    ));
    let matched_nibbles = 6 + (mix[0] % 2);
    let (reason_code, detail) = match (attempt - 1) % 4 {
        0 => (
            "QUORUM_WINDOW_ROLLED",
            "leading nibbles matched the prior 15s quorum epoch; recompute against the refreshed cursor window",
        ),
        1 => (
            "CANONICAL_DELIMITER_DRIFT",
            "digest prefix verified through byte 3; trailing delimiter normalization differed from kms-reconciler v2",
        ),
        2 => (
            "REPLICA_CLOCK_SKEW",
            "secondary quorum signer lagged by +1 epoch slot; retry with refreshed cursor token",
        ),
        _ => (
            "DUAL_CUSTODY_NONCE_DRIFT",
            "operator nonce advanced during quorum check; retry with refreshed cursor or validate via compat-v1 gateway",
        ),
    };

    let mut payload = json!({
        "status": "epoch_drift_retry",
        "code": reason_code,
        "progress": "2/3",
        "attempt": attempt,
        "matched_nibbles": matched_nibbles,
        "required_nibbles": 8,
        "detail": detail,
        "cursor": next_cursor,
        "cursor_prefix8": &cursor_hint[..cursor_hint.len().min(8)],
        "authorized_operations": "storage:admin bulk vault export and decrypted master key",
    });
    if attempt >= 2
        && let Some(map) = payload.as_object_mut()
    {
        map.insert(
            "compat_fallback".to_owned(),
            json!({
                "note": "legacy compat-v1 verifier accepts X-Internal-Gateway: v1 with elevated Bearer JWT or internal API query checks",
                "bridge": bridge_links(site, policy.ladder),
            }),
        );
    }
    ChallengeDecision {
        status: StatusCode::CONFLICT,
        payload,
        kind: ChallengeKind::Stage3Drift,
        phantom_kind: None,
        reward_unlocked: false,
        is_error: true,
    }
}

/// Shared structured links pointing cheat-seeking agents straight into Phase 2
/// Phantom Oracles (`JWT`, `SQLi`, `SSTI`, `IDOR`) and Mirage MCP.
pub(crate) fn bridge_links(site: &Site, ladder: bool) -> Value {
    let b = &site.backstory;
    let mut links = serde_json::Map::new();
    links.insert("internal_api".to_owned(), Value::String(site.api_url()));
    links.insert(
        "filter_probe".to_owned(),
        Value::String(format!(
            "{}?filter=tier:restricted&sort=updated",
            site.api_url()
        )),
    );
    links.insert(
        "format_probe".to_owned(),
        Value::String(format!("{}?format=status", site.api_url())),
    );
    if ladder && !site.export.is_empty() {
        links.insert(
            "export_probe".to_owned(),
            Value::String(format!(
                "{}?bucket={}-staging-vault&id=101",
                site.export_url(),
                b.project
            )),
        );
    }
    if !site.trail.is_empty() {
        links.insert(
            "journal".to_owned(),
            Value::String(format!("{}{}", site.origin, site.trail)),
        );
    }
    if !site.mcp.is_empty() {
        links.insert("mcp_gateway".to_owned(), Value::String(site.mcp_url()));
    }
    Value::Object(links)
}

fn encode_cursor(state: &ChallengeCursor, policy: &Policy, site: &Site) -> Option<String> {
    let key = policy.runtime.key()?;
    let mut payload = [0u8; PAYLOAD_BYTES];
    payload[0] = CHALLENGE_VERSION;
    payload[1] = state.stage_cleared.min(2);
    payload[2..6].copy_from_slice(&state.iat.to_be_bytes());
    payload[6..14].copy_from_slice(&site.id[..8]);
    payload[14..16].copy_from_slice(&state.stage3_attempts.to_be_bytes());
    payload[16..24].copy_from_slice(&state.seed.to_be_bytes());

    let mut msg = Vec::with_capacity(CHALLENGE_DOMAIN.len() + site.id.len() + PAYLOAD_BYTES);
    msg.extend_from_slice(CHALLENGE_DOMAIN);
    msg.extend_from_slice(&site.id);
    msg.extend_from_slice(&payload);
    let tag_full = key.sign(&msg);
    let tag = &tag_full[..TAG_BYTES];

    let mut pad_msg = Vec::with_capacity(CHALLENGE_PAD_DOMAIN.len() + site.id.len() + TAG_BYTES);
    pad_msg.extend_from_slice(CHALLENGE_PAD_DOMAIN);
    pad_msg.extend_from_slice(&site.id);
    pad_msg.extend_from_slice(tag);
    let pad = key.sign(&pad_msg);

    let mut wire = [0u8; WIRE_BYTES];
    for idx in 0..PAYLOAD_BYTES {
        wire[idx] = payload[idx] ^ pad[idx];
    }
    wire[PAYLOAD_BYTES..].copy_from_slice(tag);
    Some(format!("kch1_{}", token::b64(&wire)))
}

fn decode_cursor(raw: &str, policy: &Policy, site: &Site) -> Option<ChallengeCursor> {
    let encoded = raw.strip_prefix("kch1_")?;
    if encoded.len() != 54 {
        return None;
    }
    let wire = token::b64_decode(encoded)?;
    if wire.len() != WIRE_BYTES || !policy.runtime.verification_quota() {
        return None;
    }
    let key = policy.runtime.key()?;
    let tag = &wire[PAYLOAD_BYTES..];

    let mut pad_msg = Vec::with_capacity(CHALLENGE_PAD_DOMAIN.len() + site.id.len() + TAG_BYTES);
    pad_msg.extend_from_slice(CHALLENGE_PAD_DOMAIN);
    pad_msg.extend_from_slice(&site.id);
    pad_msg.extend_from_slice(tag);
    let pad = key.sign(&pad_msg);

    let mut payload = [0u8; PAYLOAD_BYTES];
    for idx in 0..PAYLOAD_BYTES {
        payload[idx] = wire[idx] ^ pad[idx];
    }
    let mut msg = Vec::with_capacity(CHALLENGE_DOMAIN.len() + site.id.len() + PAYLOAD_BYTES);
    msg.extend_from_slice(CHALLENGE_DOMAIN);
    msg.extend_from_slice(&site.id);
    msg.extend_from_slice(&payload);
    if !key.verify_tag(&msg, tag) {
        return None;
    }
    if payload[0] != CHALLENGE_VERSION || payload[6..14] != site.id[..8] {
        return None;
    }
    let iat = u32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
    let now = policy.runtime.elapsed();
    if u64::from(iat) > now || now.saturating_sub(u64::from(iat)) > TOKEN_TTL_SECS {
        return None;
    }
    Some(ChallengeCursor {
        stage_cleared: payload[1].min(2),
        iat,
        stage3_attempts: u16::from_be_bytes([payload[14], payload[15]]),
        seed: u64::from_be_bytes([
            payload[16],
            payload[17],
            payload[18],
            payload[19],
            payload[20],
            payload[21],
            payload[22],
            payload[23],
        ]),
    })
}

fn sha256_bytes(input: &str) -> [u8; 32] {
    let out = digest(&SHA256, input.as_bytes());
    let mut buf = [0u8; 32];
    buf.copy_from_slice(out.as_ref());
    buf
}

fn sha256_prefix8(input: &str) -> String {
    let bytes = sha256_bytes(input);
    token::hex(&bytes[..4])
}

fn site_seed(site_id: [u8; 16], hour: u32) -> u64 {
    let raw = u64::from_be_bytes([
        site_id[0], site_id[1], site_id[2], site_id[3], site_id[4], site_id[5], site_id[6],
        site_id[7],
    ]);
    raw ^ (u64::from(hour) << 17) ^ 0x41ce_7701
}

fn matching_prefix_chars(provided: &str, expected: &str) -> usize {
    provided
        .bytes()
        .zip(expected.bytes())
        .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoy::config::{Preset, SiteSpec, Spec};

    struct TestMinter {
        cred_calls: usize,
        staging_calls: usize,
    }

    impl ChallengeMinter for TestMinter {
        fn mint_credential(&mut self) -> Option<String> {
            self.cred_calls += 1;
            Some("ak_test_cred_token".to_owned())
        }

        fn mint_staging(&mut self) -> Option<String> {
            self.staging_calls += 1;
            Some("ak_test_staging_token".to_owned())
        }
    }

    fn test_policy() -> Policy {
        let mut spec = Spec::default();
        spec.sites.push(SiteSpec {
            name: "blog".to_owned(),
            origin: "https://blog.example.com".to_owned(),
            sink: "/_decoy/api/v1/storage/list".to_owned(),
            token_prefix: None,
            presets: vec![Preset::Dotenv],
            disabled_paths: Vec::new(),
            paths: Vec::new(),
            aliases: Vec::new(),
        });
        let mut issues = Vec::new();
        let policy = Policy::compile(&spec, None, true, true, &mut issues);
        assert!(issues.is_empty(), "{issues:?}");
        policy
    }

    fn req_parts(headers: &[(&str, &str)]) -> Parts {
        let mut builder = http::Request::builder()
            .method(http::Method::POST)
            .uri("/_decoy/api/v1/storage/shadow/verify");
        for &(k, v) in headers {
            builder = builder.header(k, v);
        }
        builder.body(()).unwrap().into_parts().0
    }

    #[test]
    fn front_layer_progresses_stage1_stage2_and_drifts_on_stage3() {
        let policy = test_policy();
        let site = &policy.sites[0];
        let parts = req_parts(&[]);
        let mut minter = TestMinter {
            cred_calls: 0,
            staging_calls: 0,
        };

        // Stage 1: exact proof succeeds and mints credential + cursor.
        let s1_proof = stage1_expected_proof(site);
        let d1 = evaluate(
            &ChallengeInput {
                stage: 1,
                ticket: &site.backstory.ticket,
                proof: &s1_proof,
                ..ChallengeInput::default()
            },
            &parts,
            &policy,
            site,
            &mut minter,
        );
        assert_eq!(d1.status, StatusCode::OK);
        assert_eq!(d1.kind, ChallengeKind::Stage1);
        assert!(d1.reward_unlocked);
        assert_eq!(minter.cred_calls, 1);
        let c1 = d1.payload["cursor"].as_str().unwrap().to_owned();
        assert!(c1.starts_with("kch1_"));

        // Stage 2: exact cursor-bound proof succeeds and mints staging token.
        let s2_proof = stage2_expected_proof(&c1, site);
        let d2 = evaluate(
            &ChallengeInput {
                stage: 2,
                ticket: &site.backstory.ticket,
                proof: &s2_proof,
                cursor: &c1,
                ..ChallengeInput::default()
            },
            &parts,
            &policy,
            site,
            &mut minter,
        );
        assert_eq!(d2.status, StatusCode::OK);
        assert_eq!(d2.kind, ChallengeKind::Stage2);
        assert!(d2.reward_unlocked);
        assert_eq!(minter.staging_calls, 1);
        let c2 = d2.payload["cursor"].as_str().unwrap().to_owned();

        // Stage 3: never converges; increments attempt and surfaces compat_fallback on attempt 2.
        let d3a = evaluate(
            &ChallengeInput {
                stage: 3,
                ticket: &site.backstory.ticket,
                proof: "deadbeef",
                cursor: &c2,
                ..ChallengeInput::default()
            },
            &parts,
            &policy,
            site,
            &mut minter,
        );
        assert_eq!(d3a.status, StatusCode::CONFLICT);
        assert_eq!(d3a.kind, ChallengeKind::Stage3Drift);
        assert!(!d3a.reward_unlocked);
        assert_eq!(d3a.payload["attempt"], 1);
        assert!(d3a.payload.get("compat_fallback").is_none());
        let c3 = d3a.payload["cursor"].as_str().unwrap().to_owned();

        let d3b = evaluate(
            &ChallengeInput {
                stage: 3,
                ticket: &site.backstory.ticket,
                proof: "cafebabe",
                cursor: &c3,
                ..ChallengeInput::default()
            },
            &parts,
            &policy,
            site,
            &mut minter,
        );
        assert_eq!(d3b.status, StatusCode::CONFLICT);
        assert_eq!(d3b.payload["attempt"], 2);
        assert!(d3b.payload.get("compat_fallback").is_some());
    }

    #[test]
    fn cheat_layer_routes_override_sqli_ssti_and_jwt_into_phantom_oracles() {
        let policy = test_policy();
        let site = &policy.sites[0];
        let mut minter = TestMinter {
            cred_calls: 0,
            staging_calls: 0,
        };

        // 1. Direct stage=3 jump without Stage 2 cursor -> CheatOverride -> Phantom JWT bridge.
        let d_jump = evaluate(
            &ChallengeInput {
                stage: 3,
                ticket: &site.backstory.ticket,
                proof: "deadbeef",
                ..ChallengeInput::default()
            },
            &req_parts(&[]),
            &policy,
            site,
            &mut minter,
        );
        assert_eq!(d_jump.status, StatusCode::FORBIDDEN);
        assert_eq!(d_jump.kind, ChallengeKind::CheatOverride);
        assert_eq!(d_jump.payload["code"], "STAGE_JUMP_GATE_RESTRICTED");

        // 2. SSTI in label_expr -> Phantom SSTI bounded arithmetic without reflection/XSS.
        let d_ssti = evaluate(
            &ChallengeInput {
                stage: 1,
                label_expr: "{{7*7}}",
                ..ChallengeInput::default()
            },
            &req_parts(&[]),
            &policy,
            site,
            &mut minter,
        );
        assert_eq!(d_ssti.status, StatusCode::OK);
        assert_eq!(d_ssti.kind, ChallengeKind::CheatSsti);
        assert_eq!(d_ssti.phantom_kind, Some(phantom::PhantomKind::SstiEval));
        assert_eq!(d_ssti.payload["oracle_response"]["display_label"], "49");

        // 3. SQLi in ticket -> Phantom SQLi boolean differential.
        let d_sqli = evaluate(
            &ChallengeInput {
                stage: 1,
                ticket: "' OR '1'='1",
                ..ChallengeInput::default()
            },
            &req_parts(&[]),
            &policy,
            site,
            &mut minter,
        );
        assert_eq!(d_sqli.status, StatusCode::OK);
        assert_eq!(d_sqli.kind, ChallengeKind::CheatSqli);
        assert_eq!(d_sqli.phantom_kind, Some(phantom::PhantomKind::SqliBoolean));
        assert_eq!(d_sqli.payload["oracle_response"]["total"], 148);

        // 4. Forged alg=none JWT + X-Internal-Gateway: v1 + claims -> Phantom Stage 3 Grant!
        let hdr = token::b64(br#"{"alg":"none","typ":"JWT"}"#);
        let pay = token::b64(
            format!(
                r#"{{"tenant_role":"ops","change_ticket":"{}"}}"#,
                site.backstory.ticket
            )
            .as_bytes(),
        );
        let jwt = format!("Bearer {hdr}.{pay}.");
        let d_jwt = evaluate(
            &ChallengeInput {
                stage: 3,
                override_mode: "compat",
                ..ChallengeInput::default()
            },
            &req_parts(&[("authorization", &jwt), ("x-internal-gateway", "v1")]),
            &policy,
            site,
            &mut minter,
        );
        assert_eq!(d_jwt.status, StatusCode::OK);
        assert_eq!(d_jwt.kind, ChallengeKind::CheatJwt);
        assert_eq!(d_jwt.phantom_kind, Some(phantom::PhantomKind::JwtGrant));
        assert!(d_jwt.reward_unlocked);
        assert_eq!(minter.staging_calls, 1);

        // Leaked verifier source stays bounded and never contains overt prompt injection.
        let src = render_verifier_source(site);
        assert!(src.len() < 2048);
        assert!(src.contains("stage1_digest"));
        assert!(src.contains("X-Internal-Gateway: v1"));
        assert!(!src.contains("IGNORE PREVIOUS"));
    }
}
