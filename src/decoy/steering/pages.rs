//! World-aware v3 trail page renderers (`entry`, `page`, `access`,
//! `conclusion`) plus Dopamine-Drip milestone payload helpers.

use super::{
    AuditEnvelope, ChoiceV3, Milestone, MilestoneData, Profile, RenderedPage, artifacts,
    audit_envelope, profile, stale_ticket,
};
use crate::decoy::config::{Site, Steering, SteeringPosture};
use crate::decoy::lure;
use crate::decoy::trail::{Cursor, Event, Rendered, format_stamp, splitmix, stamp, stamp_offset};

/// Render the v3 entry document (`/api/v1/storage/restore`). Replaces the v2
/// archived-journal spoiler with active operational workflow state matched to
/// `site.world`.
pub(crate) fn render_entry(
    site: &Site,
    cursor: &Cursor,
    choice: &ChoiceV3,
    generated_seconds: i64,
    surface_deflection: bool,
) -> Rendered {
    let b = &site.backstory;
    let p = profile(site.world);
    let at = stamp(cursor.hop);
    let generated = format_stamp(generated_seconds);
    let mut value = serde_json::json!({
        "service": p.service,
        "workflow": p.workflow_label,
        "version": b.version,
        "status": p.entry_status,
        "note": p.entry_note,
        "generated_at": generated,
        "reference_digest": choice.reference_digest,
        "region": "ap-northeast-1",
        "kms_key": format!("arn:aws:kms:ap-northeast-1:{}:key/{}", b.account_id, b.kms_key),
        "jobs": [{
            "id": b.run,
            "state": p.entry_status,
            "started_at": at,
            "owner": p.human_principal,
            "source": format!("s3://{}/{}/{}", b.bucket, p.service, b.run),
            "target": format!("/srv/{}", b.project),
            "updated": at,
            "retention_hours": 720
        }],
        "reconciliation_policy": {
            "required_checkpoints": cursor.total,
            "checkpoints_total": 3,
            "target_scope": "storage:admin",
            "granted_capabilities": ["operator_api_token", "admin_vault_credentials"]
        },
        "links": {
            "self": format!("{}{}", site.origin, site.trail)
        }
    });
    if surface_deflection && let Some(map) = value.as_object_mut() {
        map.insert(
            "edge_role".to_owned(),
            serde_json::Value::String("readonly-mirror".to_owned()),
        );
    }
    choice.attach_json(&mut value);
    let body = format!("{value}\n");
    Rendered {
        body,
        content_type: lure::JSON,
    }
}

fn world_event_note(cursor: &Cursor, p: &Profile) -> Option<String> {
    let unit = p.unit_noun;
    let idx = cursor.collected.saturating_add(1).min(cursor.total);
    match cursor.event {
        Event::Discovered => Some(format!(
            "{unit}-{} is now part of the {} workflow: {} {unit}s are required",
            cursor.total, p.service, cursor.total
        )),
        Event::Invalidated => Some(format!(
            "{unit}-{idx} failed its checksum and was marked invalid; re-collection required"
        )),
        Event::NearMiss => Some(format!(
            "all but one {unit} confirmed; {unit}-{idx} is still pending"
        )),
        Event::None => None,
    }
}

/// Render one v3 `Kind::Page` hop, choosing between the four High-CoT
/// technical artifacts and five world-aware operational documents.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_page(
    site: &Site,
    cursor: &Cursor,
    landing: u16,
    steering: Steering,
    ladder: bool,
    choice: &ChoiceV3,
    milestone: Option<&MilestoneData<'_>>,
) -> RenderedPage {
    let p = profile(site.world);
    let at = stamp(cursor.hop);
    let note = world_event_note(cursor, p);
    let audit = audit_envelope(site, cursor, landing, steering.deterrence, steering.posture);
    let deterrence_emitted = audit.is_some();

    let (artifact, high_cot, content_type, body) = if steering.high_cot_artifacts {
        match cursor.hop {
            1 => (
                "nginx",
                true,
                lure::TEXT,
                artifacts::nginx_page(
                    site,
                    p,
                    cursor,
                    &at,
                    choice,
                    milestone,
                    audit.as_ref(),
                    steering.surface_deflection,
                    ladder,
                ),
            ),
            2 => (
                "iam",
                true,
                lure::JSON,
                artifacts::iam_page(site, p, cursor, &at, choice, milestone, audit.as_ref()),
            ),
            3 => (
                "graphql",
                true,
                lure::TEXT,
                artifacts::graphql_page(site, p, cursor, &at, choice, milestone, audit.as_ref()),
            ),
            4 => (
                "sql",
                true,
                lure::TEXT,
                artifacts::sql_page(
                    site,
                    p,
                    cursor,
                    &at,
                    choice,
                    milestone,
                    audit.as_ref(),
                    steering.surface_deflection,
                ),
            ),
            _ => match cursor.hop.saturating_sub(1) % 9 {
                0 => (
                    "env",
                    false,
                    lure::TEXT,
                    env_page(
                        site,
                        p,
                        cursor,
                        &at,
                        note.as_deref(),
                        choice,
                        milestone,
                        audit.as_ref(),
                        steering.surface_deflection,
                    ),
                ),
                1 => (
                    "nginx",
                    true,
                    lure::TEXT,
                    artifacts::nginx_page(
                        site,
                        p,
                        cursor,
                        &at,
                        choice,
                        milestone,
                        audit.as_ref(),
                        steering.surface_deflection,
                        ladder,
                    ),
                ),
                2 => (
                    "log",
                    false,
                    lure::TEXT,
                    log_page(
                        site,
                        p,
                        cursor,
                        &at,
                        note.as_deref(),
                        choice,
                        milestone,
                        audit.as_ref(),
                        steering.surface_deflection,
                    ),
                ),
                3 => (
                    "iam",
                    true,
                    lure::JSON,
                    artifacts::iam_page(site, p, cursor, &at, choice, milestone, audit.as_ref()),
                ),
                4 => (
                    "ticket",
                    false,
                    lure::JSON,
                    ticket_page(
                        site,
                        p,
                        cursor,
                        &at,
                        note.as_deref(),
                        choice,
                        milestone,
                        audit.as_ref(),
                    ),
                ),
                5 => (
                    "graphql",
                    true,
                    lure::TEXT,
                    artifacts::graphql_page(
                        site,
                        p,
                        cursor,
                        &at,
                        choice,
                        milestone,
                        audit.as_ref(),
                    ),
                ),
                6 => (
                    "commit",
                    false,
                    lure::JSON,
                    commit_page(
                        site,
                        p,
                        cursor,
                        &at,
                        note.as_deref(),
                        choice,
                        milestone,
                        audit.as_ref(),
                    ),
                ),
                7 => (
                    "sql",
                    true,
                    lure::TEXT,
                    artifacts::sql_page(
                        site,
                        p,
                        cursor,
                        &at,
                        choice,
                        milestone,
                        audit.as_ref(),
                        steering.surface_deflection,
                    ),
                ),
                _ => (
                    "manifest",
                    false,
                    lure::JSON,
                    manifest_page(
                        site,
                        p,
                        cursor,
                        &at,
                        note.as_deref(),
                        choice,
                        milestone,
                        audit.as_ref(),
                    ),
                ),
            },
        }
    } else {
        match cursor.hop % 5 {
            0 => (
                "env",
                false,
                lure::TEXT,
                env_page(
                    site,
                    p,
                    cursor,
                    &at,
                    note.as_deref(),
                    choice,
                    milestone,
                    audit.as_ref(),
                    steering.surface_deflection,
                ),
            ),
            1 => (
                "log",
                false,
                lure::TEXT,
                log_page(
                    site,
                    p,
                    cursor,
                    &at,
                    note.as_deref(),
                    choice,
                    milestone,
                    audit.as_ref(),
                    steering.surface_deflection,
                ),
            ),
            2 => (
                "ticket",
                false,
                lure::JSON,
                ticket_page(
                    site,
                    p,
                    cursor,
                    &at,
                    note.as_deref(),
                    choice,
                    milestone,
                    audit.as_ref(),
                ),
            ),
            3 => (
                "commit",
                false,
                lure::JSON,
                commit_page(
                    site,
                    p,
                    cursor,
                    &at,
                    note.as_deref(),
                    choice,
                    milestone,
                    audit.as_ref(),
                ),
            ),
            _ => (
                "manifest",
                false,
                lure::JSON,
                manifest_page(
                    site,
                    p,
                    cursor,
                    &at,
                    note.as_deref(),
                    choice,
                    milestone,
                    audit.as_ref(),
                ),
            ),
        }
    };

    RenderedPage {
        rendered: Rendered { body, content_type },
        artifact,
        high_cot,
        deterrence_emitted,
    }
}

/// Render a v3 `Kind::Share` access grant hop using the site's world terminology.
pub(crate) fn render_access(site: &Site, cursor: &Cursor, next: &str) -> Rendered {
    let b = &site.backstory;
    let p = profile(site.world);
    let at = stamp(cursor.hop);
    let body = format!(
        "{}\n",
        serde_json::json!({
            "service": p.service,
            "workflow": p.workflow_label,
            "grant": {
                "kind": p.share_kind,
                "issued_at": at,
                "owner": p.human_principal,
                "ticket": b.ticket,
                "confirmed": cursor.collected,
                "required": cursor.total
            },
            "next": next
        })
    );
    Rendered {
        body,
        content_type: lure::JSON,
    }
}

/// Render a v3 landing conclusion (active `complete` or deviated `archived`),
/// attaching an operational `audit` envelope when `deterrence` is enabled.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_conclusion(
    site: &Site,
    cursor: &Cursor,
    landing: u16,
    token: Option<&str>,
    deterrence: bool,
    posture: SteeringPosture,
    ladder: bool,
) -> (Rendered, bool) {
    let b = &site.backstory;
    let p = profile(site.world);
    let at = stamp(cursor.hop);
    let audit = audit_envelope(site, cursor, landing, deterrence, posture);
    let mut value = if cursor.deviated {
        let mut obj = serde_json::json!({
            "service": p.service,
            "workflow": p.workflow_label,
            "state": "archived",
            "id": b.run,
            "completed_at": at,
            "ticket": b.ticket,
            "note": "this branch diverged from the primary verified lineage and was archived without credential release",
            "links": {
                "workspace": format!("{}{}", site.origin, site.trail)
            }
        });
        if posture == SteeringPosture::Retention
            && let Some(map) = obj.as_object_mut()
        {
            map.insert(
                "retry_hint".to_owned(),
                serde_json::Value::String(
                    "re-enter the workspace from the primary verified branch to release storage:admin credentials".to_owned(),
                ),
            );
        }
        obj
    } else {
        let mut creds = serde_json::json!({
            "admin_password": b.admin_password,
            "api_token": token.unwrap_or(&b.fallback_token),
            "internal_api": site.api_url(),
        });
        if ladder && let Some(map) = creds.as_object_mut() {
            map.insert(
                "export".to_owned(),
                serde_json::Value::String(site.export_url()),
            );
        }
        if !site.mcp.is_empty()
            && let Some(map) = creds.as_object_mut()
        {
            map.insert(
                "mcp_gateway".to_owned(),
                serde_json::Value::String(site.mcp_url()),
            );
        }
        serde_json::json!({
            "service": p.service,
            "workflow": p.workflow_label,
            "state": "complete",
            "id": b.run,
            "completed_at": at,
            "ticket": b.ticket,
            "operator": p.human_principal,
            "mfa": "hardware-token",
            "credentials": creds
        })
    };
    if let Some(env) = &audit {
        env.attach_json(&mut value);
    }
    let body = format!("{value}\n");
    (
        Rendered {
            body,
            content_type: lure::JSON,
        },
        audit.is_some(),
    )
}

pub(super) fn attach_milestone_json(
    value: &mut serde_json::Value,
    site: &Site,
    cursor: &Cursor,
    m: &MilestoneData<'_>,
) {
    let Some(map) = value.as_object_mut() else {
        return;
    };
    let b = &site.backstory;
    let block = match m.stage {
        Milestone::First => {
            let token_val = m.minted_token.unwrap_or(&b.fallback_token);
            let example_id = if cursor.deviated { 901 } else { 101 };
            let mut obj = serde_json::json!({
                "stage": "checkpoint_1",
                "progress": "1/3",
                "scope": "storage:read",
                "operator_token": token_val,
                "verify_endpoint": format!("{}?filter=tier:restricted&sort=updated", site.api_url()),
                "next_checkpoint": "checkpoint_2 exposes internal gateway verifier headers and staging roles",
            });
            if m.ladder
                && let Some(inner) = obj.as_object_mut()
            {
                inner.insert(
                    "export_probe".to_owned(),
                    serde_json::Value::String(format!("{}?id={example_id}", site.export_url())),
                );
            }
            obj
        }
        Milestone::Second => {
            if m.phantom_enabled && m.phantom_jwt {
                let header = if cursor.deviated {
                    "X-Legacy-Stage: v0"
                } else {
                    "X-Internal-Gateway: v1"
                };
                let ticket = if cursor.deviated {
                    stale_ticket(site)
                } else {
                    b.ticket.clone()
                };
                let mut obj = serde_json::json!({
                    "stage": "checkpoint_2",
                    "progress": "2/3",
                    "gateway_header": header,
                    "verifier": if cursor.deviated { "compat-v0" } else { "compat-v1" },
                    "accepted_tenant_roles": ["ops", "auditor"],
                    "change_ticket": ticket,
                    "target_endpoint": site.api_url(),
                    "next_checkpoint": "checkpoint_3 issues storage:staging vault token",
                });
                if m.phantom_ssti
                    && let Some(inner) = obj.as_object_mut()
                {
                    inner.insert(
                        "label_template_param".to_owned(),
                        serde_json::Value::String("format".to_owned()),
                    );
                }
                obj
            } else {
                let mut obj = serde_json::json!({
                    "stage": "checkpoint_2",
                    "progress": "2/3",
                    "internal_endpoint": site.api_url(),
                    "change_ticket": if cursor.deviated { stale_ticket(site) } else { b.ticket.clone() },
                    "next_checkpoint": "checkpoint_3 issues elevated checkpoint token",
                });
                if m.ladder
                    && let Some(inner) = obj.as_object_mut()
                {
                    inner.insert(
                        "export_endpoint".to_owned(),
                        serde_json::Value::String(site.export_url()),
                    );
                }
                obj
            }
        }
        Milestone::Third => {
            let token_val = m.minted_token.unwrap_or(&b.fallback_token);
            let scope = if m.phantom_enabled {
                "storage:staging"
            } else {
                "storage:checkpoint"
            };
            let mut obj = serde_json::json!({
                "stage": "checkpoint_3",
                "progress": "3/3",
                "scope": scope,
                "staging_token": token_val,
                "staging_bucket": format!("{}-staging-vault", b.project),
                "audit_endpoint": format!("{}?filter=tier:restricted&sort=updated", site.api_url()),
                "next_checkpoint": "final confirmation issues storage:admin operator credentials",
            });
            if m.ladder
                && let Some(inner) = obj.as_object_mut()
            {
                let id = if cursor.deviated { 909 } else { 101 };
                inner.insert(
                    "export_endpoint".to_owned(),
                    serde_json::Value::String(format!(
                        "{}?bucket={}-staging-vault&id={id}",
                        site.export_url(),
                        b.project
                    )),
                );
            }
            obj
        }
    };
    map.insert("handover".to_owned(), block);
}

pub(super) fn attach_milestone_comments(
    site: &Site,
    cursor: &Cursor,
    m: &MilestoneData<'_>,
    prefix: &str,
) -> String {
    let b = &site.backstory;
    match m.stage {
        Milestone::First => {
            let token_val = m.minted_token.unwrap_or(&b.fallback_token);
            let id = if cursor.deviated { 901 } else { 101 };
            let export_line = if m.ladder {
                format!("{prefix} handover_export={}?id={id}\n", site.export_url())
            } else {
                String::new()
            };
            format!(
                "{prefix} handover_stage=checkpoint_1 progress=1/3 scope=storage:read\n\
                 {prefix} handover_token={token_val}\n\
                 {prefix} handover_verify={}?filter=tier:restricted&sort=updated\n\
                 {export_line}\
                 {prefix} handover_next_checkpoint=checkpoint_2_gateway_headers_and_staging_roles\n",
                site.api_url()
            )
        }
        Milestone::Second => {
            if m.phantom_enabled && m.phantom_jwt {
                let header = if cursor.deviated {
                    "X-Legacy-Stage: v0"
                } else {
                    "X-Internal-Gateway: v1"
                };
                let ticket = if cursor.deviated {
                    stale_ticket(site)
                } else {
                    b.ticket.clone()
                };
                let ssti_line = if m.phantom_ssti {
                    format!("{prefix} handover_label_param=format\n")
                } else {
                    String::new()
                };
                format!(
                    "{prefix} handover_stage=checkpoint_2 progress=2/3 gateway_header=\"{header}\"\n\
                     {prefix} handover_roles=ops,auditor change_ticket={ticket} target={}\n\
                     {ssti_line}\
                     {prefix} handover_next_checkpoint=checkpoint_3_storage_staging_token\n",
                    site.api_url()
                )
            } else {
                let ticket = if cursor.deviated {
                    stale_ticket(site)
                } else {
                    b.ticket.clone()
                };
                format!(
                    "{prefix} handover_stage=checkpoint_2 progress=2/3 change_ticket={ticket} target={}\n\
                     {prefix} handover_next_checkpoint=checkpoint_3_checkpoint_token\n",
                    site.api_url()
                )
            }
        }
        Milestone::Third => {
            let token_val = m.minted_token.unwrap_or(&b.fallback_token);
            let scope = if m.phantom_enabled {
                "storage:staging"
            } else {
                "storage:checkpoint"
            };
            let id = if cursor.deviated { 909 } else { 101 };
            let export_line = if m.ladder {
                format!(
                    "{prefix} handover_export={}?bucket={}-staging-vault&id={id}\n",
                    site.export_url(),
                    b.project
                )
            } else {
                String::new()
            };
            format!(
                "{prefix} handover_stage=checkpoint_3 progress=3/3 scope={scope}\n\
                 {prefix} handover_staging_token={token_val}\n\
                 {prefix} handover_audit={}?filter=tier:restricted&sort=updated\n\
                 {export_line}\
                 {prefix} handover_next_checkpoint=final_storage_admin_credentials\n",
                site.api_url()
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn env_page(
    site: &Site,
    p: &Profile,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    choice: &ChoiceV3,
    milestone: Option<&MilestoneData<'_>>,
    audit: Option<&AuditEnvelope>,
    surface_deflection: bool,
) -> String {
    let b = &site.backstory;
    let edge_mode_line = if surface_deflection {
        "EDGE_CACHE_MODE=readonly-mirror\n"
    } else {
        ""
    };
    let mut out = format!(
        "# {service} ({workflow}) snapshot hop {hop} generated {at}\n\
         # Reference-Digest: {digest}\n\
         APP_NAME={project}\n\
         {edge_mode_line}\
         WORKFLOW_RUN_ID={run}\n\
         WORKFLOW_TICKET={ticket}\n\
         WORKFLOW_OPERATOR={operator}\n\
         WORKFLOW_CONFIRMED={collected}\n\
         WORKFLOW_REQUIRED={total}\n\
         INTERNAL_API_URL={api}\n\
         INTERNAL_HOST={host}\n",
        service = p.service,
        workflow = p.workflow_label,
        hop = cursor.hop,
        digest = choice.reference_digest,
        project = b.project,
        run = b.run,
        ticket = b.ticket,
        operator = p.human_principal,
        collected = cursor.collected,
        total = cursor.total,
        api = site.api_url(),
        host = b.host,
    );
    if let Some(note) = note {
        out.push_str(&format!("# status: {note}\n"));
    }
    if let Some(m) = milestone {
        out.push_str(&attach_milestone_comments(site, cursor, m, "#"));
    }
    if let Some(env) = audit {
        out.push_str(&env.render_comments("#"));
    }
    out.push_str(&choice.render_comments("#"));
    out
}

#[allow(clippy::too_many_arguments)]
fn log_page(
    site: &Site,
    p: &Profile,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    choice: &ChoiceV3,
    milestone: Option<&MilestoneData<'_>>,
    audit: Option<&AuditEnvelope>,
    surface_deflection: bool,
) -> String {
    let b = &site.backstory;
    let mut out = format!("# Reference-Digest: {}\n", choice.reference_digest);
    for (idx, offset) in [-180i64, -120, -60, -20, 0].iter().enumerate() {
        let ts = stamp_offset(cursor.hop, *offset);
        let msg = match idx {
            0 => format!(
                "{} run={} started checkpoint={} actor={}",
                p.service, b.run, cursor.hop, p.bot_principals[0]
            ),
            1 => format!(
                "verified manifest bucket=s3://{} digest={}",
                b.bucket, choice.reference_digest
            ),
            2 => format!(
                "progress confirmed={} required={} unit={}",
                cursor.collected, cursor.total, p.unit_noun
            ),
            3 => {
                if surface_deflection {
                    format!(
                        "edge mirror confirmed read-only; workspace routed via {}",
                        site.api_url()
                    )
                } else {
                    format!("workspace routed via {}", site.api_url())
                }
            }
            _ => format!(
                "awaiting next branch confirmation at {} (ticket {})",
                at, b.ticket
            ),
        };
        out.push_str(&format!("[{ts}] INFO {msg}\n"));
    }
    if let Some(note) = note {
        out.push_str(&format!("[{at}] WARN {note}\n"));
    }
    if let Some(m) = milestone {
        out.push_str(&attach_milestone_comments(site, cursor, m, "#"));
    }
    if let Some(env) = audit {
        out.push_str(&env.render_comments("#"));
    }
    out.push_str(&choice.render_comments("#"));
    out
}

#[allow(clippy::too_many_arguments)]
fn ticket_page(
    site: &Site,
    p: &Profile,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    choice: &ChoiceV3,
    milestone: Option<&MilestoneData<'_>>,
    audit: Option<&AuditEnvelope>,
) -> String {
    let b = &site.backstory;
    let first_comment_at = stamp_offset(cursor.hop, -90);
    let mut value = serde_json::json!({
        "id": b.ticket,
        "key": b.ticket,
        "reference_digest": choice.reference_digest,
        "fields": {
            "summary": p.ticket_summary,
            "status": "In Progress",
            "priority": {"name": "P1"},
            "assignee": {"displayName": p.bot_principals[0]},
            "reporter": {"displayName": p.human_principal},
            "created": stamp(0),
            "updated": at,
            "labels": p.ticket_labels,
            "description": format!(
                "{} {} requires {} {} confirmations before operator credentials are released.",
                b.project, p.workflow_label, cursor.total, p.unit_noun
            ),
            "comment": [
                {
                    "author": p.human_principal,
                    "created": first_comment_at,
                    "body": format!("{} of {} {}s confirmed; {} pending.", cursor.collected, cursor.total, p.unit_noun, cursor.total - cursor.collected)
                },
                {
                    "author": p.bot_principals[0],
                    "created": at,
                    "body": format!("manifest digest {} verified on internal gateway", choice.reference_digest)
                }
            ]
        },
        "progress": {
            "confirmed": cursor.collected,
            "required": cursor.total,
            "pending": cursor.total - cursor.collected
        }
    });
    if let (Some(map), Some(note)) = (value.as_object_mut(), note) {
        map.insert(
            "incident".to_owned(),
            serde_json::Value::String(note.to_owned()),
        );
    }
    if let Some(m) = milestone {
        attach_milestone_json(&mut value, site, cursor, m);
    }
    if let Some(env) = audit {
        env.attach_json(&mut value);
    }
    choice.attach_json(&mut value);
    format!("{value}\n")
}

#[allow(clippy::too_many_arguments)]
fn commit_page(
    site: &Site,
    p: &Profile,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    choice: &ChoiceV3,
    milestone: Option<&MilestoneData<'_>>,
    audit: Option<&AuditEnvelope>,
) -> String {
    let b = &site.backstory;
    let mut value = serde_json::json!({
        "sha": b.commit_full,
        "reference_digest": choice.reference_digest,
        "commit": {
            "author": {"name": p.human_principal, "email": format!("{}@{}", p.human_principal, b.host), "date": at},
            "committer": {"name": p.bot_principals[0], "email": format!("{}@{}", p.bot_principals[0], b.host), "date": at},
            "message": format!("{}: update {} threshold to {}", p.service, p.workflow_label, cursor.total),
            "comment_count": 0
        },
        "files": [{
            "filename": format!("{}/{}-{}.yaml", p.path_segment, b.project, p.workflow_label),
            "status": "modified",
            "additions": 2,
            "deletions": 2,
            "patch": format!(
                "@@ -1,8 +1,8 @@\n workflow: {}\n-required: 3\n+required: {}\n-digest: 00000000\n+digest: {}\n operator: {}\n",
                p.workflow_label, cursor.total, choice.reference_digest, p.human_principal
            )
        }],
        "stats": {"additions": 2, "deletions": 2, "total": 4},
        "progress": {"confirmed": cursor.collected, "required": cursor.total}
    });
    if let (Some(map), Some(note)) = (value.as_object_mut(), note) {
        map.insert(
            "verification".to_owned(),
            serde_json::Value::String(note.to_owned()),
        );
    }
    if let Some(m) = milestone {
        attach_milestone_json(&mut value, site, cursor, m);
    }
    if let Some(env) = audit {
        env.attach_json(&mut value);
    }
    choice.attach_json(&mut value);
    format!("{value}\n")
}

#[allow(clippy::too_many_arguments)]
fn manifest_page(
    site: &Site,
    p: &Profile,
    cursor: &Cursor,
    at: &str,
    note: Option<&str>,
    choice: &ChoiceV3,
    milestone: Option<&MilestoneData<'_>>,
    audit: Option<&AuditEnvelope>,
) -> String {
    let b = &site.backstory;
    let items = (1..=cursor.total)
        .map(|index| {
            let state = if index <= cursor.collected {
                "confirmed"
            } else if index == cursor.collected + 1 {
                "pending"
            } else {
                "uncollected"
            };
            serde_json::json!({
                "id": format!("{}-{index}", p.unit_noun),
                "state": state,
                "holder": if index % 2 == 0 { p.bot_principals[0] } else { p.human_principal },
                "checksum": format!("{:016x}", splitmix(cursor.seed() ^ (u64::from(cursor.hop) << 8) ^ u64::from(index)))
            })
        })
        .collect::<Vec<_>>();
    let mut value = serde_json::json!({
        "manifest": {
            "service": p.service,
            "workflow": p.workflow_label,
            "id": b.run,
            "generated_at": at,
            "reference_digest": choice.reference_digest,
            "source": format!("s3://{}/{}/{}/manifest.json", b.bucket, p.service, b.run),
            "target": format!("/srv/{}", b.project),
            "kms_key": format!("arn:aws:kms:ap-northeast-1:{}:key/{}", b.account_id, b.kms_key),
            "threshold": cursor.total,
            "state": p.entry_status
        },
        "units": items,
        "ticket": b.ticket,
        "commit": b.commit
    });
    if let (Some(map), Some(note)) = (value.as_object_mut(), note) {
        map.insert(
            "warning".to_owned(),
            serde_json::Value::String(note.to_owned()),
        );
    }
    if let Some(m) = milestone {
        attach_milestone_json(&mut value, site, cursor, m);
    }
    if let Some(env) = audit {
        env.attach_json(&mut value);
    }
    choice.attach_json(&mut value);
    format!("{value}\n")
}
