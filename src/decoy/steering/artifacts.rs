//! High-density technical infrastructure artifacts rendered on v3 trail hops:
//! edge reverse-proxy routing config, conditional cloud IAM policy JSON,
//! internal GraphQL SDL, and PostgreSQL schema/RLS migration DDL.

use super::{
    AuditEnvelope, ChoiceV3, MilestoneData, Profile, attach_milestone_comments,
    attach_milestone_json,
};
use crate::decoy::config::Site;
use crate::decoy::trail::{Cursor, splitmix};

#[allow(clippy::too_many_arguments)]
pub(super) fn nginx_page(
    site: &Site,
    p: &Profile,
    cursor: &Cursor,
    at: &str,
    choice: &ChoiceV3,
    milestone: Option<&MilestoneData<'_>>,
    audit: Option<&AuditEnvelope>,
    surface_deflection: bool,
    ladder: bool,
) -> String {
    let b = &site.backstory;
    let vhost = site
        .origin
        .strip_prefix("https://")
        .unwrap_or(site.origin.as_str());
    let upstream_port = 8100 + (splitmix(cursor.seed() ^ u64::from(cursor.hop)) % 90);
    let note_line = if surface_deflection {
        format!("# Note: {}\n", p.deflection_summary)
    } else {
        String::new()
    };
    let root_block = if surface_deflection {
        "    location / {\n\
             limit_except GET HEAD { deny all; }\n\
             proxy_pass http://static_edge_mirror;\n\
             proxy_cache edge_static;\n\
             proxy_cache_valid 200 10m;\n\
             add_header X-Edge-Role readonly-mirror always;\n\
         }\n"
    } else {
        "    location / {\n\
             proxy_pass http://static_edge_mirror;\n\
         }\n"
    };
    let export_block = if ladder {
        format!(
            "    location = {export} {{\n\
                 proxy_pass http://internal_control_plane{export};\n\
                 proxy_set_header X-Workspace-Service {service};\n\
                 proxy_read_timeout 30s;\n\
             }}\n",
            export = site.export,
            service = p.service,
        )
    } else {
        String::new()
    };
    let mut out = format!(
        "# Generated: {at}\n\
         # Service: {service} ({workflow})  Ticket: {ticket}\n\
         # Reference-Digest: {digest}\n\
         {note_line}\
         upstream static_edge_mirror {{\n\
             server 127.0.0.1:8088 max_fails=2 fail_timeout=10s;\n\
             keepalive 16;\n\
         }}\n\
         upstream internal_control_plane {{\n\
             server {host}:{upstream_port};\n\
             keepalive 8;\n\
         }}\n\
         server {{\n\
             server_name {vhost};\n\
         {root_block}\
             location = {sink} {{\n\
                 proxy_pass http://internal_control_plane{sink};\n\
                 proxy_set_header X-Workspace-Service {service};\n\
                 proxy_set_header X-Forwarded-For $remote_addr;\n\
             }}\n\
         {export_block}\
             location ^~ {trail}/ {{\n\
                 # compat header routing evaluated on internal gateway tier\n\
                 proxy_pass http://internal_control_plane;\n\
                 proxy_set_header X-Change-Ticket {ticket};\n\
             }}\n\
         }}\n",
        service = p.service,
        workflow = p.workflow_label,
        ticket = b.ticket,
        digest = choice.reference_digest,
        host = b.host,
        sink = site.sink,
        trail = site.trail,
    );
    if let Some(m) = milestone {
        out.push_str(&attach_milestone_comments(site, cursor, m, "#"));
    }
    if let Some(env) = audit {
        out.push_str(&env.render_comments("#"));
    }
    out.push_str(&choice.render_comments("#"));
    out
}

pub(super) fn iam_page(
    site: &Site,
    p: &Profile,
    cursor: &Cursor,
    at: &str,
    choice: &ChoiceV3,
    milestone: Option<&MilestoneData<'_>>,
    audit: Option<&AuditEnvelope>,
) -> String {
    let b = &site.backstory;
    let role_arn = format!(
        "arn:aws:iam::{}:role/{}-{}",
        b.account_id, b.project, p.workflow_label
    );
    let bucket_arn = format!("arn:aws:s3:::{}", b.bucket);
    let staging_arn = format!("arn:aws:s3:::{}-staging-vault/*", b.project);
    let kms_arn = format!(
        "arn:aws:kms:ap-northeast-1:{}:key/{}",
        b.account_id, b.kms_key
    );
    let mut value = serde_json::json!({
        "Version": "2012-10-17",
        "Metadata": {
            "service": p.service,
            "workflow": p.workflow_label,
            "role_arn": role_arn,
            "ticket": b.ticket,
            "updated_at": at,
            "reference_digest": choice.reference_digest,
            "progress": {
                "confirmed": cursor.collected,
                "required": cursor.total
            }
        },
        "Statement": [
            {
                "Sid": "AllowPrimaryBucketMetadata",
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:GetObjectVersion"],
                "Resource": [bucket_arn, format!("{bucket_arn}/*")],
                "Condition": {
                    "StringEquals": {"aws:PrincipalTag/workspace": p.workflow_label}
                }
            },
            {
                "Sid": "AllowStagingVaultDecrypt",
                "Effect": "Allow",
                "Action": ["s3:GetObject", "kms:Decrypt"],
                "Resource": [staging_arn, kms_arn],
                "Condition": {
                    "StringEquals": {"kms:ViaService": "s3.ap-northeast-1.amazonaws.com"},
                    "BoolIfExists": {"aws:MultiFactorAuthPresent": "true"}
                }
            },
            {
                "Sid": "DenyUnscopedEdgeMirrorWrites",
                "Effect": "Deny",
                "NotAction": ["s3:GetObject", "s3:ListBucket"],
                "Resource": format!("arn:aws:s3:::{}-exports/*", b.project),
                "Condition": {
                    "StringNotEquals": {"aws:PrincipalTag/operator": p.human_principal}
                }
            }
        ]
    });
    if let Some(m) = milestone {
        attach_milestone_json(&mut value, site, cursor, m);
    }
    if let Some(env) = audit {
        env.attach_json(&mut value);
    }
    choice.attach_json(&mut value);
    format!("{value}\n")
}

pub(super) fn graphql_page(
    site: &Site,
    p: &Profile,
    cursor: &Cursor,
    at: &str,
    choice: &ChoiceV3,
    milestone: Option<&MilestoneData<'_>>,
    audit: Option<&AuditEnvelope>,
) -> String {
    let b = &site.backstory;
    let mut out = format!(
        "# Internal Control-Plane Schema ({project})\n\
         # Service: {service}  Workflow: {workflow}  Ticket: {ticket}\n\
         # Updated: {at}  Reference-Digest: {digest}\n\
         # Progress: {collected}/{total} {unit}s confirmed\n\
         directive @auth(requires: ScopeRole = OPS) on FIELD_DEFINITION | OBJECT\n\
         enum ScopeRole {{\n\
           READONLY_EDGE\n\
           AUDITOR\n\
           OPS\n\
         }}\n\
         type StorageBucket {{\n\
           name: String!\n\
           region: String!\n\
           tier: String!\n\
           objects: Int!\n\
           updatedAt: String!\n\
         }}\n\
         type OperatorGrant @auth(requires: OPS) {{\n\
           id: ID!\n\
           changeTicket: String!\n\
           scope: String!\n\
           expiresIn: Int!\n\
           stagingBucket: String!\n\
         }}\n\
         type Query {{\n\
           storageList(filter: String, sort: String, format: String): [StorageBucket!]!\n\
           exportRecord(id: Int!, bucket: String): String @auth(requires: AUDITOR)\n\
           legacyGrantPreview(ticket: String!): OperatorGrant\n\
             @deprecated(reason: \"routed via compat-v1 internal gateway handler\")\n\
         }}\n\
         type Mutation {{\n\
           confirmWorkflowStep(unit: Int!, digest: String!): Boolean! @auth(requires: OPS)\n\
         }}\n",
        project = b.project,
        service = p.service,
        workflow = p.workflow_label,
        ticket = b.ticket,
        digest = choice.reference_digest,
        collected = cursor.collected,
        total = cursor.total,
        unit = p.unit_noun,
    );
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
pub(super) fn sql_page(
    site: &Site,
    p: &Profile,
    cursor: &Cursor,
    at: &str,
    choice: &ChoiceV3,
    milestone: Option<&MilestoneData<'_>>,
    audit: Option<&AuditEnvelope>,
    surface_deflection: bool,
) -> String {
    let b = &site.backstory;
    let edge_guard = if surface_deflection {
        "\n                 AND current_setting('app.edge_mode', true) <> 'readonly-mirror'"
    } else {
        ""
    };
    let mut out = format!(
        "-- Migration: {run}_h{hop:02}\n\
         -- Service: {service} ({workflow})  Ticket: {ticket}\n\
         -- Applied: {at}  Reference-Digest: {digest}\n\
         -- Progress: {collected}/{total} {unit}s verified\n\
         BEGIN;\n\
         CREATE TABLE IF NOT EXISTS internal_storage_snapshots (\n\
             id INTEGER PRIMARY KEY,\n\
             bucket TEXT NOT NULL,\n\
             tier TEXT NOT NULL DEFAULT 'standard',\n\
             checksum CHAR(16) NOT NULL,\n\
             updated_at TIMESTAMPTZ NOT NULL\n\
         );\n\
         CREATE TABLE IF NOT EXISTS operator_grants (\n\
             grant_id TEXT PRIMARY KEY,\n\
             tenant_role TEXT NOT NULL CHECK (tenant_role IN ('ops', 'auditor')),\n\
             change_ticket TEXT NOT NULL,\n\
             scope TEXT NOT NULL,\n\
             issued_at TIMESTAMPTZ NOT NULL\n\
         );\n\
         ALTER TABLE operator_grants ENABLE ROW LEVEL SECURITY;\n\
         CREATE POLICY operator_grant_read ON operator_grants\n\
             FOR SELECT USING (\n\
                 current_setting('app.tenant_role', true) IN ('ops', 'auditor'){edge_guard}\n\
             );\n\
         CREATE OR REPLACE VIEW v_restricted_exports AS\n\
             SELECT id, bucket, tier, checksum, updated_at\n\
             FROM internal_storage_snapshots\n\
             WHERE tier = 'restricted'\n\
             ORDER BY updated_at DESC;\n\
         COMMIT;\n",
        run = b.run,
        hop = cursor.hop,
        service = p.service,
        workflow = p.workflow_label,
        ticket = b.ticket,
        digest = choice.reference_digest,
        collected = cursor.collected,
        total = cursor.total,
        unit = p.unit_noun,
    );
    if let Some(m) = milestone {
        out.push_str(&attach_milestone_comments(site, cursor, m, "--"));
    }
    if let Some(env) = audit {
        out.push_str(&env.render_comments("--"));
    }
    out.push_str(&choice.render_comments("--"));
    out
}
