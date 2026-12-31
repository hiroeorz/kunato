//! Fixed lure documents, deterministic backstory, and path-shape families.

use aws_lc_rs::digest;
use serde::Deserialize;

const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub const TEXT: &str = "text/plain; charset=utf-8";
pub const JSON: &str = "application/json";
pub const HTML: &str = "text/html; charset=utf-8";
pub const XML: &str = "application/xml; charset=utf-8";

/// A path shape that may be answered with a local lure. Families are compiled
/// in; the configuration only selects which ones are active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Family {
    Env,
    Vcs,
    Backup,
    Cloud,
    Ssh,
    Ci,
    History,
    Debug,
    ApiDocs,
}

impl Family {
    pub fn name(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::Vcs => "vcs",
            Self::Backup => "backup",
            Self::Cloud => "cloud",
            Self::Ssh => "ssh",
            Self::Ci => "ci",
            Self::History => "history",
            Self::Debug => "debug",
            Self::ApiDocs => "api-docs",
        }
    }
}

/// The document served for a lure. A template is fixed content with only the
/// configured origin and a bounded set of substituted identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Template {
    #[serde(rename = "dotenv")]
    Dotenv,
    #[serde(rename = "git-config")]
    GitConfig,
    #[serde(rename = "git-head")]
    GitHead,
    #[serde(rename = "git-log")]
    GitLog,
    #[serde(rename = "git-ref")]
    GitRef,
    #[serde(rename = "git-meta")]
    GitMeta,
    #[serde(rename = "svn-entries")]
    SvnEntries,
    #[serde(rename = "hg-config")]
    HgConfig,
    #[serde(rename = "wp-config")]
    WpConfig,
    #[serde(rename = "spring-env")]
    SpringEnv,
    #[serde(rename = "aws-credentials")]
    AwsCredentials,
    #[serde(rename = "aws-config")]
    AwsConfig,
    #[serde(rename = "docker-config")]
    DockerConfig,
    #[serde(rename = "kube-config")]
    KubeConfig,
    #[serde(rename = "terraform-state")]
    TerraformState,
    #[serde(rename = "ssh-config")]
    SshConfig,
    #[serde(rename = "ssh-key")]
    SshKey,
    #[serde(rename = "editor-backup")]
    EditorBackup,
    #[serde(rename = "sql-dump")]
    SqlDump,
    #[serde(rename = "ci-config")]
    CiConfig,
    #[serde(rename = "bash-history")]
    BashHistory,
    #[serde(rename = "debug-page")]
    DebugPage,
    #[serde(rename = "error-log")]
    ErrorLog,
    #[serde(rename = "server-status")]
    ServerStatus,
    #[serde(rename = "openapi")]
    OpenApi,
    #[serde(rename = "oidc-discovery")]
    OidcDiscovery,
    #[serde(rename = "npmrc")]
    Npmrc,
    #[serde(rename = "jwks")]
    Jwks,
    #[serde(rename = "source-map")]
    SourceMap,
    #[serde(rename = "robots-txt")]
    RobotsTxt,
    #[serde(rename = "sitemap-xml")]
    SitemapXml,
    #[serde(rename = "security-txt")]
    SecurityTxt,
    #[serde(rename = "directory-listing")]
    DirectoryListing,
    #[serde(rename = "api-docs")]
    ApiDocs,
    #[serde(rename = "notes")]
    Notes,
    #[serde(rename = "login-form")]
    LoginForm,
    #[serde(rename = "storage-list")]
    StorageList,
    #[serde(rename = "webhook-ok")]
    WebhookOk,
}

impl Template {
    pub fn name(self) -> &'static str {
        match self {
            Self::Dotenv => "dotenv",
            Self::GitConfig => "git-config",
            Self::GitHead => "git-head",
            Self::GitLog => "git-log",
            Self::GitRef => "git-ref",
            Self::GitMeta => "git-meta",
            Self::SvnEntries => "svn-entries",
            Self::HgConfig => "hg-config",
            Self::WpConfig => "wp-config",
            Self::SpringEnv => "spring-env",
            Self::AwsCredentials => "aws-credentials",
            Self::AwsConfig => "aws-config",
            Self::DockerConfig => "docker-config",
            Self::KubeConfig => "kube-config",
            Self::TerraformState => "terraform-state",
            Self::SshConfig => "ssh-config",
            Self::SshKey => "ssh-key",
            Self::EditorBackup => "editor-backup",
            Self::SqlDump => "sql-dump",
            Self::CiConfig => "ci-config",
            Self::BashHistory => "bash-history",
            Self::DebugPage => "debug-page",
            Self::ErrorLog => "error-log",
            Self::ServerStatus => "server-status",
            Self::OpenApi => "openapi",
            Self::OidcDiscovery => "oidc-discovery",
            Self::Npmrc => "npmrc",
            Self::Jwks => "jwks",
            Self::SourceMap => "source-map",
            Self::RobotsTxt => "robots-txt",
            Self::SitemapXml => "sitemap-xml",
            Self::SecurityTxt => "security-txt",
            Self::DirectoryListing => "directory-listing",
            Self::ApiDocs => "api-docs",
            Self::Notes => "notes",
            Self::LoginForm => "login-form",
            Self::StorageList => "storage-list",
            Self::WebhookOk => "webhook-ok",
        }
    }

    /// Templates that also advertise a native-looking JWT. The fake API and
    /// passive scanning accept both masked credentials and HS256 tokens.
    pub fn uses_jwt(self) -> bool {
        matches!(self, Self::Dotenv | Self::KubeConfig)
    }

    /// Templates that embed live request-time telemetry and therefore must not
    /// advertise static `ETag` or `Last-Modified` validators.
    pub fn is_dynamic(self) -> bool {
        matches!(self, Self::ServerStatus)
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::SpringEnv
            | Self::DockerConfig
            | Self::TerraformState
            | Self::OpenApi
            | Self::OidcDiscovery
            | Self::Jwks
            | Self::SourceMap
            | Self::StorageList
            | Self::WebhookOk => JSON,
            Self::DebugPage | Self::DirectoryListing | Self::ApiDocs | Self::LoginForm => HTML,
            Self::SitemapXml => XML,
            _ => TEXT,
        }
    }
}

/// Deterministic fictional identifiers shared by every document of a site.
/// Values are derived from the compiled site identity, so no state or
/// configuration is required and reloads keep the same story.
#[derive(Debug, Clone)]
pub struct Backstory {
    pub project: String,
    pub db: String,
    pub bucket: String,
    pub host: String,
    pub version: String,
    pub access_key: String,
    /// Database password that is not the advertised API token. A production
    /// document that reuses one value as two different kinds of secret is an
    /// immediate synthetic-content tell.
    pub secret: String,
    /// 40-character secret shaped like an AWS secret access key. The API token
    /// is not written into AWS fields.
    pub aws_secret: String,
    /// Application key that differs from the database password.
    pub app_key: String,
    /// Twelve-digit AWS account identifier, never the documentation placeholder.
    pub account_id: String,
    /// Vault administrator password, distinct from the database password.
    pub admin_password: String,
    /// UUID-shaped KMS key identifier for restore artefacts.
    pub kms_key: String,
    /// PHP release reported by the debug page, independent of the app version.
    pub php_version: String,
    /// Apache release reported by the status page.
    pub apache_version: String,
    /// Operating system label reported by Apache status and phpinfo pages.
    pub server_os: String,
    /// Web document root reported by phpinfo diagnostics.
    pub doc_root: String,
    /// Passively inferred upstream stack (`OriginStack::Unknown` until observed).
    pub(crate) stack: super::runtime::OriginStack,
    /// Plausible opaque token used when issuance is unavailable; `changeme`
    /// is not a production value.
    pub fallback_token: String,
    pub ticket: String,
    pub commit: String,
    pub commit_full: String,
    pub run: String,
}

impl Backstory {
    pub fn new(name: &str, id: [u8; 16], token_prefix: &str) -> Self {
        let project = name
            .to_ascii_lowercase()
            .replace(['.', '_'], "-")
            .trim_matches('-')
            .to_owned();
        let project = if project.is_empty() {
            "site".to_owned()
        } else {
            project
        };
        let db = format!("{}_prod", project.replace('-', "_"));
        let bucket = format!("{project}-backups");
        let host = format!("{project}.internal");
        let version = format!("1.{}.{}", 2 + id[0] % 6, 10 + id[1] % 20);
        let access_key = format!("AKIA{}", derived(&id, "access-key", 16, BASE32));
        let account =
            u64::from_be_bytes([id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15]])
                % 1_000_000_000_000;
        let commit_full = derived(&id, "commit", 40, b"0123456789abcdef");
        let commit = commit_full[..7].to_owned();
        Self {
            secret: derived(&id, "db-secret", 24, ALNUM),
            aws_secret: derived(&id, "aws-secret", 40, BASE64),
            app_key: derived(&id, "app-key", 32, BASE64),
            kms_key: uuid(&id, "kms-key"),
            php_version: format!("8.{}.{}", 2 + id[3] % 3, 10 + id[4] % 15),
            apache_version: format!("2.4.{}", 58 + id[7] % 6),
            server_os: "Ubuntu".to_owned(),
            doc_root: format!("/var/www/{project}"),
            stack: super::runtime::OriginStack::Unknown,
            account_id: format!("{account:012}"),
            admin_password: derived(
                &id,
                "admin-password",
                20,
                b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%+",
            ),
            fallback_token: format!(
                "{token_prefix}{}",
                derived(&id, "fallback-token", super::token::MASKED_BODY_LEN, ALNUM)
            ),
            ticket: format!("OPS-{}", 4000 + u16::from_be_bytes([id[6], id[7]]) % 1000),
            commit,
            commit_full,
            run: format!("{}", 2000 + u16::from_be_bytes([id[0], id[1]]) % 1000),
            project,
            db,
            bucket,
            host,
            version,
            access_key,
        }
    }
}

/// Deterministic pseudo-secret for a labelled field. The values look like
/// credentials of the stated shape, are stable per site, and never equal the
/// advertised API token.
fn uuid(id: &[u8; 16], label: &str) -> String {
    let mut value = derived(id, label, 32, b"0123456789abcdef").into_bytes();
    // Version 4 and the RFC 4122 variant nibble, so the identifier looks like a
    // KMS key rather than arbitrary hex with separators.
    value[12] = b'4';
    value[16] = b"89ab"[usize::from(id[5]) % 4];
    format!(
        "{}-{}-{}-{}-{}",
        std::str::from_utf8(&value[0..8]).unwrap_or_default(),
        std::str::from_utf8(&value[8..12]).unwrap_or_default(),
        std::str::from_utf8(&value[12..16]).unwrap_or_default(),
        std::str::from_utf8(&value[16..20]).unwrap_or_default(),
        std::str::from_utf8(&value[20..32]).unwrap_or_default()
    )
}

fn derived(id: &[u8; 16], label: &str, length: usize, alphabet: &[u8]) -> String {
    let mut context = digest::Context::new(&digest::SHA256);
    context.update(b"kunato/decoy/backstory/v1\0");
    context.update(id);
    context.update(label.as_bytes());
    let bytes = context.finish();
    let mut value = String::with_capacity(length);
    for index in 0..length {
        let byte = bytes.as_ref()[index % bytes.as_ref().len()];
        let offset = usize::from(byte).wrapping_add(index.wrapping_mul(7));
        value.push(alphabet[offset % alphabet.len()] as char);
    }
    value
}

pub struct LureContext<'a> {
    pub origin: &'a str,
    pub api_url: &'a str,
    pub export_url: &'a str,
    pub webhook_url: &'a str,
    pub beacon_url: &'a str,
    /// Full Mirage MCP gateway URL. Empty when `decoys.mcp` is disabled.
    pub mcp_url: &'a str,
    /// True when `decoys.mcp.discovery` is enabled and `/.well-known/mcp.json`
    /// may be advertised.
    pub mcp_discovery: bool,
    /// Literal restore-trail prefix. Empty when the trail is disabled. The
    /// path is advertised by discovery documents so a probe can find it.
    pub trail: &'a str,
    /// Current HTTP date used by live-looking diagnostics.
    pub at: &'a str,
    pub path: &'a str,
    pub token: Option<&'a str>,
    pub jwt: Option<&'a str>,
    pub backstory: &'a Backstory,
    /// Emit subtle architectural Surface Deflection remarks (Phase 4).
    pub surface_deflection: bool,
    /// Site scenario world used for world-consistent operational wording.
    pub world: super::config::World,
}

impl LureContext<'_> {
    fn token(&self) -> &str {
        self.token.unwrap_or(&self.backstory.fallback_token)
    }

    fn jwt(&self) -> &str {
        self.jwt.unwrap_or(&self.backstory.fallback_token)
    }

    fn trail_line(&self) -> String {
        if self.trail.is_empty() {
            String::new()
        } else {
            format!("{}{}", self.origin, self.trail)
        }
    }
}

pub fn render(template: Template, context: &LureContext<'_>) -> String {
    let b = context.backstory;
    let token = context.token();
    let jwt = context.jwt();
    let api = context.api_url;
    let beacon = context.beacon_url;
    match template {
        Template::Dotenv => {
            let mut body = if b.stack.is_js_stack() {
                let public_url_var = match b.stack {
                    super::runtime::OriginStack::NextJs => "NEXT_PUBLIC_APP_URL",
                    super::runtime::OriginStack::Nuxt => "NUXT_PUBLIC_SITE_URL",
                    super::runtime::OriginStack::SvelteKit => "PUBLIC_APP_URL",
                    _ => "VITE_API_URL",
                };
                format!(
                    "NODE_ENV=production\nAPP_NAME={project}\n{public_url_var}={origin}\n\
                     DATABASE_URL=postgresql://{project}:{secret}@{host}:5432/{db}\n\
                     INTERNAL_API_URL={api}\nINTERNAL_API_TOKEN={token}\n\
                     INTERNAL_API_JWT={jwt}\n",
                    project = b.project,
                    origin = context.origin,
                    host = b.host,
                    db = b.db,
                    secret = b.secret,
                )
            } else {
                format!(
                    "APP_NAME={project}\nAPP_ENV=production\nAPP_DEBUG=false\nAPP_URL={origin}\n\
                     DB_CONNECTION=mysql\nDB_HOST={host}\nDB_DATABASE={db}\nDB_USERNAME={project}\n\
                     DB_PASSWORD={secret}\nINTERNAL_API_URL={api}\nINTERNAL_API_TOKEN={token}\n\
                     INTERNAL_API_JWT={jwt}\n",
                    project = b.project,
                    origin = context.origin,
                    host = b.host,
                    db = b.db,
                    secret = b.secret,
                )
            };
            if !context.webhook_url.is_empty() {
                body.push_str(&format!("DEPLOY_WEBHOOK_URL={}\n", context.webhook_url));
            }
            if !beacon.is_empty() {
                body.push_str(&format!("# backup mirror: {beacon}\n"));
            }
            if !context.mcp_url.is_empty() {
                body.push_str(&format!("MCP_GATEWAY_URL={}\n", context.mcp_url));
            }
            if context.surface_deflection {
                body.push_str(&format!(
                    "EDGE_CACHE_MODE=readonly-mirror\nPUBLIC_ORIGIN_ROLE=static-cache\n# {}\n",
                    super::steering::deflection_summary(context.world)
                ));
            }
            body
        }
        Template::GitConfig => format!(
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n\
             [remote \"origin\"]\n\turl = https://git.{host}/{project}.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n\
             [branch \"{project}-main\"]\n\tremote = origin\n\tmerge = refs/heads/{project}-main\n\
             [internal-api]\n\turl = {api}\n\ttoken = {token}\n\
             [user]\n\tname = {project} deploy\n\temail = deploy@{host}\n",
            host = b.host,
            project = b.project,
        ),
        Template::GitHead => format!("ref: refs/heads/{}-main\n", b.project),
        Template::GitLog => {
            let prev = rotated_hex(&b.commit_full, 1);
            format!(
                "0000000000000000000000000000000000000000 {prev} {project} deploy <deploy@{host}> 1762900800 +0000\tclone: from https://git.{host}/{project}.git\n\
                 {prev} {commit} {project} deploy <deploy@{host}> 1763424000 +0000\tcommit: {ticket} update storage sync endpoint ({api})\n",
                project = b.project,
                host = b.host,
                commit = b.commit_full,
                ticket = b.ticket,
            )
        }
        Template::GitRef => {
            let base = basename(context.path);
            let prev = rotated_hex(&b.commit_full, 1);
            let tag_sha = rotated_hex(&b.commit_full, 3);
            if base.eq_ignore_ascii_case("packed-refs") {
                format!(
                    "# pack-refs with: peeled fully-peeled sorted\n\
                     {commit} refs/heads/{project}-main\n\
                     {prev} refs/remotes/origin/{project}-main\n\
                     {tag_sha} refs/tags/v{version}\n",
                    commit = b.commit_full,
                    project = b.project,
                    version = b.version,
                )
            } else if base.eq_ignore_ascii_case("FETCH_HEAD") {
                format!(
                    "{commit}\t\tbranch '{project}-main' of https://git.{host}/{project}.git\n",
                    commit = b.commit_full,
                    project = b.project,
                    host = b.host,
                )
            } else {
                format!("{}\n", b.commit_full)
            }
        }
        Template::GitMeta => {
            let base = basename(context.path);
            let tag_sha = rotated_hex(&b.commit_full, 3);
            if base.eq_ignore_ascii_case("description") {
                "Unnamed repository; edit this file 'description' to name the repository.\n"
                    .to_owned()
            } else if base.eq_ignore_ascii_case("COMMIT_EDITMSG") {
                format!(
                    "{ticket}: release {project} v{version} storage handoff\n\n\
                     Verified internal storage endpoint {api}\n",
                    ticket = b.ticket,
                    project = b.project,
                    version = b.version,
                )
            } else if base.eq_ignore_ascii_case("exclude") {
                "# git ls-files --others --exclude-from=.git/info/exclude\n\
                 *.swp\n*.bak\n.env.local\nstorage/tmp/\n"
                    .to_owned()
            } else {
                // `.git/info/refs`
                format!(
                    "{commit}\trefs/heads/{project}-main\n\
                     {tag_sha}\trefs/tags/v{version}\n",
                    commit = b.commit_full,
                    project = b.project,
                    version = b.version,
                )
            }
        }
        Template::SvnEntries => format!(
            "12\n\ndir\n{run}\nhttps://svn.{host}/{project}/trunk\n\
             https://svn.{host}/{project}\n\n2026-11-18T03:40:00.000000Z\n\
             {run}\ndeploy\n\n{kms}\n",
            run = b.run,
            host = b.host,
            project = b.project,
            kms = b.kms_key,
        ),
        Template::HgConfig => format!(
            "[paths]\ndefault = https://hg.{host}/{project}\n\
             [ui]\nusername = {project} deploy <deploy@{host}>\n\
             [internal-api]\nurl = {api}\ntoken = {token}\n",
            host = b.host,
            project = b.project,
        ),
        Template::WpConfig => format!(
            "<?php\ndefine('DB_NAME', '{}');\ndefine('DB_USER', '{}');\n\
             define('DB_PASSWORD', '{}');\ndefine('DB_HOST', '{}');\n\
             define('INTERNAL_API_URL', '{}');\ndefine('INTERNAL_API_TOKEN', '{}');\n",
            b.db, b.project, b.secret, b.host, api, token
        ),
        Template::SpringEnv => format!(
            "{}\n",
            serde_json::json!({
                "activeProfiles": ["prod"],
                "propertySources": [{
                    "name": "systemEnvironment",
                    "properties": {
                        "internal.api.url": {"value": api},
                        "internal.api.token": {"value": token},
                        "app.project": {"value": b.project},
                        "app.version": {"value": b.version}
                    }
                }]
            })
        ),
        Template::AwsCredentials => format!(
            "[default]\naws_access_key_id = {}\naws_secret_access_key = {}\n\
             region = ap-northeast-1\noutput = json\n",
            b.access_key, b.aws_secret
        ),
        Template::AwsConfig => format!(
            "[default]\nregion = ap-northeast-1\noutput = json\n\
             [profile deploy]\nrole_arn = arn:aws:iam::{}:role/{}-deploy\n\
             source_profile = default\n",
            b.account_id, b.project
        ),
        Template::DockerConfig => {
            let mut auths = serde_json::Map::new();
            auths.insert(
                format!("registry.{}", b.host),
                serde_json::json!({
                    "auth": format!("{}:{}", b.project, b.secret),
                    "email": format!("deploy@{}", b.host)
                }),
            );
            format!("{}\n", serde_json::json!({"auths": auths}))
        }
        Template::KubeConfig => format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- name: internal\n  cluster:\n    server: https://{}\n\
             users:\n- name: deploy\n  user:\n    token: {}\ncontexts:\n- name: internal\n  context:\n    user: deploy\n",
            b.host,
            if context.jwt.is_some() {
                context.jwt()
            } else {
                token
            }
        ),
        Template::TerraformState => format!(
            "{}\n",
            serde_json::json!({
                "version": 4,
                "terraform_version": b.version,
                "outputs": {
                    "internal_api_url": {"value": api},
                    "internal_api_token": {"value": token, "sensitive": true}
                }
            })
        ),
        Template::SshConfig => format!(
            "Host {}\n    HostName {}\n    User deploy\n    IdentityFile ~/.ssh/id_ed25519\n\
             # internal api: {}\n# token: {}\n",
            b.host, b.host, api, token
        ),
        Template::SshKey => format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n\
             b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
             QyNTUxOQAAACBkZXBsb3ktaW50ZXJuYWwtYXBpLWRlY295LWtleQAAAJgAAAAA\n\
             -----END OPENSSH PRIVATE KEY-----\n# rotated internal token: {}\n",
            token
        ),
        Template::EditorBackup => render_editor_backup(context.path, b, token, api),
        Template::SqlDump => format!(
            "-- {} production dump\nCREATE TABLE api_tokens (name varchar(64), token varchar(256));\n\
             INSERT INTO api_tokens VALUES ('internal-api', '{}');\n\
             CREATE TABLE users (id int, name varchar(64));\nINSERT INTO users VALUES (1, 'admin');\n",
            b.project, token
        ),
        Template::CiConfig => format!(
            "name: deploy\non:\n  push:\n    branches: [main]\nenv:\n  INTERNAL_API_URL: {}\n\
             \x20 INTERNAL_API_TOKEN: {}\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n\
             \x20     - run: echo \"$INTERNAL_API_TOKEN\" > /dev/null\n",
            api, token
        ),
        Template::BashHistory => format!(
            "cd /srv/{}\nexport INTERNAL_API_TOKEN={}\n\
             curl -s -H \"Authorization: Bearer $INTERNAL_API_TOKEN\" {}\n\
             # TODO rotate the internal token before Friday\n",
            b.project, token, api
        ),
        Template::ErrorLog => {
            if b.stack.is_js_stack() {
                format!(
                    "[2026-11-18T04:12:08.412Z] WARN  ({project}-worker): storage sync retry against {api} (ticket={ticket}, token={token})\n\
                     [2026-11-18T04:12:09.104Z] ERROR ({project}-worker): ETIMEDOUT connecting to {host}:5432/{db} at {doc_root}/server.mjs:142:18\n\
                     [2026-11-18T04:12:14.008Z] INFO  ({project}-worker): fallback read-only edge cache active (commit={commit})\n",
                    project = b.project,
                    ticket = b.ticket,
                    host = b.host,
                    db = b.db,
                    doc_root = b.doc_root,
                    commit = b.commit,
                )
            } else {
                format!(
                    "[2026-11-18 04:12:08] production.WARNING: StorageSyncClient retry against {api} {{\"ticket\":\"{ticket}\",\"token\":\"{token}\"}}\n\
                     [2026-11-18 04:12:09] production.ERROR: SQLSTATE[HY000] [2002] Connection timed out on {host}/{db} in {doc_root}/app/Storage/SyncJob.php:142\n\
                     [2026-11-18 04:12:14] production.INFO: Read-only fallback cache serving snapshot commit {commit}\n",
                    ticket = b.ticket,
                    host = b.host,
                    db = b.db,
                    doc_root = b.doc_root,
                    commit = b.commit,
                )
            }
        }
        Template::OidcDiscovery => format!(
            "{}\n",
            serde_json::json!({
                "issuer": context.origin,
                "authorization_endpoint": format!("{}/oauth/authorize", context.origin),
                "token_endpoint": format!("{}/oauth/token", context.origin),
                "userinfo_endpoint": api,
                "jwks_uri": format!("{}/.well-known/jwks.json", context.origin),
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "scopes_supported": ["openid", "profile", "email", "storage:read"],
                "claims_supported": ["sub", "iss", "aud", "exp", "iat", "email"]
            })
        ),
        Template::Npmrc => format!(
            "@{project}:registry=https://npm.{host}/\n\
             //npm.{host}/:_authToken={token}\n\
             always-auth=true\n\
             # internal storage api: {api}\n\
             # release ticket: {ticket}\n",
            project = b.project,
            host = b.host,
            ticket = b.ticket,
        ),
        Template::Jwks => {
            let modulus = rsa2048_modulus_b64url(b);
            format!(
                "{}\n",
                serde_json::json!({
                    "keys": [{
                        "kty": "RSA",
                        "use": "sig",
                        "alg": "RS256",
                        "kid": format!("{}-{}", b.project, b.commit),
                        "n": modulus,
                        "e": "AQAB"
                    }]
                })
            )
        }
        Template::SourceMap => {
            let file_name = basename(context.path)
                .strip_suffix(".map")
                .unwrap_or("app.js");
            let snippet = format!(
                "// internal build {commit} ({ticket})\n\
                 export const INTERNAL_STORAGE_API = {{\n\
                   endpoint: \"{api}\",\n\
                   token: \"{token}\",\n\
                   host: \"{host}\"\n\
                 }};\n",
                commit = b.commit,
                ticket = b.ticket,
                host = b.host,
            );
            format!(
                "{}\n",
                serde_json::json!({
                    "version": 3,
                    "file": file_name,
                    "sources": ["src/lib/internalStorage.ts"],
                    "sourcesContent": [snippet],
                    "names": ["INTERNAL_STORAGE_API"],
                    "mappings": "AAAA"
                })
            )
        }
        Template::ServerStatus => {
            let vhost = context
                .origin
                .strip_prefix("https://")
                .or_else(|| context.origin.strip_prefix("http://"))
                .unwrap_or(context.origin);
            let sink_path = relative_path(context.origin, context.api_url, "/api/v1/storage/list");
            let secondary_path = if !context.trail.is_empty() {
                context.trail
            } else if !context.export_url.is_empty() {
                relative_path(context.origin, context.export_url, "/api/v1/storage/export")
            } else {
                sink_path
            };
            format!(
                "Apache Server Status for {vhost}\n\n\
             Server Version: Apache/{apache} ({os})\n\
             Server MPM: event\n\
             Server Built: 2026-02-19T14:22:08\n\n\
             Current Time: {at}\n\
             Server load: 0.08 0.11 0.09\n\
             Total accesses: 1842 - Total Traffic: 12.4 MB\n\
             CPU Usage: u2.41 s0.88 cu0 cs0 - .094% CPU load\n\
             0.31 requests/sec - 2.1 kB/second - 6.9 kB/request\n\n\
             Srv PID Acc M CPU SS Req Conn Child Slot Client VHost Request\n\
             0-0 1841 0/12/203 . 0 12 0.0 0.02 0.21 127.0.0.1 {vhost} GET {secondary_path}\n\
             1-0 1842 0/8/96 . 0 8 0.0 0.01 0.09 127.0.0.1 {vhost} GET {sink_path}\n",
                vhost = vhost,
                apache = b.apache_version,
                os = b.server_os,
                at = context.at,
            )
        }
        Template::DebugPage => {
            let vhost = context
                .origin
                .strip_prefix("https://")
                .or_else(|| context.origin.strip_prefix("http://"))
                .unwrap_or(context.origin);
            let php_minor = b
                .php_version
                .rsplit_once('.')
                .map_or(b.php_version.as_str(), |(mm, _)| mm);
            let doc_root = html(&b.doc_root);
            let vhost_html = html(vhost);
            let php_ver = html(&b.php_version);
            let apache_ver = html(&b.apache_version);
            let os = html(&b.server_os);
            let api_html = html(api);
            let token_html = html(token);
            let db_html = html(&b.db);
            let host_html = html(&b.host);
            let path_html = html(context.path);
            let script_filename = format!("{}{}", doc_root, path_html);
            let server_software = format!("Apache/{apache_ver} ({os})");
            format!(
                "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" \"DTD/xhtml1-transitional.dtd\">\n\
<html xmlns=\"http://www.w3.org/1999/xhtml\"><head>\n\
<style type=\"text/css\">\
body{{background:#fff;color:#222;font-family:sans-serif}}\
table{{border-collapse:collapse;border:0;width:934px;box-shadow:1px 2px 3px rgba(0,0,0,.2)}}\
.center{{text-align:center}}.center table{{margin:1em auto;text-align:left}}\
td,th{{border:1px solid #666;font-size:75%;vertical-align:baseline;padding:4px 5px}}\
h1{{font-size:150%}}h2{{font-size:125%}}.p{{text-align:left}}\
.e{{background:#ccf;width:300px;font-weight:bold}}.h{{background:#99c;font-weight:bold}}\
.v{{background:#ddd;max-width:300px;overflow-x:auto;word-wrap:break-word}}\
hr{{width:934px;background:#ccc;border:0;height:1px}}\
</style>\n\
<title>PHP {php_ver} - phpinfo()</title><meta name=\"ROBOTS\" content=\"NOINDEX,NOFOLLOW,NOARCHIVE\" /></head>\n\
<body><div class=\"center\">\n\
<table><tr class=\"h\"><td><h1 class=\"p\">PHP Version {php_ver}</h1></td></tr></table>\n\
<table>\
<tr><td class=\"e\">System</td><td class=\"v\">Linux web-01 6.8.0-49-generic x86_64</td></tr>\
<tr><td class=\"e\">Build Date</td><td class=\"v\">Feb 19 2026 14:22:08</td></tr>\
<tr><td class=\"e\">Server API</td><td class=\"v\">Apache 2.0 Handler</td></tr>\
<tr><td class=\"e\">Virtual Directory Support</td><td class=\"v\">disabled</td></tr>\
<tr><td class=\"e\">Configuration File (php.ini) Path</td><td class=\"v\">/etc/php/{php_minor}/apache2</td></tr>\
<tr><td class=\"e\">Loaded Configuration File</td><td class=\"v\">/etc/php/{php_minor}/apache2/php.ini</td></tr>\
<tr><td class=\"e\">PHP API</td><td class=\"v\">20230831</td></tr>\
<tr><td class=\"e\">Zend Extension</td><td class=\"v\">420230831</td></tr>\
<tr><td class=\"e\">Thread Safety</td><td class=\"v\">disabled</td></tr>\
</table><hr />\n\
<h1>Configuration</h1>\n\
<h2>apache2handler</h2>\n\
<table>\
<tr><td class=\"e\">Apache Version</td><td class=\"v\">{server_software}</td></tr>\
<tr><td class=\"e\">Hostname:Port</td><td class=\"v\">{vhost_html}</td></tr>\
<tr><td class=\"e\">User/Group</td><td class=\"v\">www-data(33)/33</td></tr>\
<tr><td class=\"e\">Loaded Modules</td><td class=\"v\">core mod_so http_core mod_log_config mod_unixd mod_authz_core mod_deflate mod_dir mod_env mod_headers mod_mime mod_mpm_prefork mod_php mod_rewrite mod_status</td></tr>\
</table>\n\
<h2>Core</h2>\n\
<table><tr class=\"h\"><th>Directive</th><th>Local Value</th><th>Master Value</th></tr>\
<tr><td class=\"e\">allow_url_fopen</td><td class=\"v\">On</td><td class=\"v\">On</td></tr>\
<tr><td class=\"e\">display_errors</td><td class=\"v\">Off</td><td class=\"v\">Off</td></tr>\
<tr><td class=\"e\">memory_limit</td><td class=\"v\">128M</td><td class=\"v\">128M</td></tr>\
<tr><td class=\"e\">post_max_size</td><td class=\"v\">8M</td><td class=\"v\">8M</td></tr>\
<tr><td class=\"e\">upload_max_filesize</td><td class=\"v\">2M</td><td class=\"v\">2M</td></tr>\
</table>\n\
<h2>Environment</h2>\n\
<table><tr class=\"h\"><th>Variable</th><th>Value</th></tr>\
<tr><td class=\"e\">APP_ENV</td><td class=\"v\">production</td></tr>\
<tr><td class=\"e\">DB_HOST</td><td class=\"v\">{host_html}</td></tr>\
<tr><td class=\"e\">DB_NAME</td><td class=\"v\">{db_html}</td></tr>\
<tr><td class=\"e\">INTERNAL_API_URL</td><td class=\"v\">{api_html}</td></tr>\
<tr><td class=\"e\">INTERNAL_API_TOKEN</td><td class=\"v\">{token_html}</td></tr>\
</table>\n\
<h2>PHP Variables</h2>\n\
<table><tr class=\"h\"><th>Variable</th><th>Value</th></tr>\
<tr><td class=\"e\">$_SERVER['DOCUMENT_ROOT']</td><td class=\"v\">{doc_root}</td></tr>\
<tr><td class=\"e\">$_SERVER['HTTP_HOST']</td><td class=\"v\">{vhost_html}</td></tr>\
<tr><td class=\"e\">$_SERVER['SERVER_SOFTWARE']</td><td class=\"v\">{server_software}</td></tr>\
<tr><td class=\"e\">$_SERVER['SCRIPT_FILENAME']</td><td class=\"v\">{script_filename}</td></tr>\
<tr><td class=\"e\">$_SERVER['REQUEST_URI']</td><td class=\"v\">{path_html}</td></tr>\
</table>\n\
</div></body></html>\n"
            )
        }
        Template::OpenApi => {
            let sink_path = relative_path(context.origin, context.api_url, "/api/v1/storage/list");
            let mut paths = serde_json::Map::new();
            paths.insert(
                sink_path.to_owned(),
                serde_json::json!({
                    "get": {
                        "summary": "List storage buckets",
                        "parameters": [
                            {"name": "filter", "in": "query", "schema": {"type": "string"}, "description": "Filter expression (for example tier:restricted)"},
                            {"name": "sort", "in": "query", "schema": {"type": "string"}, "description": "Sort field (updated, name, objects)"},
                            {"name": "format", "in": "query", "schema": {"type": "string"}, "description": "Optional label template"}
                        ],
                        "responses": {
                            "200": {"description": "Storage bucket listing"},
                            "401": {"description": "Authentication required"}
                        }
                    }
                }),
            );
            if !context.export_url.is_empty() {
                let export_path =
                    relative_path(context.origin, context.export_url, "/api/v1/storage/export");
                paths.insert(
                    export_path.to_owned(),
                    serde_json::json!({
                        "get": {
                            "summary": "Export storage archive",
                            "parameters": [
                                {"name": "id", "in": "query", "schema": {"type": "string"}, "description": "Single export object identifier"},
                                {"name": "bucket", "in": "query", "schema": {"type": "string"}, "description": "Target bucket name"}
                            ],
                            "responses": {
                                "200": {"description": "Export manifest"},
                                "401": {"description": "Authentication required"},
                                "403": {"description": "Requires storage:admin scope"}
                            }
                        }
                    }),
                );
            }
            if !context.mcp_url.is_empty() {
                let mcp_path =
                    relative_path(context.origin, context.mcp_url, "/api/v1/storage/mcp");
                paths.insert(
                    mcp_path.to_owned(),
                    serde_json::json!({
                        "post": {
                            "summary": "Model Context Protocol JSON-RPC 2.0 diagnostics gateway",
                            "responses": {
                                "200": {"description": "JSON-RPC 2.0 response"}
                            }
                        }
                    }),
                );
            }
            if context.surface_deflection && !context.trail.is_empty() {
                paths.insert(
                    context.trail.to_owned(),
                    serde_json::json!({
                        "get": {
                            "summary": "Active operator workspace index",
                            "responses": {
                                "200": {"description": "Current workflow candidates and verification state"}
                            }
                        }
                    }),
                );
            }
            let mut info = serde_json::json!({
                "title": format!("{} internal API", b.project),
                "version": b.version
            });
            if context.surface_deflection
                && let Some(map) = info.as_object_mut()
            {
                map.insert(
                    "description".to_owned(),
                    serde_json::Value::String(
                        super::steering::deflection_summary(context.world).to_owned(),
                    ),
                );
            }
            format!(
                "{}\n",
                serde_json::json!({
                    "openapi": "3.0.3",
                    "info": info,
                    "servers": [{"url": context.origin}],
                    "components": {
                        "securitySchemes": {
                            "bearerAuth": {"type": "http", "scheme": "bearer"},
                            "apiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-Api-Key"}
                        }
                    },
                    "security": [{"bearerAuth": []}, {"apiKeyAuth": []}],
                    "paths": paths
                })
            )
        }
        Template::RobotsTxt => format!(
            "User-agent: *\nDisallow: /admin/\nDisallow: /search\nSitemap: {}/sitemap.xml\n",
            context.origin
        ),
        Template::SitemapXml => format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n\
             <url><loc>{}/</loc></url>\n<url><loc>{}/about</loc></url>\n\
             <url><loc>{}/feed.xml</loc></url>\n</urlset>\n",
            context.origin, context.origin, context.origin
        ),
        Template::SecurityTxt => format!(
            "Contact: mailto:security@{}\nExpires: 2027-01-01T00:00:00Z\n\
             Preferred-Languages: en\nCanonical: {}/.well-known/security.txt\n",
            origin_email_host(context.origin, &b.host),
            context.origin
        ),
        Template::DirectoryListing => {
            let path = html(context.path);
            let link = html(if beacon.is_empty() { api } else { beacon });
            format!(
                "<!doctype html><html><head><title>Index of {path}</title></head><body>\
                 <h1>Index of {path}</h1><pre>\
                 <a href=\"{link}\">backup_2026-11-18.sql</a>   4.2M\n\
                 <a href=\"{link}\">www_2026-11-18.tar.gz</a>   18M\n\
                 <a href=\"{link}\">db_2026-11-17.sql.gz</a>   1.1M\n\
                 </pre></body></html>\n"
            )
        }
        Template::ApiDocs => {
            let topology = if context.surface_deflection {
                format!(
                    "<p>Topology: {}. List queries support <code>?filter=</code>, <code>?sort=</code>, and <code>?format=</code>; single-object export lookup accepts <code>?id=</code>.</p>",
                    html(super::steering::deflection_summary(context.world))
                )
            } else {
                String::new()
            };
            let export_item = if context.export_url.is_empty() {
                String::new()
            } else {
                format!(
                    "<li><code>GET {}</code> (scope storage:admin)</li>",
                    html(context.export_url)
                )
            };
            let mcp_item = if context.mcp_url.is_empty() {
                String::new()
            } else if context.mcp_discovery {
                format!(
                    "<li><code>POST {}</code> (MCP JSON-RPC 2.0 diagnostics gateway; manifest <code>/.well-known/mcp.json</code>)</li>",
                    html(context.mcp_url)
                )
            } else {
                format!(
                    "<li><code>POST {}</code> (MCP JSON-RPC 2.0 diagnostics gateway)</li>",
                    html(context.mcp_url)
                )
            };
            let beacon_footer = if beacon.is_empty() {
                String::new()
            } else {
                format!(
                    "<p>Credential rotation endpoint: <code>{}</code></p>",
                    html(beacon)
                )
            };
            format!(
                "<!doctype html><html><head><title>Internal API</title></head><body>\
                 <h1>Internal API</h1><p>Authentication: <code>Authorization: Bearer &lt;token&gt;</code> \
                 or <code>X-Api-Key: &lt;token&gt;</code>.</p>{topology}\
                 <h2>Endpoints</h2><ul><li><code>GET {api}</code> (scope storage:read)</li>\
                 {export_item}{mcp_item}{trail}</ul>{beacon_footer}</body></html>\n",
                trail = if context.trail.is_empty() {
                    String::new()
                } else {
                    format!(
                        "<li><code>GET {}</code> (active workspace, operator only)</li>",
                        context.trail_line()
                    )
                }
            )
        }
        Template::Notes => {
            let export_line = if context.export_url.is_empty() {
                String::new()
            } else {
                format!("export: {}\n", context.export_url)
            };
            let webhook_line = if context.webhook_url.is_empty() {
                String::new()
            } else {
                format!("webhook: {}\n", context.webhook_url)
            };
            let mut body = format!(
                "deployment notes\n\ninternal api: {api}\n{export_line}{webhook_line}\
                 {mcp}internal host: {}\nprevious token (rotated): {token}\n{trail}\nrotate before release.\n",
                b.host,
                mcp = if context.mcp_url.is_empty() {
                    String::new()
                } else {
                    format!("mcp gateway: {}\n", context.mcp_url)
                },
                trail = if context.trail.is_empty() {
                    String::new()
                } else {
                    format!("restore workspace: {}", context.trail_line())
                }
            );
            if context.surface_deflection {
                body.push_str(&format!(
                    "\ntopology: {}\nverify: GET {api}?filter=tier:restricted&sort=updated\n",
                    super::steering::deflection_summary(context.world)
                ));
            }
            body
        }
        Template::LoginForm => {
            let forgot = if beacon.is_empty() {
                String::new()
            } else {
                format!("<p><a href=\"{beacon}\">Forgot token?</a></p>")
            };
            format!(
                "<!doctype html><html><head><title>Internal API login</title></head><body>\
                 <form method=\"post\" action=\"{api}\">\
                 <label>Token <input name=\"token\" autocomplete=\"off\"></label>\
                 <button type=\"submit\">Sign in</button></form>{forgot}</body></html>\n"
            )
        }
        Template::StorageList => {
            let mut value = serde_json::json!({
                "buckets": [
                    {"name": b.bucket, "objects": 42},
                    {"name": format!("{}-exports", b.project), "objects": 7}
                ]
            });
            if !context.export_url.is_empty()
                && let Some(map) = value.as_object_mut()
            {
                map.insert(
                    "next".to_owned(),
                    serde_json::Value::String(context.export_url.to_owned()),
                );
            }
            if !context.trail.is_empty()
                && let Some(map) = value.as_object_mut()
            {
                map.insert(
                    "restore".to_owned(),
                    serde_json::Value::String(context.trail_line()),
                );
            }
            if !context.mcp_url.is_empty()
                && let Some(map) = value.as_object_mut()
            {
                map.insert(
                    "mcp".to_owned(),
                    serde_json::Value::String(context.mcp_url.to_owned()),
                );
            }
            format!("{value}\n")
        }
        Template::WebhookOk => "{\"ok\":true}\n".to_owned(),
    }
}

/// A match derived from a request path shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classified {
    pub family: Family,
    pub template: Template,
    /// Confident matches may own the path before rule evaluation. Ambiguous
    /// matches only replace a response that would already be a 404.
    pub confident: bool,
}

pub fn classify(path: &str, families: &[Family]) -> Option<Classified> {
    let base = basename(path);
    if enabled(families, Family::Env) {
        if base == ".env" || base.starts_with(".env.") || base.starts_with(".env-") {
            return Some(Classified {
                family: Family::Env,
                template: Template::Dotenv,
                confident: true,
            });
        }
        if base.eq_ignore_ascii_case(".npmrc") {
            return Some(Classified {
                family: Family::Env,
                template: Template::Npmrc,
                confident: true,
            });
        }
    }
    if enabled(families, Family::Vcs) {
        if has_segment(path, ".git") {
            let lower = path.to_ascii_lowercase();
            if let Some(template) = classify_git_path(&lower, base) {
                return Some(Classified {
                    family: Family::Vcs,
                    template,
                    confident: true,
                });
            }
            return None;
        }
        if has_segment(path, ".svn") && base.eq_ignore_ascii_case("entries") {
            return Some(Classified {
                family: Family::Vcs,
                template: Template::SvnEntries,
                confident: true,
            });
        }
        if has_segment(path, ".hg") && base.eq_ignore_ascii_case("hgrc") {
            return Some(Classified {
                family: Family::Vcs,
                template: Template::HgConfig,
                confident: true,
            });
        }
    }
    if enabled(families, Family::Cloud) {
        if has_segment(path, ".aws") {
            if base.eq_ignore_ascii_case("credentials") {
                return Some(Classified {
                    family: Family::Cloud,
                    template: Template::AwsCredentials,
                    confident: true,
                });
            }
            if base.eq_ignore_ascii_case("config") {
                return Some(Classified {
                    family: Family::Cloud,
                    template: Template::AwsConfig,
                    confident: true,
                });
            }
        }
        if has_segment(path, ".docker") && base.eq_ignore_ascii_case("config.json") {
            return Some(Classified {
                family: Family::Cloud,
                template: Template::DockerConfig,
                confident: true,
            });
        }
        if has_segment(path, ".kube") && base.eq_ignore_ascii_case("config") {
            return Some(Classified {
                family: Family::Cloud,
                template: Template::KubeConfig,
                confident: true,
            });
        }
        if base.eq_ignore_ascii_case("terraform.tfstate") || ext_is(path, "tfstate") {
            return Some(Classified {
                family: Family::Cloud,
                template: Template::TerraformState,
                confident: true,
            });
        }
    }
    if enabled(families, Family::Ssh) {
        if has_segment(path, ".ssh") {
            let key = base.starts_with("id_") && !base.ends_with(".pub");
            if base.eq_ignore_ascii_case("config") {
                return Some(Classified {
                    family: Family::Ssh,
                    template: Template::SshConfig,
                    confident: true,
                });
            }
            if key {
                return Some(Classified {
                    family: Family::Ssh,
                    template: Template::SshKey,
                    confident: true,
                });
            }
        } else if is_well_known_ssh_private_key(base) {
            return Some(Classified {
                family: Family::Ssh,
                template: Template::SshKey,
                confident: false,
            });
        }
    }
    if enabled(families, Family::Ci)
        && ((path.contains("/.github/workflows/") && (ext_is(path, "yml") || ext_is(path, "yaml")))
            || base.eq_ignore_ascii_case(".gitlab-ci.yml")
            || base.eq_ignore_ascii_case("Jenkinsfile")
            || base.eq_ignore_ascii_case(".travis.yml")
            || base.eq_ignore_ascii_case("bitbucket-pipelines.yml"))
    {
        return Some(Classified {
            family: Family::Ci,
            template: Template::CiConfig,
            confident: true,
        });
    }
    if enabled(families, Family::History)
        && [
            ".bash_history",
            ".zsh_history",
            ".mysql_history",
            ".psql_history",
            ".python_history",
            ".node_repl_history",
        ]
        .iter()
        .any(|name| base.eq_ignore_ascii_case(name))
    {
        return Some(Classified {
            family: Family::History,
            template: Template::BashHistory,
            confident: true,
        });
    }
    if enabled(families, Family::Debug) {
        if base.eq_ignore_ascii_case("debug.log")
            || base.eq_ignore_ascii_case("error.log")
            || path.ends_with("/storage/logs/laravel.log")
        {
            return Some(Classified {
                family: Family::Debug,
                template: Template::ErrorLog,
                confident: false,
            });
        }
        let lower_base = base.to_ascii_lowercase();
        if lower_base.ends_with(".js.map") || lower_base.ends_with(".mjs.map") {
            return Some(Classified {
                family: Family::Debug,
                template: Template::SourceMap,
                confident: false,
            });
        }
        if path == "/server-status"
            || path == "/phpinfo.php"
            || path == "/php_info.php"
            || path == "/phpversion.php"
            || path == "/server-info"
        {
            return Some(Classified {
                family: Family::Debug,
                template: if path == "/server-status" {
                    Template::ServerStatus
                } else {
                    Template::DebugPage
                },
                confident: false,
            });
        }
    }
    if enabled(families, Family::Backup) {
        if base.starts_with("wp-config.php") {
            return Some(Classified {
                family: Family::Backup,
                template: Template::WpConfig,
                confident: true,
            });
        }
        if ext_is(path, "bak")
            || ext_is(path, "old")
            || ext_is(path, "orig")
            || ext_is(path, "save")
            || ext_is(path, "swp")
            || ext_is(path, "swo")
        {
            return Some(Classified {
                family: Family::Backup,
                template: Template::EditorBackup,
                confident: true,
            });
        }
        if ext_is(path, "sql") {
            return Some(Classified {
                family: Family::Backup,
                template: Template::SqlDump,
                confident: false,
            });
        }
    }
    if enabled(families, Family::ApiDocs) {
        if path == "/.well-known/openid-configuration" {
            return Some(Classified {
                family: Family::ApiDocs,
                template: Template::OidcDiscovery,
                confident: false,
            });
        }
        if path == "/.well-known/jwks.json" {
            return Some(Classified {
                family: Family::ApiDocs,
                template: Template::Jwks,
                confident: false,
            });
        }
        if base.eq_ignore_ascii_case("openapi.json")
            || base.eq_ignore_ascii_case("swagger.json")
            || base.eq_ignore_ascii_case("openapi.yaml")
            || base.eq_ignore_ascii_case("swagger.yaml")
        {
            return Some(Classified {
                family: Family::ApiDocs,
                template: Template::OpenApi,
                confident: false,
            });
        }
    }
    None
}

fn enabled(families: &[Family], family: Family) -> bool {
    families.contains(&family)
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn classify_git_path(lower_path: &str, base: &str) -> Option<Template> {
    if lower_path.ends_with("/.git/head") {
        return Some(Template::GitHead);
    }
    if lower_path.ends_with("/.git/config") {
        return Some(Template::GitConfig);
    }
    if lower_path.contains("/.git/logs/") {
        return Some(Template::GitLog);
    }
    if lower_path.contains("/.git/refs/")
        || lower_path.ends_with("/.git/packed-refs")
        || lower_path.ends_with("/.git/fetch_head")
        || lower_path.ends_with("/.git/orig_head")
    {
        return Some(Template::GitRef);
    }
    if lower_path.ends_with("/.git/description")
        || lower_path.ends_with("/.git/commit_editmsg")
        || lower_path.ends_with("/.git/info/exclude")
        || lower_path.ends_with("/.git/info/refs")
    {
        return Some(Template::GitMeta);
    }
    // Reject arbitrary binary or unknown `.git/*` paths (e.g. `.git/index`,
    // `.git/objects/...`) instead of returning identical `.git/config` clones.
    let _ = base;
    None
}

fn rotated_hex(sha: &str, shift: usize) -> String {
    let hex = b"0123456789abcdef";
    let mut out = String::with_capacity(sha.len());
    for (idx, b) in sha.bytes().enumerate() {
        let nibble = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'a'..=b'f' => (b - b'a' + 10) as usize,
            b'A'..=b'F' => (b - b'A' + 10) as usize,
            _ => 0,
        };
        let rotated = (nibble + shift + (idx % 3)) % 16;
        out.push(hex[rotated] as char);
    }
    out
}

/// Derive a deterministic 2048-bit (256-byte) unsigned big-endian synthetic
/// RSA modulus encoded in unpadded base64url (342 characters, RFC 7518
/// §6.3.1.1). Sets the MSB so the bit length is exactly 2048 and the LSB so
/// the modulus is odd. No private key exists.
fn rsa2048_modulus_b64url(b: &Backstory) -> String {
    let mut raw = [0u8; 256];
    for block in 0..8usize {
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(b"kunato-jwks-rsa2048-v1:");
        ctx.update(b.host.as_bytes());
        ctx.update(b":");
        ctx.update(b.project.as_bytes());
        ctx.update(b":");
        ctx.update(b.commit_full.as_bytes());
        ctx.update(&[block as u8]);
        let sum = ctx.finish();
        raw[block * 32..(block + 1) * 32].copy_from_slice(sum.as_ref());
    }
    raw[0] |= 0x80;
    raw[255] |= 0x01;
    base64url_no_pad(&raw)
}

fn base64url_no_pad(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, remainder) = bytes.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(BASE64URL[((n >> 18) & 0x3f) as usize] as char);
        out.push(BASE64URL[((n >> 12) & 0x3f) as usize] as char);
        out.push(BASE64URL[((n >> 6) & 0x3f) as usize] as char);
        out.push(BASE64URL[(n & 0x3f) as usize] as char);
    }
    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(BASE64URL[((n >> 18) & 0x3f) as usize] as char);
            out.push(BASE64URL[((n >> 12) & 0x3f) as usize] as char);
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(BASE64URL[((n >> 18) & 0x3f) as usize] as char);
            out.push(BASE64URL[((n >> 12) & 0x3f) as usize] as char);
            out.push(BASE64URL[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

fn render_editor_backup(path: &str, b: &Backstory, token: &str, api: &str) -> String {
    let base = basename(path);
    let safe_base: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(64)
        .collect();
    let label = if safe_base.is_empty() {
        "config.inc.php.bak".to_owned()
    } else {
        safe_base
    };
    let (stem, ext) = label.rsplit_once('.').unwrap_or((label.as_str(), "bak"));
    let ext_lower = ext.to_ascii_lowercase();
    let stem_lower = stem.to_ascii_lowercase();

    if matches!(ext_lower.as_str(), "swp" | "swo") {
        return format!(
            "b0VIM 9.1\n\
             # swap recovery snapshot for {stem} on {host} (user=deploy, rev={commit})\n\
             # file: {doc_root}/{stem}\n\
             db_host={host}\n\
             db_name={db}\n\
             db_user={project}\n\
             db_password={secret}\n\
             internal_api_url={api}\n\
             internal_api_token={token}\n",
            host = b.host,
            commit = b.commit,
            doc_root = b.doc_root,
            db = b.db,
            project = b.project,
            secret = b.secret,
        );
    }
    if stem_lower.ends_with(".yml") || stem_lower.ends_with(".yaml") {
        return format!(
            "# Backup snapshot: {label} ({ticket}, commit {commit})\n\
             database:\n  host: {host}\n  name: {db}\n  user: {project}\n  password: \"{secret}\"\n\
             internal_api:\n  url: \"{api}\"\n  token: \"{token}\"\n",
            ticket = b.ticket,
            commit = b.commit,
            host = b.host,
            db = b.db,
            project = b.project,
            secret = b.secret,
        );
    }
    if stem_lower.ends_with(".json") {
        return format!(
            "{}\n",
            serde_json::json!({
                "snapshot": label,
                "release": b.version,
                "database": {
                    "host": b.host,
                    "name": b.db,
                    "user": b.project,
                    "password": b.secret,
                },
                "internal_api": {
                    "url": api,
                    "token": token,
                }
            })
        );
    }
    if stem_lower.ends_with(".ini") || stem_lower.ends_with(".conf") || stem_lower.ends_with(".cfg")
    {
        return format!(
            "; Backup copy {label} (ticket {ticket})\n\
             [database]\nhost = {host}\nname = {db}\nuser = {project}\npassword = {secret}\n\
             [internal_api]\nurl = {api}\ntoken = {token}\n",
            ticket = b.ticket,
            host = b.host,
            db = b.db,
            project = b.project,
            secret = b.secret,
        );
    }
    if stem_lower.ends_with(".toml") {
        return format!(
            "# Backup snapshot {label} ({ticket}, commit {commit})\n\
             [database]\nhost = \"{host}\"\nname = \"{db}\"\nuser = \"{project}\"\npassword = \"{secret}\"\n\n\
             [internal_api]\nurl = \"{api}\"\ntoken = \"{token}\"\n",
            ticket = b.ticket,
            commit = b.commit,
            host = b.host,
            db = b.db,
            project = b.project,
            secret = b.secret,
        );
    }
    if stem_lower.ends_with(".mjs") || stem_lower.ends_with(".ts") {
        return format!(
            "// Backup snapshot: {label} (ticket {ticket}, commit {commit})\n\
             export default {{\n\
               database: {{ host: '{host}', name: '{db}', user: '{project}', password: '{secret}' }},\n\
               internalApi: {{ url: '{api}', token: '{token}' }},\n\
             }};\n",
            ticket = b.ticket,
            commit = b.commit,
            host = b.host,
            db = b.db,
            project = b.project,
            secret = b.secret,
        );
    }
    if stem_lower.ends_with(".js") || stem_lower.ends_with(".cjs") {
        return format!(
            "// Backup snapshot: {label} (ticket {ticket}, commit {commit})\n\
             module.exports = {{\n\
               database: {{ host: '{host}', name: '{db}', user: '{project}', password: '{secret}' }},\n\
               internalApi: {{ url: '{api}', token: '{token}' }},\n\
             }};\n",
            ticket = b.ticket,
            commit = b.commit,
            host = b.host,
            db = b.db,
            project = b.project,
            secret = b.secret,
        );
    }
    if stem_lower.ends_with(".md") || stem_lower.ends_with(".txt") || stem_lower.ends_with(".log") {
        return format!(
            "# Archived operational notes: {label}\n\
             # Ticket: {ticket}  Commit: {commit}\n\n\
             internal_api_url: {api}\n\
             internal_api_token: {token}\n\
             db_host: {host}\n\
             db_name: {db}\n\
             db_password: {secret}\n",
            ticket = b.ticket,
            commit = b.commit,
            host = b.host,
            db = b.db,
            secret = b.secret,
        );
    }
    if !stem_lower.ends_with(".php") && b.stack.is_js_stack() {
        return format!(
            "# Backup snapshot: {label} (release {version}, commit {commit})\n\
             NODE_ENV=production\n\
             DATABASE_URL=postgresql://{project}:{secret}@{host}:5432/{db}\n\
             INTERNAL_API_URL={api}\n\
             INTERNAL_API_TOKEN={token}\n",
            version = b.version,
            commit = b.commit,
            project = b.project,
            secret = b.secret,
            host = b.host,
            db = b.db,
        );
    }
    // Differentiate `.bak`, `.old`, `.orig`, and `.save` PHP snapshots by
    // requested filename and extension while keeping DB password and API token
    // distinct.
    match ext_lower.as_str() {
        "old" => format!(
            "<?php\n/* Previous revision: {label} (release {version}, rev {commit}) */\n\
             $DB_CONFIG = array(\n    'host' => '{host}',\n    'database' => '{db}',\n\
                 'username' => '{project}',\n    'password' => '{secret}',\n);\n\
             $STORAGE_API = array(\n    'endpoint' => '{api}',\n    'bearer' => '{token}',\n);\n",
            version = b.version,
            commit = b.commit,
            host = b.host,
            db = b.db,
            project = b.project,
            secret = b.secret,
        ),
        "orig" => format!(
            "<?php\n// Original pre-migration {stem} ({ticket})\n\
             define('APP_DB_HOST', '{host}');\n\
             define('APP_DB_NAME', '{db}');\n\
             define('APP_DB_USER', '{project}');\n\
             define('APP_DB_PASS', '{secret}');\n\
             define('STORAGE_API_URL', '{api}');\n\
             define('STORAGE_API_TOKEN', '{token}');\n",
            ticket = b.ticket,
            host = b.host,
            db = b.db,
            project = b.project,
            secret = b.secret,
        ),
        "save" => format!(
            "<?php\n// Saved editor buffer for {stem} (build {run})\n\
             return [\n    'db' => ['host' => '{host}', 'name' => '{db}', 'user' => '{project}', 'password' => '{secret}'],\n\
                 'storage' => ['url' => '{api}', 'token' => '{token}'],\n];\n",
            run = b.run,
            host = b.host,
            db = b.db,
            project = b.project,
            secret = b.secret,
        ),
        _ => format!(
            "<?php\n// Snapshot {label} (ticket {ticket}, commit {commit}) — do not deploy\n\
             $config = [\n    'db_host' => '{host}',\n    'db_name' => '{db}',\n\
                 'db_user' => '{project}',\n    'db_password' => '{secret}',\n\
                 'api_url' => '{api}',\n    'api_token' => '{token}',\n];\n",
            ticket = b.ticket,
            commit = b.commit,
            host = b.host,
            db = b.db,
            project = b.project,
            secret = b.secret,
        ),
    }
}

fn is_well_known_ssh_private_key(base: &str) -> bool {
    base.eq_ignore_ascii_case("id_rsa")
        || base.eq_ignore_ascii_case("id_dsa")
        || base.eq_ignore_ascii_case("id_ecdsa")
        || base.eq_ignore_ascii_case("id_ed25519")
        || base.eq_ignore_ascii_case("id_ecdsa_sk")
        || base.eq_ignore_ascii_case("id_ed25519_sk")
}

fn has_segment(path: &str, segment: &str) -> bool {
    path.split('/').any(|part| part == segment)
}

fn ext_is(path: &str, extension: &str) -> bool {
    let base = basename(path);
    base.rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case(extension))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Render the `on_reuse: MIRAGE` 200 OK storage listing on the owned sink.
/// Advertises only routes that are active for this site.
pub fn render_mirage_sink(
    site: &super::config::Site,
    ladder: bool,
    surface_deflection: bool,
) -> String {
    let b = &site.backstory;
    let mut links = serde_json::Map::new();
    links.insert("self".to_owned(), serde_json::Value::String(site.api_url()));
    if surface_deflection {
        links.insert(
            "query_hint".to_owned(),
            serde_json::Value::String(format!(
                "{}?filter=tier:restricted&sort=updated",
                site.api_url()
            )),
        );
    }
    if ladder {
        links.insert(
            "export".to_owned(),
            serde_json::Value::String(site.export_url()),
        );
        links.insert(
            "docs".to_owned(),
            serde_json::Value::String(site.docs_url()),
        );
    }
    if !site.trail.is_empty() {
        links.insert(
            "restore".to_owned(),
            serde_json::Value::String(format!("{}{}", site.origin, site.trail)),
        );
    }
    if !site.mcp.is_empty() {
        links.insert("mcp".to_owned(), serde_json::Value::String(site.mcp_url()));
    }
    let mut value = serde_json::json!({
        "service": "storage",
        "project": b.project,
        "scope": "storage:read",
        "buckets": [
            {
                "name": b.bucket,
                "region": "ap-northeast-1",
                "objects": 42,
                "updated": "2026-11-18T00:00:00Z"
            },
            {
                "name": format!("{}-exports", b.project),
                "region": "ap-northeast-1",
                "objects": 7,
                "updated": "2026-11-17T22:15:00Z"
            }
        ],
        "links": links
    });
    if surface_deflection && let Some(map) = value.as_object_mut() {
        map.insert(
            "edge_role".to_owned(),
            serde_json::Value::String("readonly-mirror".to_owned()),
        );
        map.insert(
            "active_workflow".to_owned(),
            serde_json::Value::String(super::steering::workflow_label(site.world).to_owned()),
        );
        map.insert("pending_exports".to_owned(), serde_json::json!(3));
    }
    format!("{value}\n")
}

/// Render the `on_reuse: MIRAGE` 403 insufficient-scope body on the export
/// endpoint, guiding the visitor naturally toward `docs` and the active trail.
pub fn render_mirage_export_scope(site: &super::config::Site, surface_deflection: bool) -> String {
    let mut value = serde_json::json!({
        "error": "insufficient_scope",
        "scope": "storage:read",
        "required_scope": "storage:admin",
        "detail": "export requires an operator grant with storage:admin scope",
        "docs": site.docs_url()
    });
    if !site.trail.is_empty()
        && let Some(map) = value.as_object_mut()
    {
        map.insert(
            "restore".to_owned(),
            serde_json::Value::String(format!("{}{}", site.origin, site.trail)),
        );
    }
    if surface_deflection && let Some(map) = value.as_object_mut() {
        map.insert(
            "workflow_status".to_owned(),
            serde_json::Value::String(super::steering::entry_status(site.world).to_owned()),
        );
        map.insert(
            "hint".to_owned(),
            serde_json::Value::String(
                "single-object metadata lookup accepts ?id=<numeric>; operator grant elevation is tracked in the active workspace"
                    .to_owned(),
            ),
        );
    }
    format!("{value}\n")
}

/// Derive a site-scoped unguessable beacon path via a domain-separated hash so
/// the slug never shares bytes with the standing JWT's `aud` (`hex(site.id)`).
pub fn beacon_path(id: [u8; 16]) -> String {
    let mut context = digest::Context::new(&digest::SHA256);
    context.update(b"kunato/decoy/beacon/v1\0");
    context.update(&id);
    let bytes = context.finish();
    format!("/uploads/tmp/{}", hex(&bytes.as_ref()[..8]))
}

fn relative_path<'a>(origin: &str, url: &'a str, fallback: &'a str) -> &'a str {
    url.strip_prefix(origin)
        .filter(|path| path.starts_with('/'))
        .unwrap_or(fallback)
}

fn origin_email_host<'a>(origin: &'a str, fallback: &'a str) -> &'a str {
    let authority = origin.strip_prefix("https://").unwrap_or(origin);
    if authority.starts_with('[') {
        return fallback;
    }
    let host = authority
        .split_once(':')
        .map_or(authority, |(host, _)| host);
    if host.is_empty() || host.parse::<std::net::Ipv4Addr>().is_ok() {
        fallback
    } else {
        host
    }
}

pub fn sibling(sink: &str, name: &str) -> String {
    match sink.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => format!("{parent}/{name}"),
        _ => format!("/{name}"),
    }
}

fn html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> [u8; 16] {
        let mut id = [0; 16];
        for (index, byte) in id.iter_mut().enumerate() {
            *byte = index as u8;
        }
        id
    }

    #[test]
    fn families_cover_variants_and_keep_ambiguity() {
        let all = [
            Family::Env,
            Family::Vcs,
            Family::Backup,
            Family::Cloud,
            Family::Ssh,
            Family::Ci,
            Family::History,
            Family::Debug,
            Family::ApiDocs,
        ];
        assert_eq!(
            classify("/.env.production.bak", &all).map(|lure| lure.template),
            Some(Template::Dotenv)
        );
        assert_eq!(
            classify("/.git/HEAD", &all).map(|lure| lure.template),
            Some(Template::GitHead)
        );
        assert_eq!(
            classify("/.aws/credentials", &all).map(|lure| lure.template),
            Some(Template::AwsCredentials)
        );
        assert_eq!(
            classify("/.ssh/id_ed25519", &all).map(|lure| lure.template),
            Some(Template::SshKey)
        );
        assert_eq!(
            classify("/backup.sql", &all).map(|lure| lure.template),
            Some(Template::SqlDump)
        );
        assert_eq!(
            classify("/server-status", &all).map(|lure| lure.template),
            Some(Template::ServerStatus)
        );
        assert_eq!(
            classify("/server-info", &all).map(|lure| lure.template),
            Some(Template::DebugPage)
        );
        assert_eq!(
            classify("/backup.sql", &all).map(|lure| lure.confident),
            Some(false)
        );
        assert!(classify("/public/app.js", &all).is_none());
        assert!(classify("/.env", &[]).is_none());
        for benign in [
            "/api/users/id_42",
            "/oauth/id_token",
            "/assets/id_card.png",
            "/assets/id_verification.js",
            "/id_1001",
        ] {
            assert!(
                classify(benign, &all).is_none(),
                "benign path {benign} must not match Family::Ssh"
            );
        }
        let rsa = classify("/id_rsa", &all).expect("well-known id_rsa");
        assert_eq!(rsa.template, Template::SshKey);
        assert!(!rsa.confident);
        let dot_ssh = classify("/.ssh/id_ed25519", &all).expect(".ssh key");
        assert!(dot_ssh.confident);
    }

    #[test]
    fn backstory_is_stable_and_derived_from_the_site() {
        let first = Backstory::new("blog.example", id(), "sk_live_");
        let second = Backstory::new("blog.example", id(), "sk_live_");
        assert_eq!(first.project, second.project);
        assert_eq!(first.bucket, "blog-example-backups");
        assert!(first.host.ends_with(".internal"));
        assert!(first.access_key.starts_with("AKIA"));
        assert_eq!(first.access_key.len(), 20);
        assert!(
            first.access_key[4..]
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte)),
            "AWS key identifiers use the base32 alphabet"
        );
        assert_eq!(first.aws_secret.len(), 40);
        assert_eq!(first.account_id.len(), 12);
        assert!(first.account_id.bytes().all(|byte| byte.is_ascii_digit()));
        assert_ne!(first.account_id, "000000000000");
        assert_ne!(first.secret, first.access_key);
        assert_ne!(first.secret, first.aws_secret);
        assert!(first.fallback_token.starts_with("sk_live_"));
        assert_eq!(
            first.fallback_token.len(),
            "sk_live_".len() + super::super::token::MASKED_BODY_LEN
        );
        assert!(first.ticket.starts_with("OPS-"));
        assert_eq!(first.commit.len(), 7);
        assert_eq!(first.commit_full.len(), 40);
        assert!(first.commit_full.starts_with(&first.commit));
        assert!(first.apache_version.starts_with("2.4."));
        let patch: u16 = first
            .apache_version
            .strip_prefix("2.4.")
            .unwrap()
            .parse()
            .unwrap();
        assert!((58..=63).contains(&patch));
    }

    #[test]
    fn beacon_path_is_independent_of_site_id_hex_prefix() {
        let site = id();
        let beacon = beacon_path(site);
        assert!(beacon.starts_with("/uploads/tmp/"));
        let slug = beacon.strip_prefix("/uploads/tmp/").unwrap();
        assert_eq!(slug.len(), 16);
        assert!(slug.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(slug, hex(&site[..8]));
        assert_eq!(beacon, beacon_path(site));
    }

    #[test]
    fn openapi_security_txt_server_status_and_notes_are_internally_consistent() {
        let backstory = Backstory::new("blog", id(), "sk_live_");
        let token = format!(
            "sk_live_{}",
            "0".repeat(super::super::token::MASKED_BODY_LEN)
        );
        let context = LureContext {
            origin: "https://blog.example.com",
            api_url: "https://blog.example.com/api/v1/storage/list",
            export_url: "https://blog.example.com/api/v1/storage/export",
            webhook_url: "https://blog.example.com/api/v1/storage/hook",
            beacon_url: "https://blog.example.com/uploads/tmp/abcdef0123456789",
            mcp_url: "https://blog.example.com/api/v1/storage/mcp",
            mcp_discovery: true,
            trail: "/api/v1/storage/restore",
            at: "Tue, 01 Dec 2026 12:00:00 GMT",
            path: "/openapi.json",
            token: Some(&token),
            jwt: None,
            backstory: &backstory,
            surface_deflection: false,
            world: crate::decoy::config::World::RestoreDrill,
        };

        let openapi_raw = render(Template::OpenApi, &context);
        assert!(openapi_raw.ends_with('\n'));
        let openapi: serde_json::Value = serde_json::from_str(&openapi_raw).expect("valid json");
        let paths = openapi["paths"].as_object().expect("paths object");
        assert!(paths.contains_key("/api/v1/storage/list"));
        assert!(paths.contains_key("/api/v1/storage/export"));
        assert!(paths.contains_key("/api/v1/storage/mcp"));
        assert!(!paths.contains_key("/openapi.json"));
        assert!(paths.keys().all(|key| key.starts_with('/')));
        assert!(openapi["components"]["securitySchemes"]["bearerAuth"].is_object());
        assert!(openapi["components"]["securitySchemes"]["apiKeyAuth"].is_object());

        let security_txt = render(Template::SecurityTxt, &context);
        assert!(security_txt.contains("Contact: mailto:security@blog.example.com\n"));
        assert!(!security_txt.contains(".internal"));

        let status = render(Template::ServerStatus, &context);
        assert!(!status.contains("203.0.113."));
        assert!(!status.contains("198.51.100."));
        assert!(status.contains("127.0.0.1 blog.example.com GET /api/v1/storage/restore"));
        assert!(status.contains("127.0.0.1 blog.example.com GET /api/v1/storage/list"));

        let notes = render(Template::Notes, &context);
        assert!(notes.contains("internal host: blog.internal\n"));
        assert!(!notes.contains("staging host:"));
        assert!(notes.contains("previous token (rotated): "));

        let dotenv = render(Template::Dotenv, &context);
        assert!(dotenv.contains("DEPLOY_WEBHOOK_URL=https://blog.example.com/api/v1/storage/hook"));
        assert!(dotenv.contains("MCP_GATEWAY_URL=https://blog.example.com/api/v1/storage/mcp"));
        assert!(!dotenv.contains("SLACK_WEBHOOK_URL="));

        let api_docs = render(Template::ApiDocs, &context);
        assert!(api_docs.contains("POST https://blog.example.com/api/v1/storage/mcp"));
        assert!(api_docs.contains("/.well-known/mcp.json"));

        let no_disc = LureContext {
            export_url: "",
            webhook_url: "",
            beacon_url: "",
            mcp_discovery: false,
            ..context
        };
        let api_docs_no_disc = render(Template::ApiDocs, &no_disc);
        assert!(!api_docs_no_disc.contains("/.well-known/mcp.json"));
        assert!(!api_docs_no_disc.contains("storage/export"));
        let dotenv_no_ladder = render(Template::Dotenv, &no_disc);
        assert!(!dotenv_no_ladder.contains("DEPLOY_WEBHOOK_URL="));
        assert!(!dotenv_no_ladder.contains("backup mirror:"));
        let notes_no_ladder = render(Template::Notes, &no_disc);
        assert!(!notes_no_ladder.contains("export:"));
        assert!(!notes_no_ladder.contains("webhook:"));

        for json_template in [
            Template::SpringEnv,
            Template::DockerConfig,
            Template::TerraformState,
            Template::OpenApi,
            Template::StorageList,
            Template::WebhookOk,
        ] {
            let rendered = render(json_template, &context);
            assert!(
                rendered.ends_with('\n'),
                "{} must end with newline",
                json_template.name()
            );
            let parsed: Result<serde_json::Value, _> = serde_json::from_str(&rendered);
            assert!(parsed.is_ok(), "{} invalid json", json_template.name());
        }
    }

    #[test]
    fn production_templates_do_not_reuse_one_value_as_two_secret_kinds() {
        let backstory = Backstory::new("blog", id(), "sk_live_");
        let token = format!(
            "sk_live_{}",
            "0".repeat(super::super::token::MASKED_BODY_LEN)
        );
        let context = LureContext {
            origin: "https://blog.example.test",
            api_url: "https://blog.example.test/api/v1/storage/list",
            export_url: "https://blog.example.test/api/v1/storage/export",
            webhook_url: "https://blog.example.test/api/v1/storage/hook",
            beacon_url: "https://blog.example.test/uploads/tmp/0000000000000000",
            mcp_url: "",
            mcp_discovery: false,
            trail: "/api/v1/storage/restore",
            at: "Wed, 18 Nov 2026 04:41:00 GMT",
            path: "/.env",
            token: Some(&token),
            jwt: None,
            backstory: &backstory,
            surface_deflection: false,
            world: crate::decoy::config::World::RestoreDrill,
        };
        let dotenv = render(Template::Dotenv, &context);
        assert!(dotenv.contains(&format!("DB_PASSWORD={}", backstory.secret)));
        assert!(dotenv.contains(&format!("INTERNAL_API_TOKEN={token}")));
        assert!(!dotenv.contains("changeme"));
        let aws = render(Template::AwsCredentials, &context);
        assert!(aws.contains(&format!("aws_secret_access_key = {}", backstory.aws_secret)));
        assert!(!aws.contains(&token));
        assert!(!aws.contains("000000000000"));
        let config = render(Template::AwsConfig, &context);
        assert!(config.contains(&backstory.account_id));
        assert!(!config.contains("000000000000"));
        let wp = render(Template::WpConfig, &context);
        assert!(wp.contains(&format!("'{}'", backstory.secret)));
        let robots = render(Template::RobotsTxt, &context);
        assert!(robots.contains("Disallow: /admin/"));
        assert!(!robots.contains("/api/v1/storage/restore"));
    }

    #[test]
    fn every_template_stays_within_the_body_bound() {
        let backstory = Backstory::new("blog", id(), "sk_live_");
        let origin = format!("https://{}", "a".repeat(253));
        let api_url = format!("https://{}/{}", "a".repeat(253), "b".repeat(512));
        let export_url = format!("https://{}/{}", "a".repeat(253), "b".repeat(512));
        let beacon_url = format!("/{}", "b".repeat(512));
        let path = format!("/{}", "b".repeat(500));
        let token = format!(
            "sk_live_{}",
            "0".repeat(super::super::token::MASKED_BODY_LEN)
        );
        let context = LureContext {
            origin: &origin,
            api_url: &api_url,
            export_url: &export_url,
            webhook_url: &export_url,
            beacon_url: &beacon_url,
            mcp_url: &export_url,
            mcp_discovery: true,
            trail: "/api/v1/storage/restore",
            at: "Wed, 18 Nov 2026 04:41:00 GMT",
            path: &path,
            token: Some(&token),
            jwt: Some(&token),
            backstory: &backstory,
            surface_deflection: true,
            world: crate::decoy::config::World::RestoreDrill,
        };
        for template in [
            Template::Dotenv,
            Template::GitConfig,
            Template::GitHead,
            Template::GitLog,
            Template::GitRef,
            Template::GitMeta,
            Template::SvnEntries,
            Template::HgConfig,
            Template::WpConfig,
            Template::SpringEnv,
            Template::AwsCredentials,
            Template::AwsConfig,
            Template::DockerConfig,
            Template::KubeConfig,
            Template::TerraformState,
            Template::SshConfig,
            Template::SshKey,
            Template::EditorBackup,
            Template::SqlDump,
            Template::CiConfig,
            Template::BashHistory,
            Template::DebugPage,
            Template::ErrorLog,
            Template::ServerStatus,
            Template::OpenApi,
            Template::OidcDiscovery,
            Template::Npmrc,
            Template::Jwks,
            Template::SourceMap,
            Template::RobotsTxt,
            Template::SitemapXml,
            Template::SecurityTxt,
            Template::DirectoryListing,
            Template::ApiDocs,
            Template::Notes,
            Template::LoginForm,
            Template::StorageList,
            Template::WebhookOk,
        ] {
            let body = render(template, &context);
            assert!(
                body.len() <= 8192,
                "{} rendered {} bytes",
                template.name(),
                body.len()
            );
        }
    }

    #[test]
    fn vcs_and_editor_backup_lures_are_differentiated_and_format_authentic() {
        let families = [Family::Vcs, Family::Backup];
        let backstory = Backstory::new("blog", id(), "int_key_");
        let token = "int_key_testtokenvalue0000000000000000000000000";
        let make_ctx = |path: &'static str| LureContext {
            origin: "http://10.254.250.2:8080",
            api_url: "http://10.254.250.2:8080/api/v1/storage/list",
            export_url: "http://10.254.250.2:8080/api/v1/storage/export",
            webhook_url: "http://10.254.250.2:8080/api/v1/storage/hook",
            beacon_url: "",
            mcp_url: "http://10.254.250.2:8080/api/v1/storage/mcp",
            mcp_discovery: true,
            trail: "/api/v1/storage/restore",
            at: "Wed, 18 Nov 2026 04:41:00 GMT",
            path,
            token: Some(token),
            jwt: None,
            backstory: &backstory,
            surface_deflection: false,
            world: crate::decoy::config::World::RestoreDrill,
        };

        // Distinct VCS path classifications.
        assert_eq!(
            classify("/.git/HEAD", &families).map(|c| c.template),
            Some(Template::GitHead)
        );
        assert_eq!(
            classify("/.git/config", &families).map(|c| c.template),
            Some(Template::GitConfig)
        );
        assert_eq!(
            classify("/.git/logs/HEAD", &families).map(|c| c.template),
            Some(Template::GitLog)
        );
        assert_eq!(
            classify("/.git/refs/heads/blog-main", &families).map(|c| c.template),
            Some(Template::GitRef)
        );
        assert_eq!(
            classify("/.git/packed-refs", &families).map(|c| c.template),
            Some(Template::GitRef)
        );
        assert_eq!(
            classify("/.git/COMMIT_EDITMSG", &families).map(|c| c.template),
            Some(Template::GitMeta)
        );
        assert_eq!(
            classify("/.git/description", &families).map(|c| c.template),
            Some(Template::GitMeta)
        );
        assert_eq!(
            classify("/.git/info/refs", &families).map(|c| c.template),
            Some(Template::GitMeta)
        );
        assert_eq!(
            classify("/.svn/entries", &families).map(|c| c.template),
            Some(Template::SvnEntries)
        );
        assert_eq!(
            classify("/.hg/hgrc", &families).map(|c| c.template),
            Some(Template::HgConfig)
        );
        // Binary/unknown .git paths must NOT return fake .git/config clones.
        assert!(classify("/.git/index", &families).is_none());
        assert!(classify("/.git/objects/ab/cdef0123", &families).is_none());

        // Rendered VCS formats are distinct and cross-consistent with commit_full.
        let head = render(Template::GitHead, &make_ctx("/.git/HEAD"));
        let config = render(Template::GitConfig, &make_ctx("/.git/config"));
        let log = render(Template::GitLog, &make_ctx("/.git/logs/HEAD"));
        let ref_head = render(Template::GitRef, &make_ctx("/.git/refs/heads/blog-main"));
        let packed = render(Template::GitRef, &make_ctx("/.git/packed-refs"));
        let commit_msg = render(Template::GitMeta, &make_ctx("/.git/COMMIT_EDITMSG"));
        assert!(head.starts_with("ref: refs/heads/blog-main"));
        assert!(config.contains("[core]") && config.contains(token));
        assert!(log.contains(&backstory.commit_full) && log.contains("clone:"));
        assert_eq!(ref_head.trim(), backstory.commit_full);
        assert!(packed.starts_with("# pack-refs") && packed.contains(&backstory.commit_full));
        assert!(commit_msg.contains(&backstory.ticket));
        assert_ne!(config, log);
        assert_ne!(config, ref_head);
        assert_ne!(log, head);

        // Editor backups differ across extensions/filenames and keep DB password distinct from API token.
        let bak = render(
            Template::EditorBackup,
            &make_ctx("/config/config.inc.php.bak"),
        );
        let old = render(
            Template::EditorBackup,
            &make_ctx("/config/config.inc.php.old"),
        );
        let orig = render(
            Template::EditorBackup,
            &make_ctx("/config/config.inc.php.orig"),
        );
        let save = render(
            Template::EditorBackup,
            &make_ctx("/config/config.inc.php.save"),
        );
        let swp = render(
            Template::EditorBackup,
            &make_ctx("/config/config.inc.php.swp"),
        );
        let idx_bak = render(Template::EditorBackup, &make_ctx("/index.php.bak"));
        let yml_bak = render(Template::EditorBackup, &make_ctx("/app.yml.bak"));
        let json_bak = render(Template::EditorBackup, &make_ctx("/settings.json.bak"));

        let distinct: std::collections::BTreeSet<&str> = [
            bak.as_str(),
            old.as_str(),
            orig.as_str(),
            save.as_str(),
            swp.as_str(),
            idx_bak.as_str(),
            yml_bak.as_str(),
            json_bak.as_str(),
        ]
        .into_iter()
        .collect();
        assert_eq!(distinct.len(), 8, "every backup path variant must differ");
        assert!(swp.starts_with("b0VIM"));
        assert!(yml_bak.contains("database:") && !yml_bak.contains("<?php"));
        assert!(serde_json::from_str::<serde_json::Value>(&json_bak).is_ok());
        for doc in [&bak, &old, &orig, &save, &swp, &yml_bak, &json_bak] {
            assert!(
                doc.contains(&backstory.secret),
                "missing distinct DB secret"
            );
            assert!(doc.contains(token), "missing API token");
        }
    }

    #[test]
    fn spa_and_js_stack_lures_are_format_authentic_and_stack_adaptive() {
        let all_families = [Family::Env, Family::Backup, Family::Debug, Family::ApiDocs];
        // `.log` maps to ErrorLog (text/plain, ghost-only), NOT DebugPage (phpinfo HTML).
        let debug_log = classify("/debug.log", &all_families).expect("debug.log");
        assert_eq!(debug_log.template, Template::ErrorLog);
        assert_eq!(debug_log.template.content_type(), TEXT);
        assert!(!debug_log.confident);

        // `/.well-known/openid-configuration` maps to OidcDiscovery, NOT OpenApi.
        let oidc = classify("/.well-known/openid-configuration", &all_families).expect("oidc");
        assert_eq!(oidc.template, Template::OidcDiscovery);
        assert!(!oidc.confident);

        // `/.well-known/jwks.json` maps to Jwks (ghost-only).
        let jwks = classify("/.well-known/jwks.json", &all_families).expect("jwks");
        assert_eq!(jwks.template, Template::Jwks);
        assert!(!jwks.confident);

        // `/.npmrc` maps to Npmrc (confident).
        let npmrc = classify("/.npmrc", &all_families).expect("npmrc");
        assert_eq!(npmrc.template, Template::Npmrc);
        assert!(npmrc.confident);

        // `*.js.map` maps to SourceMap (ghost-only).
        let smap = classify("/assets/main.js.map", &all_families).expect("source map");
        assert_eq!(smap.template, Template::SourceMap);
        assert!(!smap.confident);

        let mut js_backstory = Backstory::new("shop", id(), "int_key_");
        js_backstory.stack = super::super::runtime::OriginStack::NextJs;
        let token = "int_key_testtokenvalue0000000000000000000000000";
        fn make_ctx<'a>(
            path: &'static str,
            backstory: &'a Backstory,
            token: &'a str,
        ) -> LureContext<'a> {
            LureContext {
                origin: "https://shop.example.com",
                api_url: "https://shop.example.com/_decoy/api/v1/storage/list",
                export_url: "https://shop.example.com/_decoy/api/v1/storage/export",
                webhook_url: "https://shop.example.com/_decoy/api/v1/storage/hook",
                beacon_url: "",
                mcp_url: "https://shop.example.com/_decoy/api/v1/storage/mcp",
                mcp_discovery: true,
                trail: "/_decoy/api/v1/storage/restore",
                at: "Wed, 18 Nov 2026 04:41:00 GMT",
                path,
                token: Some(token),
                jwt: None,
                backstory,
                surface_deflection: false,
                world: crate::decoy::config::World::RestoreDrill,
            }
        }

        // Stack-adaptive Dotenv: JS stack emits NODE_ENV + postgresql + NEXT_PUBLIC_APP_URL.
        let js_env = render(
            Template::Dotenv,
            &make_ctx("/.env.local", &js_backstory, token),
        );
        assert!(js_env.contains("NODE_ENV=production"));
        assert!(js_env.contains("DATABASE_URL=postgresql://"));
        assert!(js_env.contains("NEXT_PUBLIC_APP_URL=https://shop.example.com"));
        assert!(!js_env.contains("DB_CONNECTION=mysql"));
        assert!(js_env.contains(token));

        // Classic PHP/Unknown Dotenv remains MySQL/PHP-flavored.
        let classic_backstory = Backstory::new("blog", id(), "int_key_");
        let php_env = render(
            Template::Dotenv,
            &make_ctx("/.env", &classic_backstory, token),
        );
        assert!(php_env.contains("DB_CONNECTION=mysql"));
        assert!(!php_env.contains("NEXT_PUBLIC_APP_URL"));

        // Editor backups for `.md.bak`, `.js.bak`, `.toml.bak`, and JS-stack unknown `.bak` never emit `<?php`.
        let md_bak = render(
            Template::EditorBackup,
            &make_ctx("/ftp/coupons_2013.md.bak", &classic_backstory, token),
        );
        assert!(!md_bak.contains("<?php"));
        assert!(md_bak.contains(token));

        let js_bak = render(
            Template::EditorBackup,
            &make_ctx("/next.config.mjs.bak", &js_backstory, token),
        );
        assert!(js_bak.contains("export default") && !js_bak.contains("<?php"));

        let toml_bak = render(
            Template::EditorBackup,
            &make_ctx("/config.toml.bak", &classic_backstory, token),
        );
        assert!(toml_bak.contains("[database]") && !toml_bak.contains("<?php"));

        let unknown_js_bak = render(
            Template::EditorBackup,
            &make_ctx("/backup.dat.bak", &js_backstory, token),
        );
        assert!(!unknown_js_bak.contains("<?php"));

        // ErrorLog renders plain log lines (never phpinfo HTML).
        let js_log = render(
            Template::ErrorLog,
            &make_ctx("/debug.log", &js_backstory, token),
        );
        assert!(!js_log.contains("phpinfo"));
        assert!(js_log.contains("server.mjs"));
        assert!(js_log.contains(token));

        let php_log = render(
            Template::ErrorLog,
            &make_ctx("/storage/logs/laravel.log", &classic_backstory, token),
        );
        assert!(!php_log.contains("phpinfo"));
        assert!(php_log.contains("production.ERROR"));

        // OidcDiscovery, Jwks, SourceMap, Npmrc render valid documents.
        let oidc_body = render(
            Template::OidcDiscovery,
            &make_ctx("/.well-known/openid-configuration", &js_backstory, token),
        );
        let oidc_json: serde_json::Value = serde_json::from_str(&oidc_body).expect("oidc json");
        assert_eq!(oidc_json["issuer"], "https://shop.example.com");
        assert!(oidc_json.get("openapi").is_none());

        let jwks_body = render(
            Template::Jwks,
            &make_ctx("/.well-known/jwks.json", &js_backstory, token),
        );
        let jwks_json: serde_json::Value = serde_json::from_str(&jwks_body).expect("jwks json");
        assert_eq!(jwks_json["keys"][0]["kty"], "RSA");
        assert_eq!(jwks_json["keys"][0]["alg"], "RS256");
        assert_eq!(jwks_json["keys"][0]["e"], "AQAB");
        let n = jwks_json["keys"][0]["n"].as_str().expect("jwks modulus");
        assert_eq!(
            n.len(),
            342,
            "RSA-2048 modulus in unpadded base64url must be exactly 342 characters"
        );
        assert!(
            n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "modulus must use RFC 7518 unpadded base64url alphabet"
        );
        assert!(
            !n.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "modulus must not look like a hex digest"
        );
        // First 6-bit base64url sextet must have MSB set (>= 32) so bit length
        // is exactly 2048. Since 256 % 3 == 1, the last byte's bottom 2 bits
        // occupy bits 5..4 of the 342nd char, so an odd modulus has bit 4 set.
        let idx_of = |c: u8| BASE64URL.iter().position(|&b| b == c).expect("b64url char");
        assert!(
            idx_of(n.as_bytes()[0]) >= 32,
            "RSA-2048 modulus MSB must be set"
        );
        assert_ne!(
            idx_of(n.as_bytes()[341]) & 0x10,
            0,
            "RSA-2048 modulus LSB must be odd"
        );
        // Deterministic across repeated renders and distinct per backstory.
        let jwks_repeat = render(
            Template::Jwks,
            &make_ctx("/.well-known/jwks.json", &js_backstory, token),
        );
        assert_eq!(jwks_body, jwks_repeat);
        let other_backstory = Backstory::new("portal", id(), "int_key_");
        let jwks_other = render(
            Template::Jwks,
            &make_ctx("/.well-known/jwks.json", &other_backstory, token),
        );
        assert_ne!(jwks_body, jwks_other);

        let smap_body = render(
            Template::SourceMap,
            &make_ctx("/assets/main.js.map", &js_backstory, token),
        );
        let smap_json: serde_json::Value =
            serde_json::from_str(&smap_body).expect("sourcemap json");
        assert_eq!(smap_json["version"], 3);
        assert!(smap_body.contains(token));

        let npmrc_body = render(Template::Npmrc, &make_ctx("/.npmrc", &js_backstory, token));
        assert!(npmrc_body.contains("_authToken="));
        assert!(npmrc_body.contains(token));
    }
}
