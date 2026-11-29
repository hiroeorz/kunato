//! Fixed lure documents, deterministic backstory, and path-shape families.

use serde::Deserialize;

pub const TEXT: &str = "text/plain; charset=utf-8";
pub const JSON: &str = "application/json";
pub const HTML: &str = "text/html; charset=utf-8";
pub const XML: &str = "application/xml";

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
    #[serde(rename = "openapi")]
    OpenApi,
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
            Self::OpenApi => "openapi",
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
    /// passive scanning accept both `kdt1` and HS256 tokens.
    pub fn uses_jwt(self) -> bool {
        matches!(self, Self::Dotenv | Self::KubeConfig)
    }

    /// The dotenv lure also installs a fake session cookie carrying the same
    /// credential, so a cookie jar that follows the lure remains observable.
    pub fn sets_cookie(self) -> bool {
        matches!(self, Self::Dotenv)
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::SpringEnv
            | Self::DockerConfig
            | Self::TerraformState
            | Self::OpenApi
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
}

impl Backstory {
    pub fn new(name: &str, id: [u8; 16]) -> Self {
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
        let access_key = format!("AKIA{}", hex(&id[2..10]).to_ascii_uppercase());
        Self {
            project,
            db,
            bucket,
            host,
            version,
            access_key,
        }
    }
}

pub struct LureContext<'a> {
    pub origin: &'a str,
    pub api_url: &'a str,
    pub export_url: &'a str,
    pub webhook_url: &'a str,
    pub beacon_url: &'a str,
    pub path: &'a str,
    pub token: Option<&'a str>,
    pub jwt: Option<&'a str>,
    pub backstory: &'a Backstory,
}

impl LureContext<'_> {
    fn token(&self) -> &str {
        self.token.unwrap_or("changeme")
    }

    fn jwt(&self) -> &str {
        self.jwt.unwrap_or("changeme")
    }
}

pub fn render(template: Template, context: &LureContext<'_>) -> String {
    let b = context.backstory;
    let token = context.token();
    let jwt = context.jwt();
    let api = context.api_url;
    let beacon = context.beacon_url;
    match template {
        Template::Dotenv => format!(
            "APP_NAME={project}\nAPP_ENV=production\nAPP_DEBUG=false\nAPP_URL={origin}\n\
             DB_CONNECTION=mysql\nDB_HOST={host}\nDB_DATABASE={db}\nDB_USERNAME={project}\n\
             DB_PASSWORD={token}\nINTERNAL_API_URL={api}\nINTERNAL_API_TOKEN={token}\n\
             INTERNAL_API_JWT={jwt}\nSLACK_WEBHOOK_URL={webhook}\n# backup mirror: {beacon}\n",
            project = b.project,
            origin = context.origin,
            host = b.host,
            db = b.db,
            webhook = context.webhook_url,
        ),
        Template::GitConfig => format!(
            "[remote \"origin\"]\n    url = https://git.{host}/{project}.git\n\
             [internal-api]\n    url = {api}\n    token = {token}\n\
             [user]\n    name = {project} deploy\n    email = deploy@{host}\n",
            host = b.host,
            project = b.project,
        ),
        Template::GitHead => format!("ref: refs/heads/{}-main\n", b.project),
        Template::WpConfig => format!(
            "<?php\ndefine('DB_NAME', '{}');\ndefine('DB_USER', '{}');\n\
             define('DB_PASSWORD', '{}');\ndefine('DB_HOST', '{}');\n\
             define('INTERNAL_API_URL', '{}');\ndefine('INTERNAL_API_TOKEN', '{}');\n",
            b.db, b.project, token, b.host, api, token
        ),
        Template::SpringEnv => serde_json::json!({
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
        .to_string(),
        Template::AwsCredentials => format!(
            "[default]\naws_access_key_id = {}\naws_secret_access_key = {}\n\
             region = ap-northeast-1\noutput = json\n",
            b.access_key, token
        ),
        Template::AwsConfig => format!(
            "[default]\nregion = ap-northeast-1\noutput = json\n\
             [profile deploy]\nrole_arn = arn:aws:iam::000000000000:role/{}-deploy\n\
             source_profile = default\n",
            b.project
        ),
        Template::DockerConfig => {
            let mut auths = serde_json::Map::new();
            auths.insert(
                format!("registry.{}", b.host),
                serde_json::json!({
                    "auth": format!("{}:{}", b.project, token),
                    "email": format!("deploy@{}", b.host)
                }),
            );
            serde_json::json!({"auths": auths}).to_string()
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
        Template::TerraformState => serde_json::json!({
            "version": 4,
            "terraform_version": b.version,
            "outputs": {
                "internal_api_url": {"value": api},
                "internal_api_token": {"value": token, "sensitive": true}
            }
        })
        .to_string(),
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
        Template::EditorBackup => format!(
            "<?php\n// {} backup, do not deploy\n$config = [\n    'db' => '{}',\n\
             'user' => '{}',\n    'password' => '{}',\n    'api' => '{}',\n];\n",
            b.project, b.db, b.project, token, api
        ),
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
        Template::DebugPage => format!(
            "<!doctype html><html><head><title>phpinfo()</title></head><body>\
             <h1>PHP Version {}</h1><table><tr><td>DOCUMENT_ROOT</td><td>/var/www/{}</td></tr>\
             <tr><td>INTERNAL_API_URL</td><td>{}</td></tr>\
             <tr><td>INTERNAL_API_TOKEN</td><td>{}</td></tr>\
             <tr><td>DB_NAME</td><td>{}</td></tr></table></body></html>\n",
            b.version, b.project, api, token, b.db
        ),
        Template::OpenApi => {
            let mut paths = serde_json::Map::new();
            paths.insert(
                context.path.to_owned(),
                serde_json::json!({"get": {"summary": "storage list"}}),
            );
            paths.insert(
                context.export_url.to_owned(),
                serde_json::json!({"get": {"summary": "storage export"}}),
            );
            serde_json::json!({
                "openapi": "3.0.3",
                "info": {"title": format!("{} internal API", b.project), "version": b.version},
                "servers": [{"url": context.origin}],
                "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
                "security": [{"bearer": []}],
                "paths": paths
            })
            .to_string()
        }
        Template::RobotsTxt => format!(
            "User-agent: *\nDisallow: /backup/\nDisallow: /.env\nDisallow: /wp-config.php.bak\n\
             Disallow: /server-status\nSitemap: {}/sitemap.xml\n# staging index: {}\n",
            context.origin, beacon
        ),
        Template::SitemapXml => format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n\
             <url><loc>{}/</loc></url>\n<url><loc>{}/about</loc></url>\n\
             <url><loc>{}/backup/</loc></url>\n<url><loc>{}</loc></url>\n</urlset>\n",
            context.origin, context.origin, context.origin, beacon
        ),
        Template::SecurityTxt => format!(
            "Contact: {}{}\nExpires: 2027-01-01T00:00:00Z\nPreferred-Languages: en\n\
             Canonical: {}/.well-known/security.txt\n",
            context.origin, beacon, context.origin
        ),
        Template::DirectoryListing => {
            let path = html(context.path);
            let link = html(beacon);
            format!(
                "<!doctype html><html><head><title>Index of {path}</title></head><body>\
                 <h1>Index of {path}</h1><pre>\
                 <a href=\"{link}\">backup_2026-11-18.sql</a>   4.2M\n\
                 <a href=\"{link}\">www_2026-11-18.tar.gz</a>   18M\n\
                 <a href=\"{link}\">db_2026-11-17.sql.gz</a>   1.1M\n\
                 </pre></body></html>\n"
            )
        }
        Template::ApiDocs => format!(
            "<!doctype html><html><head><title>Internal API</title></head><body>\
             <h1>Internal API</h1><p>Authentication: <code>Authorization: Bearer &lt;token&gt;</code>\
             or <code>X-Api-Key: &lt;token&gt;</code>.</p>\
             <h2>Endpoints</h2><ul><li><code>GET {api}</code> (scope storage:read)</li>\
             <li><code>GET {}</code> (scope storage:admin)</li></ul>\
             <p>Operators: rotate the token from {beacon}</p></body></html>\n",
            context.export_url
        ),
        Template::Notes => format!(
            "deployment notes\n\ninternal api: {api}\nexport: {}\nwebhook: {}\n\
             staging host: {}\ntoken: {token}\n\nrotate before release.\n",
            context.export_url, context.webhook_url, b.host
        ),
        Template::LoginForm => format!(
            "<!doctype html><html><head><title>Internal API login</title></head><body>\
             <form method=\"post\" action=\"{api}\">\
             <label>Token <input name=\"token\" autocomplete=\"off\"></label>\
             <button type=\"submit\">Sign in</button></form>\
             <p><a href=\"{beacon}\">Forgot token?</a></p></body></html>\n"
        ),
        Template::StorageList => serde_json::json!({
            "buckets": [
                {"name": b.bucket, "objects": 42},
                {"name": format!("{}-exports", b.project), "objects": 7}
            ],
            "next": context.export_url
        })
        .to_string(),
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
    if enabled(families, Family::Env)
        && (base == ".env" || base.starts_with(".env.") || base.starts_with(".env-"))
    {
        return Some(Classified {
            family: Family::Env,
            template: Template::Dotenv,
            confident: true,
        });
    }
    if enabled(families, Family::Vcs)
        && (has_segment(path, ".git") || has_segment(path, ".svn") || has_segment(path, ".hg"))
    {
        return Some(Classified {
            family: Family::Vcs,
            template: if base.eq_ignore_ascii_case("HEAD") {
                Template::GitHead
            } else {
                Template::GitConfig
            },
            confident: true,
        });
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
        let key = base.starts_with("id_") && !base.ends_with(".pub");
        if has_segment(path, ".ssh") {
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
        } else if key {
            return Some(Classified {
                family: Family::Ssh,
                template: Template::SshKey,
                confident: true,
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
    if enabled(families, Family::Debug)
        && (path == "/phpinfo.php"
            || path == "/php_info.php"
            || path == "/phpversion.php"
            || path == "/server-status"
            || path == "/server-info"
            || base.eq_ignore_ascii_case("debug.log")
            || base.eq_ignore_ascii_case("error.log")
            || path.ends_with("/storage/logs/laravel.log"))
    {
        return Some(Classified {
            family: Family::Debug,
            template: Template::DebugPage,
            confident: false,
        });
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
    if enabled(families, Family::ApiDocs)
        && (base.eq_ignore_ascii_case("openapi.json")
            || base.eq_ignore_ascii_case("swagger.json")
            || base.eq_ignore_ascii_case("openapi.yaml")
            || base.eq_ignore_ascii_case("swagger.yaml")
            || path == "/.well-known/openid-configuration")
    {
        return Some(Classified {
            family: Family::ApiDocs,
            template: Template::OpenApi,
            confident: false,
        });
    }
    None
}

fn enabled(families: &[Family], family: Family) -> bool {
    families.contains(&family)
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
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

pub fn beacon_path(id: [u8; 16]) -> String {
    format!("/_decoy/b/{}", hex(&id[..8]))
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
            classify("/backup.sql", &all).map(|lure| lure.confident),
            Some(false)
        );
        assert!(classify("/public/app.js", &all).is_none());
        assert!(classify("/.env", &[]).is_none());
    }

    #[test]
    fn backstory_is_stable_and_derived_from_the_site() {
        let first = Backstory::new("blog.example", id());
        let second = Backstory::new("blog.example", id());
        assert_eq!(first.project, second.project);
        assert_eq!(first.bucket, "blog-example-backups");
        assert!(first.host.ends_with(".internal"));
        assert!(first.access_key.starts_with("AKIA"));
    }

    #[test]
    fn every_template_stays_within_the_body_bound() {
        let backstory = Backstory::new("blog", id());
        let origin = format!("https://{}", "a".repeat(253));
        let api_url = format!("https://{}/{}", "a".repeat(253), "b".repeat(512));
        let export_url = format!("https://{}/{}", "a".repeat(253), "b".repeat(512));
        let beacon_url = format!("/{}", "b".repeat(512));
        let path = format!("/{}", "b".repeat(500));
        let token = format!("kdt1.{}", "0".repeat(164));
        let context = LureContext {
            origin: &origin,
            api_url: &api_url,
            export_url: &export_url,
            webhook_url: &export_url,
            beacon_url: &beacon_url,
            path: &path,
            token: Some(&token),
            jwt: Some(&token),
            backstory: &backstory,
        };
        for template in [
            Template::Dotenv,
            Template::GitConfig,
            Template::GitHead,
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
            Template::OpenApi,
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
}
