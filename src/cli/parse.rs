use std::ffi::OsString;
use std::fmt;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use super::{
    AdminAccessAction, AdminAccessArgs, BannerArgs, Cli, Command, DEFAULT_CONFIG_PATH,
    DEFAULT_EDR_DATABASE, DEFAULT_METRICS_LISTEN, DEFAULT_RULES_FILE, DEFAULT_RULES_URL, EdrArgs,
    EdrOutputFormat, InitArgs, LogArgs, LogFormat, LogOutputFormat, MaintenanceAction,
    MaintenanceArgs, MetricsArgs, UpdateRulesArgs, UpgradeArgs,
};
use crate::admin_access::AccessState;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const GLOBAL_OPTIONS: &str = r#"Global options:
  -c, --config <PATH>        Path to the YAML configuration file
      --validate             Validate the configuration and exit
      --disable-protection   Disable DoS/DDoS protection for server mode
      --log-level <LEVEL>    Service log level filter (overrides RUST_LOG)
      --log-format <FORMAT>  Service log output format [default: text] [possible values: text, json]
  -h, --help                 Print help
"#;

#[derive(Debug)]
pub enum ParseError {
    Help(String),
    Version(String),
    Message(String),
}

impl ParseError {
    fn exit(self) -> ! {
        match self {
            Self::Help(text) | Self::Version(text) => {
                let mut stdout = std::io::stdout();
                let _ = stdout.write_all(text.as_bytes());
                let _ = stdout.flush();
                std::process::exit(0);
            }
            Self::Message(message) => {
                eprintln!("error: {message}");
                eprintln!();
                eprintln!("For more information, try '--help'.");
                std::process::exit(2);
            }
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Help(text) | Self::Version(text) | Self::Message(text) => {
                formatter.write_str(text)
            }
        }
    }
}

impl std::error::Error for ParseError {}

impl Cli {
    pub fn parse() -> Self {
        match Self::try_parse_from(std::env::args_os()) {
            Ok(cli) => cli,
            Err(error) => error.exit(),
        }
    }

    pub fn try_parse_from<I, T>(args: I) -> Result<Self, ParseError>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString>,
    {
        let mut args = args.into_iter().map(Into::into);
        let _ = args.next();
        Parser::new(args.collect()).parse()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Init,
    Validate,
    UpdateRules,
    Upgrade,
    Log,
    Metrics,
    Maintenance,
    AdminAccess,
    Console,
    Edr,
    Banner,
}

fn kind_from_name(name: &str) -> Option<Kind> {
    match name {
        "init" => Some(Kind::Init),
        "validate" => Some(Kind::Validate),
        "update-rules" => Some(Kind::UpdateRules),
        "upgrade" => Some(Kind::Upgrade),
        "log" => Some(Kind::Log),
        "metrics" => Some(Kind::Metrics),
        "maintenance" => Some(Kind::Maintenance),
        "admin-access" => Some(Kind::AdminAccess),
        "console" => Some(Kind::Console),
        "edr" => Some(Kind::Edr),
        "banner" => Some(Kind::Banner),
        _ => None,
    }
}

#[derive(Default)]
struct InitState {
    upstream: Option<String>,
    listen: Option<SocketAddr>,
    cert_file: Option<PathBuf>,
    key_file: Option<PathBuf>,
    acme_domains: Vec<String>,
    acme_contact: Option<String>,
    acme_staging: bool,
    allowed_hosts: Vec<String>,
    decoy_origin: Option<String>,
    no_decoys: bool,
    detection: bool,
    rules_file: Option<PathBuf>,
    rules_url: Option<String>,
    overrides_file: Option<PathBuf>,
    output: Option<PathBuf>,
    force: bool,
}

#[derive(Default)]
struct UpgradeState {
    version: Option<String>,
    dry_run: bool,
    allow_downgrade: bool,
}

#[derive(Default)]
struct LogState {
    follow: bool,
    lines: Option<usize>,
    since: Option<String>,
    until: Option<String>,
    ips: Vec<String>,
    peer_ips: Vec<String>,
    attacks: Vec<String>,
    categories: Vec<String>,
    rules: Vec<String>,
    actions: Vec<String>,
    methods: Vec<String>,
    statuses: Vec<u16>,
    path: Option<String>,
    format: Option<LogOutputFormat>,
    no_color: bool,
    unit: Option<String>,
    journalctl: Option<String>,
    list_attacks: bool,
}

#[derive(Default)]
struct MetricsState {
    listen: Option<SocketAddr>,
}

#[derive(Default)]
struct MaintenanceState {
    action: Option<MaintenanceAction>,
    listen: Option<SocketAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdminAccessKind {
    Status,
    Open,
    Close,
}

#[derive(Default)]
struct AdminAccessParseState {
    action: Option<AdminAccessKind>,
    client: Option<IpAddr>,
    function: Option<String>,
    ttl: Option<Duration>,
    listen: Option<SocketAddr>,
}

#[derive(Default)]
struct EdrState {
    database: Option<PathBuf>,
    window: Option<Duration>,
    baseline: Option<Duration>,
    until_ms: Option<u64>,
    format: Option<EdrOutputFormat>,
    fail_on_findings: bool,
}

#[derive(Default)]
struct BannerState {
    no_color: bool,
}

struct Parser {
    tokens: Vec<OsString>,
    index: usize,
    kind: Option<Kind>,
    config: Option<PathBuf>,
    validate: bool,
    disable_protection: bool,
    log_level: Option<String>,
    log_format: Option<LogFormat>,
    init: InitState,
    update_rules_due: bool,
    upgrade: UpgradeState,
    log: LogState,
    metrics: MetricsState,
    maintenance: MaintenanceState,
    admin_access: AdminAccessParseState,
    edr: EdrState,
    banner: BannerState,
}

impl Parser {
    fn new(tokens: Vec<OsString>) -> Self {
        Self {
            tokens,
            index: 0,
            kind: None,
            config: None,
            validate: false,
            disable_protection: false,
            log_level: None,
            log_format: None,
            init: InitState::default(),
            update_rules_due: false,
            upgrade: UpgradeState::default(),
            log: LogState::default(),
            metrics: MetricsState::default(),
            maintenance: MaintenanceState::default(),
            admin_access: AdminAccessParseState::default(),
            edr: EdrState::default(),
            banner: BannerState::default(),
        }
    }

    fn parse(mut self) -> Result<Cli, ParseError> {
        while self.index < self.tokens.len() {
            let token = self.tokens[self.index].clone();
            self.index += 1;
            let Some(text) = token.to_str() else {
                return Err(ParseError::Message(
                    "arguments must be valid UTF-8".to_owned(),
                ));
            };
            if text == "--" {
                return Err(self.unexpected("--"));
            }
            if let Some(long) = text.strip_prefix("--") {
                self.parse_long(long)?;
            } else if text.len() > 1 && text.starts_with('-') {
                self.parse_short(&text[1..])?;
            } else {
                self.parse_positional(text)?;
            }
        }
        self.finish()
    }

    fn parse_long(&mut self, spec: &str) -> Result<(), ParseError> {
        let (name, inline) = match spec.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (spec, None),
        };
        match name {
            "config" => {
                let value = self.value_path(inline, "--config <PATH>")?;
                set_once(&mut self.config, value, "--config <PATH>")?;
            }
            "validate" => {
                self.no_value(inline, "--validate")?;
                self.validate = true;
            }
            "disable-protection" => {
                self.no_value(inline, "--disable-protection")?;
                self.disable_protection = true;
            }
            "log-level" => {
                let value = self.value_string(inline, "--log-level <LEVEL>")?;
                set_once(&mut self.log_level, value, "--log-level <LEVEL>")?;
            }
            "log-format" => {
                let value = self.value_string(inline, "--log-format <FORMAT>")?;
                let format = parse_log_format(&value)?;
                set_once(&mut self.log_format, format, "--log-format <FORMAT>")?;
            }
            "help" => {
                self.no_value(inline, "--help")?;
                return Err(ParseError::Help(self.help()));
            }
            "version" if self.kind.is_none() => {
                self.no_value(inline, "--version")?;
                return Err(ParseError::Version(version_text()));
            }
            "version" if self.kind == Some(Kind::Upgrade) => {
                let value = self.value_string(inline, "--version <TAG>")?;
                set_once(&mut self.upgrade.version, value, "--version <TAG>")?;
            }
            _ => self.parse_subcommand_long(name, inline)?,
        }
        Ok(())
    }

    fn parse_subcommand_long(
        &mut self,
        name: &str,
        inline: Option<&str>,
    ) -> Result<(), ParseError> {
        match self.kind {
            Some(Kind::Init) => self.parse_init_long(name, inline),
            Some(Kind::Log) => self.parse_log_long(name, inline),
            Some(Kind::Upgrade) => self.parse_upgrade_long(name, inline),
            Some(Kind::Metrics) => self.parse_metrics_long(name, inline),
            Some(Kind::Maintenance) => self.parse_maintenance_long(name, inline),
            Some(Kind::AdminAccess) => self.parse_admin_access_long(name, inline),
            Some(Kind::Edr) => self.parse_edr_long(name, inline),
            Some(Kind::Banner) => self.parse_banner_long(name, inline),
            Some(Kind::UpdateRules) => match name {
                "due" => {
                    self.no_value(inline, "--due")?;
                    self.update_rules_due = true;
                    Ok(())
                }
                _ => Err(self.unexpected(format!("--{name}"))),
            },
            Some(Kind::Console | Kind::Validate) | None => {
                Err(self.unexpected(format!("--{name}")))
            }
        }
    }

    fn parse_init_long(&mut self, name: &str, inline: Option<&str>) -> Result<(), ParseError> {
        match name {
            "upstream" => {
                let value = self.value_string(inline, "--upstream <URL>")?;
                set_once(&mut self.init.upstream, value, "--upstream <URL>")?;
            }
            "listen" => {
                let value = self.value_string(inline, "--listen <ADDR>")?;
                let address = value.parse::<SocketAddr>().map_err(|_| {
                    invalid_value(&value, "--listen <ADDR>", "an IP address and port")
                })?;
                set_once(&mut self.init.listen, address, "--listen <ADDR>")?;
            }
            "cert-file" => {
                let value = self.value_path(inline, "--cert-file <PATH>")?;
                set_once(&mut self.init.cert_file, value, "--cert-file <PATH>")?;
            }
            "key-file" => {
                let value = self.value_path(inline, "--key-file <PATH>")?;
                set_once(&mut self.init.key_file, value, "--key-file <PATH>")?;
            }
            "acme-domain" => {
                let value = self.value_string(inline, "--acme-domain <DOMAIN>")?;
                self.init.acme_domains.push(value);
            }
            "acme-contact" => {
                let value = self.value_string(inline, "--acme-contact <EMAIL>")?;
                set_once(&mut self.init.acme_contact, value, "--acme-contact <EMAIL>")?;
            }
            "acme-staging" => {
                self.no_value(inline, "--acme-staging")?;
                self.init.acme_staging = true;
            }
            "allowed-host" => {
                let value = self.value_string(inline, "--allowed-host <HOST>")?;
                self.init.allowed_hosts.push(value);
            }
            "decoy-origin" => {
                let value = self.value_string(inline, "--decoy-origin <ORIGIN>")?;
                set_once(
                    &mut self.init.decoy_origin,
                    value,
                    "--decoy-origin <ORIGIN>",
                )?;
            }
            "no-decoys" => {
                self.no_value(inline, "--no-decoys")?;
                self.init.no_decoys = true;
            }
            "detection" => {
                self.no_value(inline, "--detection")?;
                self.init.detection = true;
            }
            "rules-file" => {
                let value = self.value_path(inline, "--rules-file <PATH>")?;
                set_once(&mut self.init.rules_file, value, "--rules-file <PATH>")?;
            }
            "rules-url" => {
                let value = self.value_string(inline, "--rules-url <URL>")?;
                set_once(&mut self.init.rules_url, value, "--rules-url <URL>")?;
            }
            "overrides-file" => {
                let value = self.value_path(inline, "--overrides-file <PATH>")?;
                set_once(
                    &mut self.init.overrides_file,
                    value,
                    "--overrides-file <PATH>",
                )?;
            }
            "output" => {
                let value = self.value_path(inline, "--output <PATH>")?;
                set_once(&mut self.init.output, value, "--output <PATH>")?;
            }
            "force" => {
                self.no_value(inline, "--force")?;
                self.init.force = true;
            }
            _ => return Err(self.unexpected(format!("--{name}"))),
        }
        Ok(())
    }

    fn parse_upgrade_long(&mut self, name: &str, inline: Option<&str>) -> Result<(), ParseError> {
        match name {
            "version" => {
                let value = self.value_string(inline, "--version <TAG>")?;
                set_once(&mut self.upgrade.version, value, "--version <TAG>")?;
            }
            "dry-run" => {
                self.no_value(inline, "--dry-run")?;
                self.upgrade.dry_run = true;
            }
            "allow-downgrade" => {
                self.no_value(inline, "--allow-downgrade")?;
                self.upgrade.allow_downgrade = true;
            }
            _ => return Err(self.unexpected(format!("--{name}"))),
        }
        Ok(())
    }

    fn parse_edr_long(&mut self, name: &str, inline: Option<&str>) -> Result<(), ParseError> {
        match name {
            "database" => {
                let value = self.value_path(inline, "--database <PATH>")?;
                set_once(&mut self.edr.database, value, "--database <PATH>")?;
            }
            "window" => {
                let value = self.value_string(inline, "--window <DURATION>")?;
                let duration = crate::config::parse_duration(&value).map_err(|error| {
                    ParseError::Message(format!(
                        "invalid value '{value}' for '--window <DURATION>': {error}"
                    ))
                })?;
                set_once(&mut self.edr.window, duration, "--window <DURATION>")?;
            }
            "baseline" => {
                let value = self.value_string(inline, "--baseline <DURATION>")?;
                let duration = crate::config::parse_duration(&value).map_err(|error| {
                    ParseError::Message(format!(
                        "invalid value '{value}' for '--baseline <DURATION>': {error}"
                    ))
                })?;
                set_once(&mut self.edr.baseline, duration, "--baseline <DURATION>")?;
            }
            "until" => {
                let value = self.value_string(inline, "--until <RFC3339>")?;
                let timestamp = crate::edr::parse_utc(&value).map_err(|error| {
                    ParseError::Message(format!(
                        "invalid value '{value}' for '--until <RFC3339>': {error}"
                    ))
                })?;
                set_once(&mut self.edr.until_ms, timestamp, "--until <RFC3339>")?;
            }
            "format" => {
                let value = self.value_string(inline, "--format <FORMAT>")?;
                let format = match value.to_ascii_lowercase().as_str() {
                    "table" => EdrOutputFormat::Table,
                    "json" => EdrOutputFormat::Json,
                    _ => {
                        return Err(invalid_value(&value, "--format <FORMAT>", "table or json"));
                    }
                };
                set_once(&mut self.edr.format, format, "--format <FORMAT>")?;
            }
            "fail-on-findings" => {
                self.no_value(inline, "--fail-on-findings")?;
                self.edr.fail_on_findings = true;
            }
            _ => return Err(self.unexpected(format!("--{name}"))),
        }
        Ok(())
    }

    fn parse_banner_long(&mut self, name: &str, inline: Option<&str>) -> Result<(), ParseError> {
        match name {
            "no-color" => {
                self.no_value(inline, "--no-color")?;
                self.banner.no_color = true;
            }
            _ => return Err(self.unexpected(format!("--{name}"))),
        }
        Ok(())
    }

    fn parse_metrics_long(&mut self, name: &str, inline: Option<&str>) -> Result<(), ParseError> {
        match name {
            "listen" => {
                let value = self.value_string(inline, "--listen <ADDR>")?;
                let address = parse_loopback_address(&value)?;
                set_once(&mut self.metrics.listen, address, "--listen <ADDR>")?;
            }
            _ => return Err(self.unexpected(format!("--{name}"))),
        }
        Ok(())
    }

    fn parse_maintenance_long(
        &mut self,
        name: &str,
        inline: Option<&str>,
    ) -> Result<(), ParseError> {
        match name {
            "listen" => {
                let value = self.value_string(inline, "--listen <ADDR>")?;
                let address = parse_loopback_address(&value)?;
                set_once(&mut self.maintenance.listen, address, "--listen <ADDR>")?;
            }
            _ => return Err(self.unexpected(format!("--{name}"))),
        }
        Ok(())
    }

    fn parse_admin_access_long(
        &mut self,
        name: &str,
        inline: Option<&str>,
    ) -> Result<(), ParseError> {
        match name {
            "listen" => {
                let value = self.value_string(inline, "--listen <ADDR>")?;
                let address = parse_loopback_address(&value)?;
                set_once(&mut self.admin_access.listen, address, "--listen <ADDR>")?;
            }
            "client" => {
                let value = self.value_string(inline, "--client <IP>")?;
                let address = value
                    .parse::<IpAddr>()
                    .map_err(|_| invalid_value(&value, "--client <IP>", "an IP address"))?;
                set_once(&mut self.admin_access.client, address, "--client <IP>")?;
            }
            "function" => {
                let value = self.value_string(inline, "--function <NAME>")?;
                if !crate::config::valid_admin_function_name(&value) {
                    return Err(invalid_value(
                        &value,
                        "--function <NAME>",
                        "1-64 ASCII letters, digits, '.', '_', or '-'",
                    ));
                }
                set_once(&mut self.admin_access.function, value, "--function <NAME>")?;
            }
            "ttl" => {
                let value = self.value_string(inline, "--ttl <DURATION>")?;
                let ttl = crate::config::parse_duration(&value).map_err(|_| {
                    invalid_value(
                        &value,
                        "--ttl <DURATION>",
                        "a duration such as 600, 10m, or 1h",
                    )
                })?;
                if ttl < Duration::from_secs(1) {
                    return Err(invalid_value(
                        &value,
                        "--ttl <DURATION>",
                        "a duration of at least 1s",
                    ));
                }
                // The admin API takes whole seconds; round a sub-second
                // remainder up so `1500ms` does not silently become one
                // second.
                let seconds = ttl
                    .as_secs()
                    .saturating_add(u64::from(ttl.subsec_nanos() > 0));
                set_once(
                    &mut self.admin_access.ttl,
                    Duration::from_secs(seconds),
                    "--ttl <DURATION>",
                )?;
            }
            _ => return Err(self.unexpected(format!("--{name}"))),
        }
        Ok(())
    }

    fn parse_log_long(&mut self, name: &str, inline: Option<&str>) -> Result<(), ParseError> {
        match name {
            "follow" => {
                self.no_value(inline, "--follow")?;
                self.log.follow = true;
            }
            "lines" => {
                let value = self.value_string(inline, "--lines <N>")?;
                let lines = parse_usize(&value, "--lines <N>")?;
                set_once(&mut self.log.lines, lines, "--lines <N>")?;
            }
            "since" => {
                let value = self.value_string(inline, "--since <TIME>")?;
                set_once(&mut self.log.since, value, "--since <TIME>")?;
            }
            "until" => {
                let value = self.value_string(inline, "--until <TIME>")?;
                set_once(&mut self.log.until, value, "--until <TIME>")?;
            }
            "ip" => {
                let value = self.value_string(inline, "--ip <IP|CIDR>")?;
                self.log.ips.extend(split_list(&value));
            }
            "peer-ip" => {
                let value = self.value_string(inline, "--peer-ip <IP|CIDR>")?;
                self.log.peer_ips.extend(split_list(&value));
            }
            "attack" => {
                let value = self.value_string(inline, "--attack <CLASS>")?;
                self.log.attacks.extend(split_list(&value));
            }
            "category" => {
                let value = self.value_string(inline, "--category <NAME>")?;
                self.log.categories.extend(split_list(&value));
            }
            "rule" => {
                let value = self.value_string(inline, "--rule <NAME>")?;
                self.log.rules.extend(split_list(&value));
            }
            "action" => {
                let value = self.value_string(inline, "--action <ACTION>")?;
                self.log.actions.extend(parse_actions(&value)?);
            }
            "method" => {
                let value = self.value_string(inline, "--method <METHOD>")?;
                self.log.methods.extend(split_list(&value));
            }
            "status" => {
                let value = self.value_string(inline, "--status <CODE>")?;
                self.log.statuses.extend(parse_statuses(&value)?);
            }
            "path" => {
                let value = self.value_string(inline, "--path <REGEX>")?;
                set_once(&mut self.log.path, value, "--path <REGEX>")?;
            }
            "format" => {
                let value = self.value_string(inline, "--format <FORMAT>")?;
                let format = parse_log_output_format(&value)?;
                set_once(&mut self.log.format, format, "--format <FORMAT>")?;
            }
            "no-color" => {
                self.no_value(inline, "--no-color")?;
                self.log.no_color = true;
            }
            "unit" => {
                let value = self.value_string(inline, "--unit <UNIT>")?;
                set_once(&mut self.log.unit, value, "--unit <UNIT>")?;
            }
            "journalctl" => {
                let value = self.value_string(inline, "--journalctl <PATH>")?;
                set_once(&mut self.log.journalctl, value, "--journalctl <PATH>")?;
            }
            "list-attacks" => {
                self.no_value(inline, "--list-attacks")?;
                self.log.list_attacks = true;
            }
            _ => return Err(self.unexpected(format!("--{name}"))),
        }
        Ok(())
    }

    fn parse_short(&mut self, cluster: &str) -> Result<(), ParseError> {
        let bytes = cluster.as_bytes();
        let mut position = 0;
        while position < bytes.len() {
            let option = bytes[position] as char;
            position += 1;
            match option {
                'c' => {
                    let inline = short_inline(cluster, position);
                    let value = self.value_path(inline, "-c <PATH>")?;
                    set_once(&mut self.config, value, "-c <PATH>")?;
                    return Ok(());
                }
                'f' if self.kind == Some(Kind::Log) => self.log.follow = true,
                'n' if self.kind == Some(Kind::Log) => {
                    let inline = short_inline(cluster, position);
                    let value = self.value_string(inline, "-n <N>")?;
                    let lines = parse_usize(&value, "-n <N>")?;
                    set_once(&mut self.log.lines, lines, "-n <N>")?;
                    return Ok(());
                }
                'u' if self.kind == Some(Kind::Log) => {
                    let inline = short_inline(cluster, position);
                    let value = self.value_string(inline, "-u <UNIT>")?;
                    set_once(&mut self.log.unit, value, "-u <UNIT>")?;
                    return Ok(());
                }
                'h' => return Err(ParseError::Help(self.help())),
                'V' if self.kind.is_none() => return Err(ParseError::Version(version_text())),
                _ => return Err(self.unexpected(format!("-{option}"))),
            }
        }
        Ok(())
    }

    fn parse_positional(&mut self, value: &str) -> Result<(), ParseError> {
        if self.kind == Some(Kind::AdminAccess) {
            if self.admin_access.action.is_some() {
                return Err(self.unexpected(value));
            }
            self.admin_access.action = Some(match value {
                "status" => AdminAccessKind::Status,
                "open" => AdminAccessKind::Open,
                "close" => AdminAccessKind::Close,
                _ => {
                    return Err(invalid_value(
                        value,
                        "<status|open|close>",
                        "status, open, or close",
                    ));
                }
            });
            return Ok(());
        }
        if self.kind == Some(Kind::Maintenance) {
            if self.maintenance.action.is_some() {
                return Err(self.unexpected(value));
            }
            self.maintenance.action = Some(match value {
                "on" => MaintenanceAction::On,
                "off" => MaintenanceAction::Off,
                _ => return Err(invalid_value(value, "<on|off>", "on or off")),
            });
            return Ok(());
        }
        if self.kind.is_some() {
            return Err(self.unexpected(value));
        }
        if value == "help" {
            let next = self
                .tokens
                .get(self.index)
                .and_then(|token| token.to_str())
                .map(str::to_owned);
            if next.is_some() {
                self.index += 1;
            }
            let kind = match next.as_deref() {
                None => None,
                Some(name) => match kind_from_name(name) {
                    Some(kind) => Some(kind),
                    None => {
                        return Err(ParseError::Message(format!(
                            "unrecognized subcommand '{name}'"
                        )));
                    }
                },
            };
            return Err(ParseError::Help(help_for(kind)));
        }
        match kind_from_name(value) {
            Some(kind) => {
                self.kind = Some(kind);
                Ok(())
            }
            None => Err(ParseError::Message(format!(
                "unrecognized subcommand '{value}'"
            ))),
        }
    }

    fn finish(self) -> Result<Cli, ParseError> {
        let command = match self.kind {
            None => None,
            Some(Kind::Validate) => Some(Command::Validate),
            Some(Kind::UpdateRules) => Some(Command::UpdateRules(UpdateRulesArgs {
                due: self.update_rules_due,
            })),
            Some(Kind::Upgrade) => Some(Command::Upgrade(UpgradeArgs {
                version: self.upgrade.version,
                dry_run: self.upgrade.dry_run,
                allow_downgrade: self.upgrade.allow_downgrade,
            })),
            Some(Kind::Metrics) => Some(Command::Metrics(MetricsArgs {
                listen: self.metrics.listen.unwrap_or(DEFAULT_METRICS_LISTEN),
            })),
            Some(Kind::Maintenance) => {
                let Some(action) = self.maintenance.action else {
                    return Err(ParseError::Message(
                        "the following required arguments were not provided:\n  <on|off>"
                            .to_owned(),
                    ));
                };
                Some(Command::Maintenance(MaintenanceArgs {
                    action,
                    listen: self.maintenance.listen.unwrap_or(DEFAULT_METRICS_LISTEN),
                }))
            }
            Some(Kind::AdminAccess) => {
                let state = self.admin_access;
                let Some(kind) = state.action else {
                    return Err(ParseError::Message(
                        "the following required arguments were not provided:\n  \
                         <status|open|close>"
                            .to_owned(),
                    ));
                };
                let rejects = |option: &str| {
                    ParseError::Message(format!(
                        "the argument '--{option}' cannot be used with this subcommand"
                    ))
                };
                let action = match kind {
                    AdminAccessKind::Status => {
                        if state.client.is_some() {
                            return Err(rejects("client"));
                        }
                        if state.function.is_some() {
                            return Err(rejects("function"));
                        }
                        if state.ttl.is_some() {
                            return Err(rejects("ttl"));
                        }
                        AdminAccessAction::Status
                    }
                    AdminAccessKind::Open | AdminAccessKind::Close => {
                        let access = if kind == AdminAccessKind::Open {
                            AccessState::Open
                        } else {
                            AccessState::Close
                        };
                        AdminAccessAction::Set {
                            state: access,
                            client: state.client,
                            function: state.function,
                            ttl: state.ttl,
                        }
                    }
                };
                Some(Command::AdminAccess(AdminAccessArgs {
                    action,
                    listen: state.listen.unwrap_or(DEFAULT_METRICS_LISTEN),
                }))
            }
            Some(Kind::Console) => Some(Command::Console),
            Some(Kind::Edr) => {
                let window = self.edr.window.unwrap_or(Duration::from_secs(60 * 60));
                let baseline = self
                    .edr
                    .baseline
                    .unwrap_or(Duration::from_secs(7 * 24 * 60 * 60));
                let window_ms = u64::try_from(window.as_millis())
                    .map_err(|_| ParseError::Message("EDR window is too large".to_owned()))?;
                if window_ms == 0 || window_ms % 60_000 != 0 {
                    return Err(ParseError::Message(
                        "EDR window must be a positive whole number of minutes".to_owned(),
                    ));
                }
                if window_ms > 30 * 24 * 60 * 60 * 1000 {
                    return Err(ParseError::Message(
                        "EDR window must not exceed 30 days".to_owned(),
                    ));
                }
                let baseline_ms = u64::try_from(baseline.as_millis()).unwrap_or(u64::MAX);
                if baseline_ms > 30 * 24 * 60 * 60 * 1000 {
                    return Err(ParseError::Message(
                        "EDR baseline must not exceed 30 days".to_owned(),
                    ));
                }
                Some(Command::Edr(Box::new(EdrArgs {
                    database: self
                        .edr
                        .database
                        .unwrap_or_else(|| PathBuf::from(DEFAULT_EDR_DATABASE)),
                    window,
                    baseline,
                    until_ms: self.edr.until_ms,
                    format: self.edr.format.unwrap_or(EdrOutputFormat::Table),
                    fail_on_findings: self.edr.fail_on_findings,
                })))
            }
            Some(Kind::Banner) => Some(Command::Banner(BannerArgs {
                no_color: self.banner.no_color,
            })),
            Some(Kind::Log) => Some(Command::Log(Box::new(LogArgs {
                follow: self.log.follow,
                lines: self.log.lines,
                since: self.log.since,
                until: self.log.until,
                ips: self.log.ips,
                peer_ips: self.log.peer_ips,
                attacks: self.log.attacks,
                categories: self.log.categories,
                rules: self.log.rules,
                actions: self.log.actions,
                methods: self.log.methods,
                statuses: self.log.statuses,
                path: self.log.path,
                format: self.log.format.unwrap_or(LogOutputFormat::Raw),
                no_color: self.log.no_color,
                unit: self.log.unit.unwrap_or_else(|| "kunato".to_owned()),
                journalctl: self
                    .log
                    .journalctl
                    .unwrap_or_else(|| "journalctl".to_owned()),
                list_attacks: self.log.list_attacks,
            }))),
            Some(Kind::Init) => {
                let init = self.init;
                let Some(upstream) = init.upstream else {
                    return Err(ParseError::Message(
                        "the following required arguments were not provided:\n  --upstream <URL>"
                            .to_owned(),
                    ));
                };
                if !init.acme_domains.is_empty()
                    && (init.cert_file.is_some() || init.key_file.is_some())
                {
                    return Err(ParseError::Message(
                        "the argument '--acme-domain <DOMAIN>' cannot be used with '--cert-file <PATH>' or '--key-file <PATH>'"
                            .to_owned(),
                    ));
                }
                if init.cert_file.is_some() && init.key_file.is_none() {
                    return Err(ParseError::Message(
                        "the argument '--cert-file <PATH>' requires '--key-file <PATH>'".to_owned(),
                    ));
                }
                if init.key_file.is_some() && init.cert_file.is_none() {
                    return Err(ParseError::Message(
                        "the argument '--key-file <PATH>' requires '--cert-file <PATH>'".to_owned(),
                    ));
                }
                if init.acme_contact.is_some() && init.acme_domains.is_empty() {
                    return Err(ParseError::Message(
                        "the argument '--acme-contact <EMAIL>' requires '--acme-domain <DOMAIN>'"
                            .to_owned(),
                    ));
                }
                if init.no_decoys && init.decoy_origin.is_some() {
                    return Err(ParseError::Message(
                        "'--no-decoys' cannot be used with '--decoy-origin <ORIGIN>'".to_owned(),
                    ));
                }
                if init.acme_staging && init.acme_domains.is_empty() {
                    return Err(ParseError::Message(
                        "the argument '--acme-staging' requires '--acme-domain <DOMAIN>'"
                            .to_owned(),
                    ));
                }
                Some(Command::Init(Box::new(InitArgs {
                    upstream,
                    listen: init.listen.unwrap_or_else(crate::config::default_listen),
                    cert_file: init.cert_file,
                    key_file: init.key_file,
                    acme_domains: init.acme_domains,
                    acme_contact: init.acme_contact,
                    acme_staging: init.acme_staging,
                    allowed_hosts: init.allowed_hosts,
                    decoy_origin: init.decoy_origin,
                    no_decoys: init.no_decoys,
                    detection: init.detection,
                    rules_file: init
                        .rules_file
                        .unwrap_or_else(|| PathBuf::from(DEFAULT_RULES_FILE)),
                    rules_url: init
                        .rules_url
                        .unwrap_or_else(|| DEFAULT_RULES_URL.to_owned()),
                    overrides_file: init.overrides_file,
                    output: init.output.unwrap_or_else(|| PathBuf::from("kunato.yaml")),
                    force: init.force,
                })))
            }
        };

        Ok(Cli {
            config: self
                .config
                .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
            validate: self.validate,
            disable_protection: self.disable_protection,
            log_level: self.log_level,
            log_format: self.log_format.unwrap_or(LogFormat::Text),
            command,
        })
    }

    fn value(&mut self, inline: Option<&str>, option: &str) -> Result<OsString, ParseError> {
        if let Some(inline) = inline {
            return Ok(OsString::from(inline));
        }
        let Some(value) = self.tokens.get(self.index).cloned() else {
            return Err(ParseError::Message(format!(
                "a value is required for '{option}' but none was supplied"
            )));
        };
        self.index += 1;
        Ok(value)
    }

    fn value_string(&mut self, inline: Option<&str>, option: &str) -> Result<String, ParseError> {
        self.value(inline, option)?
            .into_string()
            .map_err(|_| ParseError::Message(format!("invalid UTF-8 in the value for '{option}'")))
    }

    fn value_path(&mut self, inline: Option<&str>, option: &str) -> Result<PathBuf, ParseError> {
        Ok(PathBuf::from(self.value(inline, option)?))
    }

    fn no_value(&self, inline: Option<&str>, option: &str) -> Result<(), ParseError> {
        if inline.is_some() {
            return Err(ParseError::Message(format!(
                "unexpected value for '{option}'"
            )));
        }
        Ok(())
    }

    fn unexpected(&self, argument: impl Into<String>) -> ParseError {
        ParseError::Message(format!("unexpected argument '{}' found", argument.into()))
    }

    fn help(&self) -> String {
        help_for(self.kind)
    }
}

fn short_inline(cluster: &str, position: usize) -> Option<&str> {
    (position < cluster.len()).then(|| {
        cluster[position..]
            .strip_prefix('=')
            .unwrap_or(&cluster[position..])
    })
}

fn set_once<T>(slot: &mut Option<T>, value: T, option: &str) -> Result<(), ParseError> {
    if slot.is_some() {
        return Err(ParseError::Message(format!(
            "the argument '{option}' cannot be used multiple times"
        )));
    }
    *slot = Some(value);
    Ok(())
}

fn split_list(value: &str) -> impl Iterator<Item = String> + '_ {
    value.split(',').map(str::to_owned)
}

fn parse_actions(value: &str) -> Result<Vec<String>, ParseError> {
    let mut actions = Vec::new();
    for action in value.split(',') {
        if !action.eq_ignore_ascii_case("BLOCK")
            && !action.eq_ignore_ascii_case("LOG")
            && !action.eq_ignore_ascii_case("MIRAGE")
        {
            return Err(invalid_value(
                action,
                "--action <ACTION>",
                "BLOCK, LOG, or MIRAGE",
            ));
        }
        actions.push(action.to_owned());
    }
    Ok(actions)
}

fn parse_statuses(value: &str) -> Result<Vec<u16>, ParseError> {
    let mut statuses = Vec::new();
    for status in value.split(',') {
        let parsed = status
            .parse::<u16>()
            .map_err(|_| invalid_value(status, "--status <CODE>", "an integer in 100..=599"))?;
        if !(100..=599).contains(&parsed) {
            return Err(invalid_value(
                status,
                "--status <CODE>",
                "an integer in 100..=599",
            ));
        }
        statuses.push(parsed);
    }
    Ok(statuses)
}

fn parse_usize(value: &str, option: &str) -> Result<usize, ParseError> {
    value
        .parse()
        .map_err(|_| invalid_value(value, option, "a non-negative integer"))
}

fn parse_loopback_address(value: &str) -> Result<SocketAddr, ParseError> {
    let address = value
        .parse::<SocketAddr>()
        .map_err(|_| invalid_value(value, "--listen <ADDR>", "an IP address and port"))?;
    if !address.ip().is_loopback() {
        return Err(invalid_value(
            value,
            "--listen <ADDR>",
            "a loopback address",
        ));
    }
    Ok(address)
}

fn parse_log_format(value: &str) -> Result<LogFormat, ParseError> {
    match value {
        "text" => Ok(LogFormat::Text),
        "json" => Ok(LogFormat::Json),
        _ => Err(invalid_value(
            value,
            "--log-format <FORMAT>",
            "text or json",
        )),
    }
}

fn parse_log_output_format(value: &str) -> Result<LogOutputFormat, ParseError> {
    match value {
        "raw" => Ok(LogOutputFormat::Raw),
        "table" => Ok(LogOutputFormat::Table),
        "json" => Ok(LogOutputFormat::Json),
        _ => Err(invalid_value(
            value,
            "--format <FORMAT>",
            "raw, table, or json",
        )),
    }
}

fn invalid_value(value: &str, option: &str, expected: &str) -> ParseError {
    ParseError::Message(format!(
        "invalid value '{value}' for '{option}': expected {expected}"
    ))
}

fn version_text() -> String {
    format!("kunato {VERSION}\n")
}

fn help_for(kind: Option<Kind>) -> String {
    match kind {
        None => top_help(),
        Some(Kind::Init) => init_help(),
        Some(Kind::Validate) => validate_help(),
        Some(Kind::UpdateRules) => update_rules_help(),
        Some(Kind::Upgrade) => upgrade_help(),
        Some(Kind::Log) => log_help(),
        Some(Kind::Metrics) => metrics_help(),
        Some(Kind::Maintenance) => maintenance_help(),
        Some(Kind::AdminAccess) => admin_access_help(),
        Some(Kind::Console) => console_help(),
        Some(Kind::Edr) => edr_help(),
        Some(Kind::Banner) => banner_help(),
    }
}

fn top_help() -> String {
    format!(
        r#"Personal-use WAF reverse proxy

Usage: kunato [OPTIONS] [COMMAND]

Commands:
  init          Write a starter configuration file and exit
  validate      Validate the configuration (including rules_file and overrides_file) and exit
  update-rules  Download the rules file once and exit
  upgrade       Upgrade the installed binary and systemd unit from a release
  log           Read the systemd journal for the Kunato service
  metrics       Print the Prometheus metrics served by the admin listener
  maintenance   Enter or leave maintenance mode through the admin listener
  admin-access  Open, close, or list administrative access through the admin listener
  console       Run the optional monitoring console process
  edr           Analyze authentication abuse in the offline console history
  banner        Print the Kunato banner
  help          Print this message or the help of the given subcommand(s)

Options:
  -c, --config <PATH>        Path to the YAML configuration file [default: {}]
      --validate             Validate the configuration and exit (server/config modes)
      --disable-protection   Disable DoS/DDoS protection for server mode
      --log-level <LEVEL>    Service log level filter (overrides RUST_LOG)
      --log-format <FORMAT>  Service log output format [default: text] [possible values: text, json]
  -h, --help                 Print help
  -V, --version              Print version
"#,
        DEFAULT_CONFIG_PATH
    )
}

fn init_help() -> String {
    format!(
        r#"Write a starter configuration file and exit.

Usage: kunato init --upstream <URL> [OPTIONS]

Options:
      --upstream <URL>          Upstream URL that Kunato forwards requests to
      --listen <ADDR>           Address to listen on [default: [::]:443]
      --cert-file <PATH>        TLS certificate chain in PEM format (requires --key-file)
      --key-file <PATH>         TLS private key in PEM format (requires --cert-file)
      --acme-domain <DOMAIN>    Obtain certificates automatically through ACME; repeat per domain
      --acme-contact <EMAIL>    Contact email registered with the ACME account (requires --acme-domain)
      --acme-staging            Use the Let's Encrypt staging directory (requires --acme-domain)
      --allowed-host <HOST>     Extra Host name or IP literal; repeat for more names
      --decoy-origin <ORIGIN>   Public HTTPS origin for local decoys (default: first allowed host)
      --no-decoys               Write a configuration without local decoys
      --detection               Write a detection-only configuration instead of blocking
      --rules-file <PATH>       Rules file refreshed by the daily updater [default: {}]
      --rules-url <URL>         URL to download the rules file from [default: {}]
      --overrides-file <PATH>   Optional local overrides file
      --output <PATH>           Output configuration path [default: kunato.yaml]
      --force                   Overwrite an existing configuration file

{}"#,
        DEFAULT_RULES_FILE, DEFAULT_RULES_URL, GLOBAL_OPTIONS
    )
}

fn upgrade_help() -> String {
    format!(
        r#"Upgrade the installed binary and systemd unit from a release,
keeping the configuration, by rerunning the official installer.

Usage: kunato upgrade [OPTIONS]

Options:
      --version <TAG>   Release tag to install (default: the latest release)
      --dry-run         Print what would be downloaded and run without changing anything
      --allow-downgrade Install a release older than the running binary

{}"#,
        GLOBAL_OPTIONS
    )
}

fn log_help() -> String {
    format!(
        r#"Read the systemd journal for the Kunato service.

Usage: kunato log [OPTIONS]

Options:
  -f, --follow               Follow new journal entries
  -n, --lines <N>            Number of journal lines to read
      --since <TIME>         Start time passed to journalctl
      --until <TIME>         End time passed to journalctl
      --ip <IP|CIDR>         Filter by resolved client IP address or CIDR; repeat or comma-separate
      --peer-ip <IP|CIDR>    Filter by transport peer address or CIDR
      --attack <CLASS>       Filter by category-based attack type
      --category <NAME>      Filter by exact rule category name
      --rule <NAME>          Filter by exact rule name
      --action <ACTION>      Filter by logged action [possible values: BLOCK, LOG, MIRAGE]
      --method <METHOD>      Filter by HTTP method
      --status <CODE>        Filter by recorded status code (100-599)
      --path <REGEX>         Filter by request path using a Rust regular expression
      --format <FORMAT>      Viewer output format [default: raw] [possible values: raw, table, json]
      --no-color             Disable ANSI colors in table output
  -u, --unit <UNIT>          systemd unit name to read [default: kunato]
      --journalctl <PATH>    journalctl executable [default: journalctl; restricted as root]
      --list-attacks         List supported attack types and exit

{}"#,
        GLOBAL_OPTIONS
    )
}

fn metrics_help() -> String {
    format!(
        r#"Print the metrics served by the admin listener as a bordered table.

Each sample from `GET /metrics` becomes one row of a metric name and its value,
with values right-aligned. The `# HELP` and `# TYPE` comment lines are omitted,
and timestamp gauges also show the local date and time.

Usage: kunato metrics [OPTIONS]

Options:
      --listen <ADDR>  Admin listener address serving /metrics [default: {}]

{}"#,
        DEFAULT_METRICS_LISTEN, GLOBAL_OPTIONS
    )
}

fn maintenance_help() -> String {
    format!(
        r#"Enter or leave maintenance mode through the admin listener.

While maintenance mode is on, every request receives a `503 Service Unavailable`
maintenance page and the embedded artwork it references, and the upstream is
never contacted. Turning it off restores normal proxy behavior. The switch is
kept in memory and resets when Kunato restarts.

Usage: kunato maintenance <on|off> [OPTIONS]

Options:
      --listen <ADDR>  Admin listener address accepting the control request [default: {}]

{}"#,
        DEFAULT_METRICS_LISTEN, GLOBAL_OPTIONS
    )
}

fn admin_access_help() -> String {
    format!(
        r#"List the configured administrative functions and active overrides, or
open and close access through the admin listener.

`open` makes matching functions accessible and `close` makes them unavailable
until the override expires. With neither `--client` nor `--function`, the
command applies to every client and every configured function, which is the
quick "open everything for a while" / "close everything now" form. The
configured default state applies when no override matches. Overrides are kept
in memory and reset when Kunato restarts.

When `admin_access.presets` is enabled (the default), built-in functions cover
WordPress, Rails, Laravel, generic /admin panels, phpMyAdmin, Adminer,
Tomcat/JBoss consoles, Solr, Spring Actuator, Nextcloud, Ghost, and TYPO3.
`status` lists the effective function names and the current overrides.

Usage: kunato admin-access <status|open|close> [OPTIONS]

Options:
      --listen <ADDR>     Admin listener address accepting the control request [default: {}]
      --client <IP>       Limit the override to one resolved client address
      --function <NAME>   Limit the override to one configured function
      --ttl <DURATION>    Override lifetime, for example 600, 10m, or 1h
                          (default: admin_access.default_ttl)

{}"#,
        DEFAULT_METRICS_LISTEN, GLOBAL_OPTIONS
    )
}

fn console_help() -> String {
    format!(
        r#"Run the optional monitoring console process.

The console collects the loopback statistics snapshot from the configured admin
listener, persists UTC history in its own SQLite directory, and serves a
read-only web interface. It is a separate process: stopping it does not stop
WAF forwarding, and restarting it does not restart the WAF. It never edits
rules, toggles maintenance, or changes administrative access.

The `console` section of the configuration file selects the listener, the
snapshot source, the storage directory, and the optional source allowlist,
authentication, and TLS controls.

Usage: kunato console [OPTIONS]

{}"#,
        GLOBAL_OPTIONS
    )
}

fn edr_help() -> String {
    format!(
        r#"Analyze authentication abuse in the console's offline SQLite history.

The analysis reads `history.sqlite3` directly and never changes it. It looks
for a source that keeps failing authentication slowly (below the login
throttle's burst limit) and for many distinct sources that each fail a few
times on the same authentication endpoint (a distributed reverse-brute-force
campaign). It reports evidence and recommendations; it does not ban or change
the WAF configuration.

The default window is the last complete hour and the default baseline is the
previous seven days of hourly history. Run it from a timer to compare each hour
with the retained baseline.

Usage: kunato edr [OPTIONS]

Options:
      --database <PATH>      Console SQLite database [default: {}]
      --window <DURATION>    Analysis window ending at --until [default: 1h]
      --until <RFC3339>      UTC end, for example 2026-11-23T15:00:00Z
                             [default: the last complete hour]
      --baseline <DURATION>  Baseline before the window; 0s disables it [default: 168h]
      --format <FORMAT>      Output format [default: table] [possible values: table, json]
      --fail-on-findings     Exit with an error when any finding is reported

{}"#,
        DEFAULT_EDR_DATABASE, GLOBAL_OPTIONS
    )
}

fn banner_help() -> String {
    format!(
        r#"Print the Kunato logo banner: the wordmark, tagline, and version in
terminal colors.

Usage: kunato banner [OPTIONS]

Options:
      --no-color  Disable ANSI colors (NO_COLOR and a non-terminal stdout do the same)

{}"#,
        GLOBAL_OPTIONS
    )
}

fn validate_help() -> String {
    format!(
        r#"Validate the configuration (including rules_file and overrides_file) and exit.

Usage: kunato validate

{}"#,
        GLOBAL_OPTIONS
    )
}

fn update_rules_help() -> String {
    format!(
        r#"Download the rules file once and exit.

Usage: kunato update-rules [--due]

Options:
      --due                  Exit 0 without fetching when `next_due` has not elapsed

{}"#,
        GLOBAL_OPTIONS
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, ParseError> {
        Cli::try_parse_from(args.iter().copied())
    }

    #[test]
    fn defaults_are_applied() {
        let cli = parse(&["kunato"]).expect("parse");
        assert!(cli.command.is_none());
        assert_eq!(cli.config, PathBuf::from(DEFAULT_CONFIG_PATH));
        assert_eq!(cli.log_format, LogFormat::Text);
        assert!(!cli.validate);
        assert!(!cli.disable_protection);
    }

    #[test]
    fn accepts_global_options_before_the_subcommand() {
        let cli = parse(&["kunato", "--config", "before.yaml", "log"]).expect("parse");
        assert_eq!(cli.config, PathBuf::from("before.yaml"));
    }

    #[test]
    fn short_flags_cover_help_version_and_config() {
        assert!(matches!(parse(&["kunato", "-h"]), Err(ParseError::Help(_))));
        assert!(matches!(
            parse(&["kunato", "-V"]),
            Err(ParseError::Version(_))
        ));
        let cli = parse(&["kunato", "-c", "short.yaml", "log"]).expect("parse");
        assert_eq!(cli.config, PathBuf::from("short.yaml"));
    }

    #[test]
    fn accepts_global_options_after_the_subcommand() {
        let cli = parse(&[
            "kunato",
            "log",
            "--config",
            "local.yaml",
            "--log-format",
            "json",
        ])
        .expect("parse");
        assert_eq!(cli.config, PathBuf::from("local.yaml"));
        assert_eq!(cli.log_format, LogFormat::Json);
    }

    #[test]
    fn parses_short_flags_and_values() {
        let cli = parse(&[
            "kunato",
            "log",
            "-fn10",
            "-u",
            "kunato-test",
            "--status",
            "429,403",
            "--action",
            "block,LOG",
        ])
        .expect("parse");
        let Some(Command::Log(args)) = cli.command else {
            panic!("expected the log command");
        };
        assert!(args.follow);
        assert_eq!(args.lines, Some(10));
        assert_eq!(args.unit, "kunato-test");
        assert_eq!(args.statuses, vec![429, 403]);
        assert_eq!(args.actions, vec!["block".to_owned(), "LOG".to_owned()]);
    }

    #[test]
    fn parses_edr_window_and_explicit_utc_end() {
        let cli = parse(&[
            "kunato",
            "edr",
            "--database",
            "/tmp/history.sqlite3",
            "--window",
            "6h",
            "--baseline",
            "24h",
            "--until",
            "2026-11-23T15:00:00Z",
            "--format",
            "json",
            "--fail-on-findings",
        ])
        .expect("parse");
        let Some(Command::Edr(args)) = cli.command else {
            panic!("expected the edr command");
        };
        assert_eq!(args.database, PathBuf::from("/tmp/history.sqlite3"));
        assert_eq!(args.window, Duration::from_secs(6 * 3600));
        assert_eq!(args.baseline, Duration::from_secs(24 * 3600));
        assert_eq!(args.until_ms, Some(1_795_446_000_000));
        assert_eq!(args.format, EdrOutputFormat::Json);
        assert!(args.fail_on_findings);
    }

    #[test]
    fn edr_rejects_a_window_that_is_not_whole_minutes() {
        let error = parse(&["kunato", "edr", "--window", "90s"]).expect_err("window");
        assert!(error.to_string().contains("whole number of minutes"));
    }

    #[test]
    fn edr_help_documents_the_offline_read() {
        let error = parse(&["kunato", "help", "edr"]).expect_err("help");
        let text = error.to_string();
        assert!(text.contains("Usage: kunato edr"), "{text}");
        assert!(text.contains("never changes it"), "{text}");
        assert!(text.contains(DEFAULT_EDR_DATABASE), "{text}");
    }

    #[test]
    fn parses_init_defaults_and_requirements() {
        let cli = parse(&["kunato", "init", "--upstream", "http://127.0.0.1:3000"]).expect("parse");
        let Some(Command::Init(args)) = cli.command else {
            panic!("expected the init command");
        };
        assert_eq!(
            args.listen,
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 443))
        );
        assert_eq!(args.rules_file, PathBuf::from(DEFAULT_RULES_FILE));
        assert_eq!(args.rules_url, DEFAULT_RULES_URL);
        assert_eq!(args.output, PathBuf::from("kunato.yaml"));
        assert!(!args.detection);
    }

    #[test]
    fn init_accepts_detection_mode() {
        let cli = parse(&[
            "kunato",
            "init",
            "--upstream",
            "http://127.0.0.1:3000",
            "--detection",
        ])
        .expect("parse");
        let Some(Command::Init(args)) = cli.command else {
            panic!("expected the init command");
        };
        assert!(args.detection);
    }

    #[test]
    fn init_requires_upstream() {
        let error = parse(&["kunato", "init"]).expect_err("upstream is required");
        assert!(error.to_string().contains("--upstream <URL>"));
    }

    #[test]
    fn init_cert_and_key_require_each_other() {
        let error = parse(&[
            "kunato",
            "init",
            "--upstream",
            "http://127.0.0.1:3000",
            "--cert-file",
            "/tmp/cert.pem",
        ])
        .expect_err("key file is required");
        assert!(error.to_string().contains("requires '--key-file <PATH>'"));

        let error = parse(&[
            "kunato",
            "init",
            "--upstream",
            "http://127.0.0.1:3000",
            "--key-file",
            "/tmp/key.pem",
        ])
        .expect_err("cert file is required");
        assert!(error.to_string().contains("requires '--cert-file <PATH>'"));
    }

    #[test]
    fn init_decoy_flags_conflict_and_parse() {
        let cli = parse(&[
            "kunato",
            "init",
            "--upstream",
            "http://127.0.0.1:3000",
            "--decoy-origin",
            "https://example.com",
        ])
        .expect("parse");
        let Some(Command::Init(args)) = cli.command else {
            panic!("expected the init command");
        };
        assert_eq!(args.decoy_origin.as_deref(), Some("https://example.com"));
        assert!(!args.no_decoys);

        let error = parse(&[
            "kunato",
            "init",
            "--upstream",
            "http://127.0.0.1:3000",
            "--decoy-origin",
            "https://example.com",
            "--no-decoys",
        ])
        .expect_err("conflict");
        assert!(error.to_string().contains("--no-decoys"));
    }

    #[test]
    fn init_acme_conflicts_with_manual_tls() {
        let error = parse(&[
            "kunato",
            "init",
            "--upstream",
            "http://127.0.0.1:3000",
            "--acme-domain",
            "example.com",
            "--cert-file",
            "/tmp/cert.pem",
            "--key-file",
            "/tmp/key.pem",
        ])
        .expect_err("acme and manual TLS conflict");
        assert!(error.to_string().contains("cannot be used with"));
    }

    #[test]
    fn init_acme_contact_requires_a_domain() {
        let error = parse(&[
            "kunato",
            "init",
            "--upstream",
            "http://127.0.0.1:3000",
            "--acme-contact",
            "admin@example.com",
        ])
        .expect_err("acme domains are required");
        assert!(
            error
                .to_string()
                .contains("requires '--acme-domain <DOMAIN>'")
        );
    }

    #[test]
    fn upgrade_version_is_a_value() {
        let cli = parse(&["kunato", "upgrade", "--version", "v0.9.0", "--dry-run"]).expect("parse");
        let Some(Command::Upgrade(args)) = cli.command else {
            panic!("expected the upgrade command");
        };
        assert_eq!(args.version.as_deref(), Some("v0.9.0"));
        assert!(args.dry_run);
        assert!(!args.allow_downgrade);
    }

    #[test]
    fn upgrade_accepts_allow_downgrade() {
        let cli = parse(&[
            "kunato",
            "upgrade",
            "--version",
            "v0.9.0",
            "--allow-downgrade",
        ])
        .expect("parse");
        let Some(Command::Upgrade(args)) = cli.command else {
            panic!("expected the upgrade command");
        };
        assert!(args.allow_downgrade);
    }

    #[test]
    fn parses_banner_and_no_color() {
        let cli = parse(&["kunato", "banner"]).expect("parse");
        let Some(Command::Banner(args)) = cli.command else {
            panic!("expected the banner command");
        };
        assert!(!args.no_color);

        let cli = parse(&["kunato", "banner", "--no-color"]).expect("parse");
        let Some(Command::Banner(args)) = cli.command else {
            panic!("expected the banner command");
        };
        assert!(args.no_color);

        assert!(parse(&["kunato", "banner", "--unknown"]).is_err());
    }

    #[test]
    fn banner_help_is_available() {
        let error = parse(&["kunato", "help", "banner"]).expect_err("help exits");
        match error {
            ParseError::Help(text) => {
                assert!(text.contains("Usage: kunato banner"));
                assert!(text.contains("--no-color"));
            }
            other => panic!("expected help, got {other:?}"),
        }
    }

    #[test]
    fn parses_metrics_defaults_and_listen() {
        let cli = parse(&["kunato", "metrics"]).expect("parse");
        let Some(Command::Metrics(args)) = cli.command else {
            panic!("expected the metrics command");
        };
        assert_eq!(args.listen, DEFAULT_METRICS_LISTEN);

        let cli = parse(&["kunato", "metrics", "--listen", "127.0.0.1:9100"]).expect("parse");
        let Some(Command::Metrics(args)) = cli.command else {
            panic!("expected the metrics command");
        };
        assert_eq!(args.listen, SocketAddr::from(([127, 0, 0, 1], 9100)));

        let cli = parse(&["kunato", "metrics", "--listen", "[::1]:9100"]).expect("parse");
        let Some(Command::Metrics(args)) = cli.command else {
            panic!("expected the metrics command");
        };
        assert_eq!(
            args.listen,
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 9100))
        );
    }

    #[test]
    fn metrics_requires_a_loopback_listener() {
        let error =
            parse(&["kunato", "metrics", "--listen", "0.0.0.0:9090"]).expect_err("public address");
        assert!(error.to_string().contains("loopback"));
        assert!(parse(&["kunato", "metrics", "--listen", "nope"]).is_err());
        assert!(parse(&["kunato", "metrics", "--unknown"]).is_err());
    }

    #[test]
    fn help_and_version_are_distinguished() {
        let error = parse(&["kunato", "--help"]).expect_err("help exits");
        assert!(matches!(error, ParseError::Help(_)));

        let error = parse(&["kunato", "log", "--help"]).expect_err("help exits");
        match error {
            ParseError::Help(text) => assert!(text.contains("Usage: kunato log")),
            other => panic!("expected help, got {other:?}"),
        }

        let error = parse(&["kunato", "--version"]).expect_err("version exits");
        match error {
            ParseError::Version(text) => assert!(text.contains(VERSION)),
            other => panic!("expected version, got {other:?}"),
        }
    }

    #[test]
    fn help_subcommand_selects_the_subcommand() {
        let error = parse(&["kunato", "help", "upgrade"]).expect_err("help exits");
        match error {
            ParseError::Help(text) => assert!(text.contains("Usage: kunato upgrade")),
            other => panic!("expected help, got {other:?}"),
        }
    }

    #[test]
    fn metrics_help_mentions_the_default_listener() {
        let error = parse(&["kunato", "help", "metrics"]).expect_err("help exits");
        match error {
            ParseError::Help(text) => {
                assert!(text.contains("Usage: kunato metrics"));
                assert!(text.contains("127.0.0.1:9090"));
            }
            other => panic!("expected help, got {other:?}"),
        }
    }

    #[test]
    fn parses_maintenance_actions_and_listen() {
        let cli = parse(&["kunato", "maintenance", "on"]).expect("parse");
        let Some(Command::Maintenance(args)) = cli.command else {
            panic!("expected the maintenance command");
        };
        assert_eq!(args.action, MaintenanceAction::On);
        assert_eq!(args.listen, DEFAULT_METRICS_LISTEN);
        assert!(args.action.enabled());

        let cli =
            parse(&["kunato", "maintenance", "off", "--listen", "127.0.0.1:9100"]).expect("parse");
        let Some(Command::Maintenance(args)) = cli.command else {
            panic!("expected the maintenance command");
        };
        assert_eq!(args.action, MaintenanceAction::Off);
        assert!(!args.action.enabled());
        assert_eq!(args.listen, SocketAddr::from(([127, 0, 0, 1], 9100)));
    }

    #[test]
    fn maintenance_requires_a_loopback_listener_and_an_action() {
        let error = parse(&["kunato", "maintenance", "on", "--listen", "0.0.0.0:9090"])
            .expect_err("public address");
        assert!(error.to_string().contains("loopback"));

        let error = parse(&["kunato", "maintenance"]).expect_err("action required");
        assert!(error.to_string().contains("<on|off>"), "{error}");

        let error = parse(&["kunato", "maintenance", "maybe"]).expect_err("invalid action");
        assert!(error.to_string().contains("on or off"), "{error}");

        let error = parse(&["kunato", "maintenance", "on", "off"]).expect_err("one action");
        assert!(error.to_string().contains("unexpected"), "{error}");
    }

    #[test]
    fn maintenance_help_mentions_the_default_listener() {
        let error = parse(&["kunato", "help", "maintenance"]).expect_err("help exits");
        match error {
            ParseError::Help(text) => {
                assert!(text.contains("Usage: kunato maintenance <on|off>"));
                assert!(text.contains("127.0.0.1:9090"));
            }
            other => panic!("expected help, got {other:?}"),
        }
    }

    #[test]
    fn parses_admin_access_actions() {
        let cli = parse(&["kunato", "admin-access", "status"]).expect("parse");
        let Some(Command::AdminAccess(args)) = cli.command else {
            panic!("expected the admin-access command");
        };
        assert!(matches!(args.action, AdminAccessAction::Status));
        assert_eq!(args.listen, DEFAULT_METRICS_LISTEN);

        let cli = parse(&["kunato", "admin-access", "open"]).expect("parse");
        let Some(Command::AdminAccess(args)) = cli.command else {
            panic!("expected the admin-access command");
        };
        let AdminAccessAction::Set {
            state,
            client,
            function,
            ttl,
        } = args.action
        else {
            panic!("expected set");
        };
        assert_eq!(state, AccessState::Open);
        assert!(client.is_none());
        assert!(function.is_none());
        assert!(ttl.is_none());

        let cli = parse(&[
            "kunato",
            "admin-access",
            "close",
            "--client",
            "192.0.2.10",
            "--function",
            "wordpress-admin",
            "--ttl",
            "10m",
            "--listen",
            "127.0.0.1:9100",
        ])
        .expect("parse");
        let Some(Command::AdminAccess(args)) = cli.command else {
            panic!("expected the admin-access command");
        };
        let AdminAccessAction::Set {
            state,
            client,
            function,
            ttl,
        } = args.action
        else {
            panic!("expected set");
        };
        assert_eq!(state, AccessState::Close);
        assert_eq!(client, Some("192.0.2.10".parse::<IpAddr>().expect("ip")));
        assert_eq!(function.as_deref(), Some("wordpress-admin"));
        assert_eq!(ttl, Some(Duration::from_secs(600)));
        assert_eq!(args.listen, SocketAddr::from(([127, 0, 0, 1], 9100)));

        let cli = parse(&[
            "kunato",
            "admin-access",
            "open",
            "--function",
            "admin",
            "--ttl",
            "1500ms",
        ])
        .expect("parse");
        let Some(Command::AdminAccess(args)) = cli.command else {
            panic!("expected the admin-access command");
        };
        let AdminAccessAction::Set {
            state,
            client,
            function,
            ttl,
        } = args.action
        else {
            panic!("expected set");
        };
        assert_eq!(state, AccessState::Open);
        assert!(client.is_none());
        assert_eq!(function.as_deref(), Some("admin"));
        assert_eq!(
            ttl,
            Some(Duration::from_secs(2)),
            "sub-second remainders must round up to whole seconds"
        );

        let cli =
            parse(&["kunato", "admin-access", "close", "--client", "2001:db8::1"]).expect("parse");
        let Some(Command::AdminAccess(args)) = cli.command else {
            panic!("expected the admin-access command");
        };
        let AdminAccessAction::Set { state, client, .. } = args.action else {
            panic!("expected set");
        };
        assert_eq!(state, AccessState::Close);
        assert_eq!(client, Some("2001:db8::1".parse::<IpAddr>().expect("ip")));
    }

    #[test]
    fn rejects_invalid_admin_access_arguments() {
        for (args, expected) in [
            (vec!["kunato", "admin-access"], "<status|open|close>"),
            (
                vec!["kunato", "admin-access", "grant"],
                "status, open, or close",
            ),
            (
                vec!["kunato", "admin-access", "open", "--client", "not-an-ip"],
                "an IP address",
            ),
            (
                vec!["kunato", "admin-access", "open", "--function", "bad name"],
                "1-64 ASCII letters",
            ),
            (
                vec!["kunato", "admin-access", "open", "--ttl", "soon"],
                "a duration",
            ),
            (
                vec!["kunato", "admin-access", "open", "--ttl", "0"],
                "at least 1s",
            ),
            (
                vec!["kunato", "admin-access", "close", "--ttl", "500ms"],
                "at least 1s",
            ),
            (
                vec!["kunato", "admin-access", "status", "--client", "192.0.2.10"],
                "cannot be used with this subcommand",
            ),
            (
                vec!["kunato", "admin-access", "status", "--function", "admin"],
                "cannot be used with this subcommand",
            ),
            (
                vec!["kunato", "admin-access", "status", "--ttl", "10m"],
                "cannot be used with this subcommand",
            ),
            (
                vec!["kunato", "admin-access", "open", "--listen", "0.0.0.0:9090"],
                "loopback",
            ),
            (
                vec!["kunato", "admin-access", "open", "extra"],
                "unexpected",
            ),
        ] {
            let error = parse(&args).expect_err("must fail");
            assert!(
                error.to_string().contains(expected),
                "expected `{expected}` in {error}"
            );
        }
    }

    #[test]
    fn admin_access_help_lists_the_actions() {
        let error = parse(&["kunato", "help", "admin-access"]).expect_err("help exits");
        match error {
            ParseError::Help(text) => {
                assert!(text.contains("Usage: kunato admin-access"));
                assert!(text.contains("status|open|close"));
                assert!(text.contains("127.0.0.1:9090"));
            }
            other => panic!("expected help, got {other:?}"),
        }
        let error = parse(&["kunato", "--help"]).expect_err("help exits");
        match error {
            ParseError::Help(text) => assert!(text.contains("admin-access")),
            other => panic!("expected help, got {other:?}"),
        }
    }

    #[test]
    fn rejects_unknown_arguments_and_subcommands() {
        assert!(parse(&["kunato", "--unknown"]).is_err());
        assert!(parse(&["kunato", "unknown"]).is_err());
        assert!(parse(&["kunato", "init", "--unknown"]).is_err());
        assert!(parse(&["kunato", "log", "--config"]).is_err());
    }

    #[test]
    fn rejects_duplicate_scalar_options() {
        let error = parse(&["kunato", "--config", "a.yaml", "--config", "b.yaml"])
            .expect_err("duplicate config");
        assert!(error.to_string().contains("cannot be used multiple times"));
    }

    #[test]
    fn rejects_invalid_values() {
        assert!(parse(&["kunato", "log", "--status", "99"]).is_err());
        assert!(parse(&["kunato", "log", "--status", "600"]).is_err());
        assert!(parse(&["kunato", "log", "--action", "ALLOW"]).is_err());
        assert!(parse(&["kunato", "log", "--format", "yaml"]).is_err());
        assert!(parse(&["kunato", "--log-format", "yaml"]).is_err());
        assert!(parse(&["kunato", "init", "--upstream", "x", "--listen", "nope"]).is_err());
    }

    #[test]
    fn accepts_equals_and_attached_short_values() {
        let cli = parse(&[
            "kunato",
            "--config=local.yaml",
            "log",
            "-n=25",
            "--format=json",
        ])
        .expect("parse");
        assert_eq!(cli.config, PathBuf::from("local.yaml"));
        let Some(Command::Log(args)) = cli.command else {
            panic!("expected the log command");
        };
        assert_eq!(args.lines, Some(25));
        assert_eq!(args.format, LogOutputFormat::Json);
    }

    #[test]
    fn console_subcommand_takes_only_global_options() {
        let cli = parse(&["kunato", "--config", "console.yaml", "console"]).expect("parse");
        assert!(matches!(cli.command, Some(Command::Console)));
        assert_eq!(cli.config, PathBuf::from("console.yaml"));

        assert!(parse(&["kunato", "console", "--listen", "127.0.0.1:9091"]).is_err());
        assert!(parse(&["kunato", "console", "extra"]).is_err());
    }

    #[test]
    fn console_help_documents_the_read_only_process() {
        let error = parse(&["kunato", "help", "console"]).expect_err("help exits");
        match error {
            ParseError::Help(text) => {
                assert!(text.contains("Usage: kunato console"), "{text}");
                assert!(text.contains("read-only"), "{text}");
                assert!(text.contains("separate process"), "{text}");
            }
            other => panic!("expected help, got {other:?}"),
        }
    }
}
