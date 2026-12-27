//! Bounded GraphQL document analysis for the automatic complexity limit.
//!
//! The analyzer never trusts the request's declared content type: a JSON body
//! is parsed as JSON regardless of how it is labelled, so relabelling a query
//! as `text/plain` does not hide it. Fragment spreads are expanded when both
//! the depth and the field count are computed, because a document can carry
//! arbitrarily deep or wide structure behind a short top-level query.
//!
//! Anything that is not a valid GraphQL document is ignored here and left to
//! the application, which rejects it. Failed analysis and truncated bodies are
//! the exception: the caller refuses to forward a body it could not inspect.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;

use http::header::{CONTENT_TYPE, HeaderMap};
use serde::Deserialize;
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};

/// Upper bound for parsed selection nodes. This bounds analyzer memory
/// independently of the configured field limit.
const MAX_NODES: usize = 20_000;
/// Upper bound across every document in one request (a batch or repeated
/// `query` fields). A batch must not multiply the parser budget.
const MAX_TOTAL_NODES: usize = MAX_NODES * 8;
/// Inline fragments do not add a selection level, but they do add parser
/// recursion. Cap them relative to the configured depth so a body full of
/// `...{` cannot overflow the worker stack.
const MAX_INLINE_NESTING: usize = 64;
/// How many documents may be carried by one request (a batch or repeated
/// `query` fields). More than this is rejected rather than silently ignored.
const MAX_CANDIDATES: usize = 256;
/// How many JSON-looking lines are tried in a flattened multipart body.

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_depth: usize,
    pub max_fields: usize,
    pub block_introspection: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    Introspection,
    TooDeep { depth: usize },
    TooManyFields { fields: usize },
    TooComplex,
    Incomplete,
    Uninspectable,
    Cyclic,
    Ambiguous,
}

/// Inspects every GraphQL document carried by the request. Returns `None` when
/// the request is not GraphQL or stays within the configured limits.
pub fn inspect(
    uri_query: Option<&str>,
    headers: &HeaderMap,
    body: &[u8],
    body_truncated: bool,
    limits: Limits,
) -> Option<Violation> {
    // A truncated body can hold a shallow document in the prefix and the
    // executed (deep) one after it, or a later duplicate of the same field.
    // Nothing short of inspecting the whole body can prove which document the
    // upstream will execute, so fail closed before parsing anything.
    if body_truncated {
        return Some(Violation::Incomplete);
    }
    // serde_json and the origin's JSON parser can disagree about recursion
    // (serde_json caps nesting at 128). Reject a JSON-shaped body that exceeds
    // the engine's structured depth before any parser-specific behavior can
    // turn into a fail-open fallback.
    if !body.is_empty()
        && json_request_expected(headers, body)
        && crate::decoding::structured_body_depth_error(headers, body).is_some()
    {
        return Some(Violation::Uninspectable);
    }
    let candidates = match candidates(uri_query, headers, body) {
        Ok(candidates) => candidates,
        Err(violation) => return Some(violation),
    };
    if limits.block_introspection
        && candidates
            .iter()
            .any(|candidate| contains_introspection(candidate))
    {
        return Some(Violation::Introspection);
    }
    if candidates.is_empty() {
        // A multipart body is the one shape where forwarding an unextracted
        // document is dangerous: the parser supports several boundary
        // interpretations and part orders, so a body with no readable
        // `operations` document is refused instead of being passed through
        // uninspected.
        if media_type(headers).as_deref() == Some("multipart/form-data") {
            return Some(Violation::Uninspectable);
        }
        return None;
    }

    let mut analysed = false;
    let mut total_fields = 0usize;
    let mut total_nodes = 0usize;
    for candidate in &candidates {
        match Document::parse(candidate, limits.max_depth) {
            Ok(document) => {
                total_nodes = total_nodes.saturating_add(document.nodes);
                if total_nodes > MAX_TOTAL_NODES {
                    return Some(Violation::TooComplex);
                }
                analysed = true;
                if let Some(violation) = document.analyse(limits, &mut total_fields) {
                    return Some(violation);
                }
            }
            Err(ParseError::TooDeep { depth }) => return Some(Violation::TooDeep { depth }),
            Err(ParseError::TooComplex) => return Some(Violation::TooComplex),
            Err(ParseError::Ambiguous) => return Some(Violation::Ambiguous),
            Err(ParseError::Syntax) => {}
        }
    }

    if !analysed && media_type(headers).as_deref() == Some("multipart/form-data") {
        return Some(Violation::Uninspectable);
    }
    None
}

#[derive(Debug, Clone)]
enum Selection {
    Field { child: Option<Vec<Selection>> },
    Spread { name: String },
    Inline { child: Vec<Selection> },
}

enum SelectionHead {
    Complete(Selection),
    FieldSet,
    InlineSet,
}

#[derive(Debug, Default)]
struct Document {
    operations: Vec<Vec<Selection>>,
    fragments: HashMap<String, Vec<Selection>>,
    nodes: usize,
}

#[derive(Debug, Clone, Copy, Default)]
struct Metrics {
    depth: usize,
    fields: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Visit {
    Visiting,
    Done,
}

#[derive(Debug)]
enum ParseError {
    Syntax,
    TooDeep { depth: usize },
    TooComplex,
    Ambiguous,
}

impl Document {
    fn parse(source: &str, max_depth: usize) -> Result<Self, ParseError> {
        let mut parser = Parser {
            src: source.as_bytes(),
            pos: 0,
            max_depth,
            nodes: 0,
        };
        let mut document = Self::default();
        loop {
            parser.skip_ignored();
            if parser.at_end() {
                break;
            }
            // Executable definitions may carry a description string before the
            // `query`/`mutation`/`subscription`/`fragment` keyword. Skipping it
            // keeps the parser aligned with the GraphQL Oct 2021 grammar
            // instead of treating the document as unparseable and passing it.
            if parser.peek_byte() == Some(b'"') {
                parser.skip_string()?;
                continue;
            }
            if parser.peek_byte() == Some(b'{') {
                document.operations.push(parser.parse_operation()?);
                continue;
            }
            let Some(name) = parser.peek_name() else {
                return Err(ParseError::Syntax);
            };
            if name == "fragment" {
                parser.take_name();
                let (name, selections) = parser.parse_fragment()?;
                if document.fragments.insert(name, selections).is_some() {
                    return Err(ParseError::Ambiguous);
                }
            } else {
                document.operations.push(parser.parse_operation()?);
            }
        }
        if document.operations.is_empty() {
            return Err(ParseError::Syntax);
        }
        document.nodes = parser.nodes;
        Ok(document)
    }

    fn analyse(&self, limits: Limits, total_fields: &mut usize) -> Option<Violation> {
        if self
            .operations
            .iter()
            .any(|operation| self.has_undefined_spread(operation))
        {
            return Some(Violation::Ambiguous);
        }
        let reachable = self.reachable_fragments();
        let mut states: HashMap<&str, Visit> = HashMap::new();
        let mut metrics: HashMap<&str, Metrics> = HashMap::new();

        for &name in &reachable {
            if states.get(name).copied() == Some(Visit::Done) {
                continue;
            }
            if self
                .fragments
                .get(name)
                .is_some_and(|selections| self.has_undefined_spread(selections))
            {
                return Some(Violation::Ambiguous);
            }
            let mut stack: Vec<(&str, bool)> = vec![(name, false)];
            while let Some((current, exiting)) = stack.pop() {
                if exiting {
                    let selections = self.fragments.get(current)?;
                    let metric = evaluate(selections, &metrics, limits)?;
                    metrics.insert(current, metric);
                    states.insert(current, Visit::Done);
                    continue;
                }
                match states.get(current).copied() {
                    Some(Visit::Done) => continue,
                    Some(Visit::Visiting) => return Some(Violation::Cyclic),
                    None => {}
                }
                states.insert(current, Visit::Visiting);
                stack.push((current, true));
                let selections = self.fragments.get(current)?;
                for spread in spreads(selections) {
                    match states.get(spread).copied() {
                        Some(Visit::Visiting) => return Some(Violation::Cyclic),
                        Some(Visit::Done) => {}
                        None => {
                            if self.fragments.contains_key(spread) {
                                stack.push((spread, false));
                            }
                        }
                    }
                }
            }
        }

        for operation in &self.operations {
            let metric = evaluate(operation, &metrics, limits)?;
            if metric.depth > limits.max_depth {
                return Some(Violation::TooDeep {
                    depth: metric.depth,
                });
            }
            *total_fields = total_fields.saturating_add(metric.fields);
            if *total_fields > limits.max_fields {
                return Some(Violation::TooManyFields {
                    fields: *total_fields,
                });
            }
        }
        None
    }

    fn reachable_fragments(&self) -> Vec<&str> {
        let mut seen = HashSet::new();
        let mut pending: Vec<&str> = Vec::new();
        for operation in &self.operations {
            pending.extend(spreads(operation));
        }
        let mut reachable = Vec::new();
        while let Some(name) = pending.pop() {
            if !seen.insert(name) {
                continue;
            }
            if let Some(selections) = self.fragments.get(name) {
                reachable.push(name);
                pending.extend(spreads(selections));
            }
        }
        reachable
    }

    fn has_undefined_spread(&self, selections: &[Selection]) -> bool {
        selections.iter().any(|selection| match selection {
            Selection::Spread { name } => !self.fragments.contains_key(name.as_str()),
            Selection::Field { child: Some(child) } => self.has_undefined_spread(child),
            Selection::Inline { child } => self.has_undefined_spread(child),
            Selection::Field { child: None } => false,
        })
    }
}

fn spreads(selections: &[Selection]) -> Vec<&str> {
    let mut names = Vec::new();
    for selection in selections {
        match selection {
            Selection::Spread { name } => names.push(name.as_str()),
            Selection::Field { child: Some(child) } => names.extend(spreads(child)),
            Selection::Inline { child } => names.extend(spreads(child)),
            Selection::Field { child: None } => {}
        }
    }
    names
}

/// Computes the expanded depth and field count of one selection set. Fragment
/// metrics are memoized by the caller, so shared fragments are evaluated once.
fn evaluate(
    selections: &[Selection],
    fragments: &HashMap<&str, Metrics>,
    limits: Limits,
) -> Option<Metrics> {
    let mut metric = Metrics::default();
    for selection in selections {
        match selection {
            Selection::Field { child } => {
                metric.fields = metric.fields.saturating_add(1);
                if let Some(child) = child {
                    let child = evaluate(child, fragments, limits)?;
                    metric.depth = metric.depth.max(child.depth.saturating_add(1));
                    metric.fields = metric.fields.saturating_add(child.fields);
                } else {
                    metric.depth = metric.depth.max(1);
                }
            }
            Selection::Spread { name } => {
                let fragment = fragments.get(name.as_str())?;
                metric.depth = metric.depth.max(fragment.depth);
                metric.fields = metric.fields.saturating_add(fragment.fields);
            }
            Selection::Inline { child } => {
                let child = evaluate(child, fragments, limits)?;
                metric.depth = metric.depth.max(child.depth);
                metric.fields = metric.fields.saturating_add(child.fields);
            }
        }
        if metric.depth > limits.max_depth || metric.fields > limits.max_fields {
            return Some(metric);
        }
    }
    Some(metric)
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    max_depth: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn at_end(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek_byte(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn starts_with(&self, prefix: &[u8]) -> bool {
        self.src
            .get(self.pos..)
            .is_some_and(|rest| rest.starts_with(prefix))
    }

    fn skip_ignored(&mut self) {
        loop {
            // graphql-js and the GraphQL lexer treat U+FEFF as an ignored
            // token between any two tokens, not only at the start of the
            // document. Skipping it everywhere keeps the analyzer aligned.
            if self.starts_with(&[0xEF, 0xBB, 0xBF]) {
                self.pos += 3;
                continue;
            }
            match self.peek_byte() {
                Some(b' ' | b'\t' | b'\n' | b'\r' | b',') => self.pos += 1,
                Some(b'#') => {
                    while let Some(byte) = self.peek_byte() {
                        self.pos += 1;
                        if byte == b'\n' || byte == b'\r' {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
    }

    fn peek_name(&self) -> Option<&'a str> {
        let start = self.pos;
        let first = *self.src.get(start)?;
        if !is_name_start(first) {
            return None;
        }
        let mut end = start + 1;
        while end < self.src.len() && is_name_continue(self.src[end]) {
            end += 1;
        }
        std::str::from_utf8(&self.src[start..end]).ok()
    }

    fn take_name(&mut self) -> Option<&'a str> {
        let name = self.peek_name()?;
        self.pos += name.len();
        Some(name)
    }

    fn expect_name(&mut self, expected: &str) -> Result<(), ParseError> {
        self.skip_ignored();
        match self.take_name() {
            Some(name) if name == expected => Ok(()),
            _ => Err(ParseError::Syntax),
        }
    }

    fn eat_punct(&mut self, punct: u8) -> bool {
        self.skip_ignored();
        if self.peek_byte() == Some(punct) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, punct: u8) -> Result<(), ParseError> {
        if self.eat_punct(punct) {
            Ok(())
        } else {
            Err(ParseError::Syntax)
        }
    }

    fn bump_node(&mut self) -> Result<(), ParseError> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(ParseError::TooComplex);
        }
        Ok(())
    }

    fn parse_operation(&mut self) -> Result<Vec<Selection>, ParseError> {
        self.skip_ignored();
        if self.peek_byte() == Some(b'{') {
            return self.parse_selection_set(1, 1);
        }
        let keyword = self.take_name().ok_or(ParseError::Syntax)?;
        if !matches!(keyword, "query" | "mutation" | "subscription") {
            return Err(ParseError::Syntax);
        }
        self.skip_ignored();
        if self.peek_name().is_some() {
            self.take_name();
        }
        self.skip_ignored();
        if self.peek_byte() == Some(b'(') {
            self.pos += 1;
            self.skip_paren_body()?;
        }
        self.skip_directives()?;
        self.parse_selection_set(1, 1)
    }

    fn parse_fragment(&mut self) -> Result<(String, Vec<Selection>), ParseError> {
        self.skip_ignored();
        let name = self.take_name().ok_or(ParseError::Syntax)?.to_owned();
        self.expect_name("on")?;
        self.skip_ignored();
        self.take_name().ok_or(ParseError::Syntax)?;
        self.skip_directives()?;
        let selections = self.parse_selection_set(1, 1)?;
        Ok((name, selections))
    }

    fn parse_selection_set(
        &mut self,
        depth: usize,
        nesting: usize,
    ) -> Result<Vec<Selection>, ParseError> {
        if depth > self.max_depth {
            return Err(ParseError::TooDeep { depth });
        }
        if nesting > self.max_depth.saturating_add(MAX_INLINE_NESTING) {
            return Err(ParseError::TooComplex);
        }
        enum Kind {
            Root,
            Field,
            Inline,
        }
        struct Frame {
            kind: Kind,
            depth: usize,
            nesting: usize,
            selections: Vec<Selection>,
        }
        self.expect_punct(b'{')?;
        let mut stack = vec![Frame {
            kind: Kind::Root,
            depth,
            nesting,
            selections: Vec::new(),
        }];
        loop {
            self.skip_ignored();
            if self.eat_punct(b'}') {
                let frame = stack.pop().ok_or(ParseError::Syntax)?;
                let Some(parent) = stack.last_mut() else {
                    return Ok(frame.selections);
                };
                parent.selections.push(match frame.kind {
                    Kind::Field => Selection::Field {
                        child: Some(frame.selections),
                    },
                    Kind::Inline => Selection::Inline {
                        child: frame.selections,
                    },
                    Kind::Root => return Err(ParseError::Syntax),
                });
                continue;
            }
            if self.at_end() {
                return Err(ParseError::Syntax);
            }
            let parent = stack.last_mut().ok_or(ParseError::Syntax)?;
            let (kind, child_depth) = match self.parse_selection_head()? {
                SelectionHead::Complete(selection) => {
                    parent.selections.push(selection);
                    continue;
                }
                SelectionHead::FieldSet => (Kind::Field, parent.depth + 1),
                SelectionHead::InlineSet => (Kind::Inline, parent.depth),
            };
            let child_nesting = parent.nesting + 1;
            if child_depth > self.max_depth {
                return Err(ParseError::TooDeep { depth: child_depth });
            }
            if child_nesting > self.max_depth.saturating_add(MAX_INLINE_NESTING) {
                return Err(ParseError::TooComplex);
            }
            self.expect_punct(b'{')?;
            stack.push(Frame {
                kind,
                depth: child_depth,
                nesting: child_nesting,
                selections: Vec::new(),
            });
        }
    }

    fn parse_selection_head(&mut self) -> Result<SelectionHead, ParseError> {
        self.bump_node()?;
        self.skip_ignored();
        if self.eat_punct(b'.') {
            self.expect_punct(b'.')?;
            self.expect_punct(b'.')?;
            self.skip_ignored();
            if self.peek_name() == Some("on") {
                self.take_name();
                self.skip_ignored();
                self.take_name().ok_or(ParseError::Syntax)?;
                self.skip_directives()?;
                return Ok(SelectionHead::InlineSet);
            }
            if self.peek_byte() == Some(b'@') {
                self.skip_directives()?;
                return Ok(SelectionHead::InlineSet);
            }
            if self.peek_byte() == Some(b'{') {
                return Ok(SelectionHead::InlineSet);
            }
            let name = self.take_name().ok_or(ParseError::Syntax)?.to_owned();
            self.skip_directives()?;
            return Ok(SelectionHead::Complete(Selection::Spread { name }));
        }

        self.take_name().ok_or(ParseError::Syntax)?;
        self.skip_ignored();
        if self.eat_punct(b':') {
            self.skip_ignored();
            self.take_name().ok_or(ParseError::Syntax)?;
        }
        self.skip_arguments()?;
        self.skip_directives()?;
        self.skip_ignored();
        if self.peek_byte() == Some(b'{') {
            Ok(SelectionHead::FieldSet)
        } else {
            Ok(SelectionHead::Complete(Selection::Field { child: None }))
        }
    }

    fn skip_arguments(&mut self) -> Result<(), ParseError> {
        self.skip_ignored();
        if self.eat_punct(b'(') {
            self.skip_paren_body()?;
        }
        Ok(())
    }

    fn skip_directives(&mut self) -> Result<(), ParseError> {
        loop {
            self.skip_ignored();
            if !self.eat_punct(b'@') {
                return Ok(());
            }
            self.skip_ignored();
            self.take_name().ok_or(ParseError::Syntax)?;
            self.skip_arguments()?;
        }
    }

    fn skip_paren_body(&mut self) -> Result<(), ParseError> {
        let mut depth = 1usize;
        loop {
            self.skip_ignored();
            let byte = self.peek_byte().ok_or(ParseError::Syntax)?;
            match byte {
                b'"' => self.skip_string()?,
                b'(' => {
                    self.pos += 1;
                    depth += 1;
                }
                b')' => {
                    self.pos += 1;
                    depth -= 1;
                    if depth == 0 {
                        return Ok(());
                    }
                }
                _ => self.pos += 1,
            }
        }
    }

    fn skip_string(&mut self) -> Result<(), ParseError> {
        if self.starts_with(b"\"\"\"") {
            self.pos += 3;
            loop {
                if self.starts_with(b"\\\"\"\"") {
                    self.pos += 4;
                    continue;
                }
                if self.starts_with(b"\"\"\"") {
                    self.pos += 3;
                    return Ok(());
                }
                if self.at_end() {
                    return Err(ParseError::Syntax);
                }
                self.pos += 1;
            }
        }
        self.pos += 1;
        loop {
            let byte = self.peek_byte().ok_or(ParseError::Syntax)?;
            self.pos += 1;
            match byte {
                b'\\' => {
                    if self.at_end() {
                        return Err(ParseError::Syntax);
                    }
                    self.pos += 1;
                }
                b'"' => return Ok(()),
                b'\n' | b'\r' => return Err(ParseError::Syntax),
                _ => {}
            }
        }
    }
}

fn is_name_start(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphabetic()
}

fn is_name_continue(byte: u8) -> bool {
    is_name_start(byte) || byte.is_ascii_digit()
}

fn contains_introspection(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut in_string = false;
    let mut block_string = false;
    let mut in_comment = false;
    while index < bytes.len() {
        if in_comment {
            // GraphQL comments end at either line terminator.
            if matches!(bytes[index], b'\n' | b'\r') {
                in_comment = false;
            }
            index += 1;
            continue;
        }
        if in_string {
            if block_string {
                // Inside a block string, `\\\"\"\"` is an escaped quote
                // sequence, not the terminator. The parser treats it the same
                // way, so the scanner must not end the string early.
                if bytes[index] == b'\\'
                    && index + 3 < bytes.len()
                    && &bytes[index + 1..index + 4] == b"\"\"\""
                {
                    index += 4;
                } else if index + 2 < bytes.len() && &bytes[index..index + 3] == b"\"\"\"" {
                    in_string = false;
                    block_string = false;
                    index += 3;
                } else {
                    index += 1;
                }
            } else if bytes[index] == b'\\' {
                index += 2;
            } else if bytes[index] == b'"' {
                in_string = false;
                index += 1;
            } else {
                index += 1;
            }
            continue;
        }
        match bytes[index] {
            b'#' => in_comment = true,
            b'"' => {
                block_string = index + 2 < bytes.len() && &bytes[index..index + 3] == b"\"\"\"";
                in_string = true;
                index += if block_string { 3 } else { 1 };
                continue;
            }
            _ => {}
        }
        for marker in ["__schema", "__type"] {
            if bytes[index..].starts_with(marker.as_bytes()) {
                let before = index
                    .checked_sub(1)
                    .and_then(|previous| bytes.get(previous))
                    .copied();
                let after = bytes.get(index + marker.len()).copied();
                let name_char = |byte: u8| byte == b'_' || byte.is_ascii_alphanumeric();
                if !before.is_some_and(name_char) && !after.is_some_and(name_char) {
                    return true;
                }
            }
        }
        index += 1;
    }
    false
}

fn media_type(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    let media = value.split(';').next()?.trim().to_ascii_lowercase();
    (!media.is_empty()).then_some(media)
}

fn candidates(
    uri_query: Option<&str>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Vec<String>, Violation> {
    let body = body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body);
    let mut candidates = Vec::new();
    if let Some(query) = uri_query {
        collect_form_queries(query, &mut candidates);
    }
    if body.is_empty() {
        return Ok(deduplicate(candidates));
    }

    let media = media_type(headers);
    if media.as_deref() == Some("application/graphql")
        && let Ok(text) = std::str::from_utf8(body)
    {
        push_candidate(&mut candidates, text);
    }
    if json_request_expected(headers, body) {
        collect_json_body_queries(body, &mut candidates)?;
    }
    if let Ok(text) = std::str::from_utf8(body) {
        collect_form_queries(text, &mut candidates);
    }
    if media.as_deref() == Some("multipart/form-data") {
        collect_multipart_queries(body, headers, &mut candidates)?;
    }
    if candidates.is_empty()
        && let Ok(text) = std::str::from_utf8(body)
    {
        // The endpoint is already known to be GraphQL, so fall back to the raw
        // body as a document candidate. This keeps a valid query visible when
        // the client lies about its content type; the parser rejects anything
        // that is not a document.
        push_candidate(&mut candidates, text);
    }
    let candidates = deduplicate(candidates);
    if candidates.len() > MAX_CANDIDATES {
        return Err(Violation::TooComplex);
    }
    Ok(candidates)
}

/// A JSON request object or batch is expected when the declared type is JSON
/// or the body starts like one. A raw GraphQL shorthand query also starts with
/// `{`, but its first token is a field name rather than a quoted key.
fn json_request_expected(headers: &HeaderMap, body: &[u8]) -> bool {
    let media = media_type(headers);
    if media.as_deref().is_some_and(|media| {
        media == "application/json"
            || media.ends_with("+json")
            || media.contains("/json")
            || media.contains("-json")
    }) {
        return true;
    }
    let body = body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body);
    let body = body.trim_ascii_start();
    let mut rest = match body.first() {
        Some(b'{') => &body[1..],
        Some(b'[') => &body[1..],
        _ => return false,
    };
    rest = rest.trim_ascii_start();
    matches!(rest.first(), Some(b'"' | b'{' | b'['))
}

/// Collect GraphQL documents from the parts of a multipart body. Each part is
/// parsed on its own, so a binary file part next to `operations` cannot hide
/// the query by failing a whole-body UTF-8 conversion, and decoy lines in
/// another part cannot consume a per-body attempt budget.
fn collect_multipart_queries(
    body: &[u8],
    headers: &HeaderMap,
    candidates: &mut Vec<String>,
) -> Result<(), Violation> {
    let Some(content_type) = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return Ok(());
    };
    let Ok(boundaries) = crate::decoding::multipart_boundaries(content_type) else {
        return Err(Violation::Uninspectable);
    };
    if boundaries.is_empty() {
        return Err(Violation::Uninspectable);
    }
    for boundary in boundaries {
        let Some(parts) = crate::decoding::multipart_parts(body, &boundary) else {
            return Err(Violation::Uninspectable);
        };
        for part in parts {
            // Uploaded file parts are content, not GraphQL operations; allowing
            // a decoy query inside a file part to satisfy `analysed` would hide
            // an unreadable `operations` part.
            if part.has_filename() {
                continue;
            }
            let value = part.value.trim_ascii();
            let is_operations = part
                .name()
                .is_some_and(|name| name.eq_ignore_ascii_case("operations"));
            let json_part = is_operations
                || part
                    .declared_content_type()
                    .is_some_and(|media| media.contains("json"))
                || value.starts_with(b"{")
                || value.starts_with(b"[");
            if json_part {
                collect_json_body_queries(value, candidates)?;
            } else if let Ok(text) = std::str::from_utf8(value) {
                collect_json_text_queries(text, candidates);
            }
        }
    }
    Ok(())
}

/// Extracts `query` values from a JSON GraphQL request without materializing
/// the whole document tree. Non-query members (notably `variables`) are skipped
/// through `IgnoredAny`, so a one-megabyte body does not turn into a one-
/// megabyte `serde_json::Value` graph. Both members of a duplicate `query` key
/// are collected, so a disagreement between first-wins and last-wins parsers
/// cannot hide a document.
/// A `query` member of a GraphQL request object. Non-string values are
/// consumed without building a value tree; a request with duplicate `query`
/// keys still contributes every string value, regardless of whether the
/// upstream parser keeps the first or the last.
enum QueryValue {
    Text(String),
    Other,
}

impl<'de> Deserialize<'de> for QueryValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct QueryValueVisitor;

        impl<'de> Visitor<'de> for QueryValueVisitor {
            type Value = QueryValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a GraphQL query string")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(QueryValue::Text(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(QueryValue::Text(value))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(QueryValue::Other)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(QueryValue::Other)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(QueryValue::Other)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(QueryValue::Other)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(QueryValue::Other)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(QueryValue::Other)
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                QueryValue::deserialize(deserializer)
            }

            fn visit_bytes<E>(self, _: &[u8]) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(QueryValue::Other)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(QueryValue::Other)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(QueryValue::Other)
            }
        }

        deserializer.deserialize_any(QueryValueVisitor)
    }
}

#[derive(Debug, Default)]
struct QueryDocuments {
    queries: Vec<String>,
    payload_queries: Vec<String>,
    operation: Option<String>,
}

impl<'de> Deserialize<'de> for QueryDocuments {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct DocumentsVisitor;

        impl<'de> Visitor<'de> for DocumentsVisitor {
            type Value = QueryDocuments;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a GraphQL request object or batch array")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut documents = QueryDocuments::default();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "query" => {
                            if let QueryValue::Text(query) = map.next_value::<QueryValue>()? {
                                documents.queries.push(query);
                            }
                        }
                        // graphql-ws `start` and graphql-transport-ws
                        // `subscribe` carry the executable document under
                        // `payload.query`. Collect it without materializing
                        // `variables`.
                        "payload" => {
                            let payload: PayloadDocuments = map.next_value()?;
                            documents.payload_queries.extend(payload.queries);
                        }
                        "type" => {
                            if let QueryValue::Text(kind) = map.next_value::<QueryValue>()? {
                                documents.operation = Some(kind);
                            }
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(documents)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut documents = QueryDocuments::default();
                while let Some(element) = seq.next_element::<QueryDocuments>()? {
                    documents.queries.extend(element.queries);
                    documents.payload_queries.extend(element.payload_queries);
                    if documents.operation.is_none() {
                        documents.operation = element.operation;
                    }
                }
                Ok(documents)
            }
        }

        deserializer.deserialize_any(DocumentsVisitor)
    }
}

/// The operation payload of a GraphQL-over-WebSocket envelope. A `payload` may
/// be absent, `null`, or a non-standard scalar; only a `query` string is
/// collected, and every other shape is consumed without failing the request.
#[derive(Debug, Default)]
struct PayloadDocuments {
    queries: Vec<String>,
}

impl<'de> Deserialize<'de> for PayloadDocuments {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct PayloadVisitor;

        impl<'de> Visitor<'de> for PayloadVisitor {
            type Value = PayloadDocuments;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a GraphQL operation payload")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut payload = PayloadDocuments::default();
                while let Some(key) = map.next_key::<String>()? {
                    if key == "query" {
                        if let QueryValue::Text(query) = map.next_value::<QueryValue>()? {
                            payload.queries.push(query);
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(payload)
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(PayloadDocuments::default())
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(PayloadDocuments::default())
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(PayloadDocuments::default())
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(PayloadDocuments::default())
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(PayloadDocuments::default())
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(PayloadDocuments::default())
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(PayloadDocuments::default())
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                PayloadDocuments::deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                // A non-standard payload array is consumed, not interpreted.
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(PayloadDocuments::default())
            }
        }

        deserializer.deserialize_any(PayloadVisitor)
    }
}

fn collect_json_body_queries(body: &[u8], candidates: &mut Vec<String>) -> Result<(), Violation> {
    match serde_json::from_slice::<QueryDocuments>(body) {
        Ok(documents) => {
            // An operation envelope does not prove that the endpoint ignores a
            // top-level `query`: a GraphQL-over-HTTP server executes that member
            // and ignores the envelope fields, so every document the request
            // carries is inspected, not just the branch an attacker selects.
            let envelope = documents.operation.as_deref().is_some_and(is_operation);
            if envelope && documents.payload_queries.is_empty() && documents.queries.is_empty() {
                return Err(Violation::Uninspectable);
            }
            for query in documents
                .queries
                .into_iter()
                .chain(documents.payload_queries)
            {
                push_candidate(candidates, &query);
            }
            Ok(())
        }
        // A JSON-shaped GraphQL request that serde_json cannot read (including
        // its 128-level recursion limit) must not fall back to treating the raw
        // JSON as a GraphQL document: the origin's JSON parser has no such
        // limit, so it may execute a query this analyzer never saw.
        Err(_) => Err(Violation::Uninspectable),
    }
}

fn is_operation(kind: &str) -> bool {
    kind.eq_ignore_ascii_case("start") || kind.eq_ignore_ascii_case("subscribe")
}

fn collect_json_text_queries(text: &str, candidates: &mut Vec<String>) {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut deserializer = serde_json::Deserializer::from_str(text);
    if let Ok(documents) = QueryDocuments::deserialize(&mut deserializer) {
        // Inspect every document the request carries, including a top-level
        // `query` beside an operation envelope (see `collect_json_body_queries`).
        for query in documents
            .queries
            .into_iter()
            .chain(documents.payload_queries)
        {
            push_candidate(candidates, &query);
        }
    }
}

fn collect_form_queries(input: &str, candidates: &mut Vec<String>) {
    for pair in input.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        if decode_component(name) == "query" {
            push_candidate(candidates, &decode_component(value));
        }
    }
}

fn decode_component(value: &str) -> String {
    let replaced: Cow<'_, str> = if value.contains('+') {
        Cow::Owned(value.replace('+', " "))
    } else {
        Cow::Borrowed(value)
    };
    crate::decoding::percent_decode(&replaced).into_owned()
}

fn push_candidate(candidates: &mut Vec<String>, value: &str) {
    let value = value.trim();
    if !value.is_empty() && candidates.len() <= MAX_CANDIDATES {
        candidates.push(value.to_owned());
    }
}

fn deduplicate(mut candidates: Vec<String>) -> Vec<String> {
    candidates.sort();
    candidates.dedup();
    candidates
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn inspect_with(
        uri_query: Option<&str>,
        content_type: Option<&str>,
        body: &[u8],
        body_truncated: bool,
    ) -> Option<Violation> {
        let mut headers = HeaderMap::new();
        if let Some(content_type) = content_type {
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_str(content_type).expect("header"),
            );
        }
        inspect(
            uri_query,
            &headers,
            body,
            body_truncated,
            Limits {
                max_depth: 20,
                max_fields: 1000,
                block_introspection: false,
            },
        )
    }

    fn nested(depth: usize) -> String {
        let mut query = String::new();
        for _ in 0..depth {
            query.push_str("{ a ");
        }
        query.push_str(&"}".repeat(depth));
        query
    }

    fn json_body(query: &str) -> Vec<u8> {
        format!(
            "{{\"query\":{}}}",
            serde_json::to_string(query).expect("encode")
        )
        .into_bytes()
    }

    #[test]
    fn rejects_json_that_exceeds_the_parser_depth_limit() {
        let mut body = String::from("{\"query\":\"{ a }\",\"variables\":");
        body.push_str(&"[".repeat(129));
        body.push_str(&"]".repeat(129));
        body.push('}');
        assert_eq!(
            inspect_with(None, Some("application/json"), body.as_bytes(), false),
            Some(Violation::Uninspectable)
        );
    }

    #[test]
    fn accepts_executable_descriptions() {
        assert_eq!(
            inspect_with(
                None,
                Some("application/json"),
                &json_body("\"description\" query { a }"),
                false
            ),
            None
        );
        assert_eq!(
            inspect_with(
                None,
                Some("application/json"),
                &json_body("\"\"\"block description\"\"\" mutation { a }"),
                false
            ),
            None
        );
    }

    #[test]
    fn counts_fields_across_a_batch() {
        let body = br#"[{"query":"{ a b }"},{"query":"{ c d }"}]"#;
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        assert_eq!(
            inspect(
                None,
                &headers,
                body,
                false,
                Limits {
                    max_depth: 20,
                    max_fields: 3,
                    block_introspection: false,
                }
            ),
            Some(Violation::TooManyFields { fields: 4 })
        );
    }

    #[test]
    fn accepts_a_query_at_the_depth_limit() {
        assert_eq!(
            inspect_with(
                None,
                Some("application/json"),
                &json_body(&nested(20)),
                false
            ),
            None
        );
    }

    #[test]
    fn rejects_a_query_over_the_depth_limit() {
        let violation = inspect_with(
            None,
            Some("application/json"),
            &json_body(&nested(21)),
            false,
        );
        assert!(
            matches!(violation, Some(Violation::TooDeep { .. })),
            "{violation:?}"
        );
    }

    #[test]
    fn rejects_a_top_level_query_hidden_behind_an_envelope() {
        let envelope = |query: &str| {
            format!(
                "{{\"type\":\"start\",\"payload\":{{\"query\":{}}}}}",
                serde_json::to_string(query).expect("encode")
            )
        };
        // The shallow payload alone is within the limits.
        assert_eq!(
            inspect_with(
                None,
                Some("application/json"),
                envelope("{ a }").as_bytes(),
                false
            ),
            None
        );
        // A GraphQL-over-HTTP endpoint executes the top-level `query` and
        // ignores the envelope fields, so the deep document must be inspected.
        let hidden = format!(
            "{{\"query\":{},\"type\":\"start\",\"payload\":{{\"query\":{}}}}}",
            serde_json::to_string(&nested(21)).expect("encode"),
            serde_json::to_string("{ a }").expect("encode")
        );
        let violation = inspect_with(None, Some("application/json"), hidden.as_bytes(), false);
        assert!(
            matches!(violation, Some(Violation::TooDeep { .. })),
            "{violation:?}"
        );
    }

    #[test]
    fn text_collection_inspects_envelope_and_top_level_documents() {
        let text = format!(
            "{{\"query\":{},\"type\":\"start\",\"payload\":{{\"query\":{}}}}}",
            serde_json::to_string(&nested(21)).expect("encode"),
            serde_json::to_string("{ a }").expect("encode")
        );
        let mut candidates = Vec::new();
        collect_json_text_queries(&text, &mut candidates);
        assert_eq!(candidates.len(), 2, "{candidates:?}");
    }

    #[test]
    fn expands_fragment_depth() {
        let mut query = String::from("query { ...F0 }");
        for level in 0..21 {
            query.push_str(&format!(
                " fragment F{level} on Query {{ a {{ ...F{} }} }}",
                level + 1
            ));
        }
        query.push_str(" fragment F21 on Query { a }");
        let violation = inspect_with(None, None, query.as_bytes(), false);
        assert!(
            matches!(violation, Some(Violation::TooDeep { .. })),
            "{violation:?}"
        );
    }

    #[test]
    fn rejects_fragment_cycles() {
        let query =
            "query { ...A } fragment A on Query { a { ...B } } fragment B on Query { b { ...A } }";
        assert_eq!(
            inspect_with(None, None, query.as_bytes(), false),
            Some(Violation::Cyclic)
        );
    }

    #[test]
    fn rejects_undefined_fragment_spreads() {
        let query = "query A { ...Missing } query B { b }";
        assert_eq!(
            inspect_with(None, None, query.as_bytes(), false),
            Some(Violation::Ambiguous)
        );

        // The same document with an over-limit operation must still be
        // rejected rather than silently passing because of the missing
        // fragment.
        let query = format!(
            "query A {{ ...Missing }} query B {{ {} }}",
            nested(21).trim_start_matches('{').trim_end_matches('}')
        );
        assert!(
            matches!(
                inspect_with(None, None, query.as_bytes(), false),
                Some(Violation::Ambiguous | Violation::TooDeep { .. })
            ),
            "an undefined fragment must not hide a deep operation"
        );
    }

    #[test]
    fn rejects_duplicate_fragment_definitions() {
        let query = "query { ...A } fragment A on Query { a } fragment A on Query { b }";
        assert_eq!(
            inspect_with(None, None, query.as_bytes(), false),
            Some(Violation::Ambiguous)
        );
    }

    #[test]
    fn rejects_alias_floods() {
        let mut query = String::from("query {");
        for index in 0..1001 {
            query.push_str(&format!(" a{index}: field"));
        }
        query.push('}');
        let violation = inspect_with(None, None, query.as_bytes(), false);
        assert!(
            matches!(violation, Some(Violation::TooManyFields { .. })),
            "{violation:?}"
        );
    }

    #[test]
    fn ignores_braces_in_strings_and_comments() {
        let query = "query { a(arg: \"{{{{\") { b } } # }}} \n }";
        assert_eq!(inspect_with(None, None, query.as_bytes(), false), None);
    }

    #[test]
    fn ignores_braces_in_block_strings() {
        let query = "query { a(arg: \"\"\" } } } \"\"\") { b } }";
        assert_eq!(inspect_with(None, None, query.as_bytes(), false), None);
    }

    #[test]
    fn accepts_a_shallow_fragment_document() {
        let query =
            "query Q($id: ID!) { node(id: $id) { ...Fields } } fragment Fields on Node { id name }";
        assert_eq!(inspect_with(None, None, query.as_bytes(), false), None);
    }

    #[test]
    fn detects_a_query_in_a_get_parameter() {
        let deep = nested(21);
        let encoded: String = url_encode(&deep);
        let violation = inspect_with(Some(&format!("query={encoded}")), None, b"", false);
        assert!(
            matches!(violation, Some(Violation::TooDeep { .. })),
            "{violation:?}"
        );
    }

    #[test]
    fn detects_a_query_in_a_form_body() {
        let encoded = url_encode(&nested(21));
        let body = format!("query={encoded}&variables=%7B%7D");
        let violation = inspect_with(
            None,
            Some("application/x-www-form-urlencoded"),
            body.as_bytes(),
            false,
        );
        assert!(
            matches!(violation, Some(Violation::TooDeep { .. })),
            "{violation:?}"
        );
    }

    #[test]
    fn detects_a_query_in_a_json_batch() {
        let body = format!(
            "[{{\"query\":\"{{ a }}\"}},{{\"query\":{}}}]",
            serde_json::to_string(&nested(21)).expect("encode")
        );
        let violation = inspect_with(None, Some("application/json"), body.as_bytes(), false);
        assert!(
            matches!(violation, Some(Violation::TooDeep { .. })),
            "{violation:?}"
        );
    }

    #[test]
    fn ignores_the_content_type_when_parsing_json() {
        let violation = inspect_with(None, Some("text/plain"), &json_body(&nested(21)), false);
        assert!(
            matches!(violation, Some(Violation::TooDeep { .. })),
            "{violation:?}"
        );
    }

    #[test]
    fn ignores_a_utf8_bom_before_json() {
        let mut body = vec![0xEF, 0xBB, 0xBF];
        body.extend_from_slice(&json_body(&nested(21)));
        let violation = inspect_with(None, Some("application/json"), &body, false);
        assert!(
            matches!(violation, Some(Violation::TooDeep { .. })),
            "{violation:?}"
        );
    }

    #[test]
    fn inspects_every_duplicate_query_key() {
        let body = format!(
            "{{\"query\":\"{{ a }}\",\"query\":{}}}",
            serde_json::to_string(&nested(21)).expect("encode")
        );
        let violation = inspect_with(None, Some("application/json"), body.as_bytes(), false);
        assert!(
            matches!(violation, Some(Violation::TooDeep { .. })),
            "{violation:?}"
        );

        // A non-string first value must not stop the collector before the
        // string value a last-wins parser would execute.
        let body = format!(
            "{{\"query\":123,\"query\":{}}}",
            serde_json::to_string(&nested(21)).expect("encode")
        );
        let violation = inspect_with(None, Some("application/json"), body.as_bytes(), false);
        assert!(
            matches!(violation, Some(Violation::TooDeep { .. })),
            "{violation:?}"
        );
    }

    #[test]
    fn caps_inline_fragment_recursion() {
        // Inline fragments do not add a selection level, so they need a
        // separate parser recursion bound; this shape used to overflow the
        // stack before the node budget was reached.
        let mut query = String::from("{");
        for _ in 0..2_000 {
            query.push_str("...{");
        }
        query.push_str(&"}".repeat(2_001));
        assert_eq!(
            inspect_with(None, None, query.as_bytes(), false),
            Some(Violation::TooComplex)
        );
    }

    #[test]
    fn skips_a_bom_between_tokens() {
        let query = format!("query\u{feff}{}", nested(21));
        let violation = inspect_with(None, None, query.as_bytes(), false);
        assert!(
            matches!(violation, Some(Violation::TooDeep { .. })),
            "{violation:?}"
        );
    }

    #[test]
    fn blocks_introspection_when_configured() {
        let headers = HeaderMap::new();
        let limits = Limits {
            max_depth: 20,
            max_fields: 1000,
            block_introspection: true,
        };
        assert_eq!(
            inspect(
                None,
                &headers,
                br#"{"query":"{__schema{types{name}}}"}"#,
                false,
                limits
            ),
            Some(Violation::Introspection)
        );
        assert_eq!(
            inspect(
                None,
                &headers,
                br#"{"query":"{__typename}"}"#,
                false,
                limits
            ),
            None
        );
        assert_eq!(
            inspect(
                None,
                &headers,
                br#"{"query":"{ search(text: \"__schema\") { id } }"}"#,
                false,
                limits
            ),
            None
        );
        assert_eq!(
            inspect(
                None,
                &headers,
                b"# __schema in a comment\n{ user { id } }",
                false,
                limits
            ),
            None
        );
    }

    #[test]
    fn introspection_scanner_matches_the_lexer() {
        let headers = HeaderMap::new();
        let limits = Limits {
            max_depth: 20,
            max_fields: 1000,
            block_introspection: true,
        };

        // A bare CR ends a GraphQL comment, so the query after it is real.
        assert_eq!(
            inspect(
                None,
                &headers,
                b"# note\r{__schema{types{name}}}",
                false,
                limits
            ),
            Some(Violation::Introspection)
        );

        // `\\\"\"\"` inside a block string is an escape, not the terminator.
        assert_eq!(
            inspect(
                None,
                &headers,
                b"query Q { search(text: \"\"\"\\\"\"\" \"\"\") { id } __schema { types { name } } }",
                false,
                limits
            ),
            Some(Violation::Introspection)
        );

        // A real block string still hides the marker.
        assert_eq!(
            inspect(
                None,
                &headers,
                b"query Q { search(text: \"\"\"__schema\"\"\") { id } }",
                false,
                limits
            ),
            None
        );
    }

    #[test]
    fn detects_a_bare_application_graphql_body() {
        let violation = inspect_with(
            None,
            Some("application/graphql"),
            nested(21).as_bytes(),
            false,
        );
        assert!(
            matches!(violation, Some(Violation::TooDeep { .. })),
            "{violation:?}"
        );
    }

    #[test]
    fn detects_multipart_operations() {
        let body = format!(
            "--X\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n{}\r\n--X\r\nContent-Disposition: form-data; name=\"map\"\r\n\r\n{{}}\r\n--X--\r\n",
            String::from_utf8(json_body(&nested(21))).expect("json")
        );
        let violation = inspect_with(
            None,
            Some("multipart/form-data; boundary=X"),
            body.as_bytes(),
            false,
        );
        assert!(
            matches!(violation, Some(Violation::TooDeep { .. })),
            "{violation:?}"
        );
    }

    #[test]
    fn rejects_multipart_bodies_without_an_operations_document() {
        let body = "--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\n\r\nPNG\r\n--X--\r\n";
        assert_eq!(
            inspect_with(
                None,
                Some("multipart/form-data; boundary=X"),
                body.as_bytes(),
                false
            ),
            Some(Violation::Uninspectable)
        );
    }

    #[test]
    fn reads_operations_next_to_a_binary_part() {
        let mut body = Vec::new();
        body.extend_from_slice(
            b"--X\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n",
        );
        body.extend_from_slice(&json_body(&nested(21)));
        body.extend_from_slice(
            b"\r\n--X\r\nContent-Disposition: form-data; name=\"0\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n",
        );
        body.extend_from_slice(&[0x89, b'P', b'N', b'G', 0xFF, 0x00]);
        body.extend_from_slice(b"\r\n--X--\r\n");
        assert!(matches!(
            inspect_with(None, Some("multipart/form-data; boundary=X"), &body, false),
            Some(Violation::TooDeep { .. })
        ));
    }

    #[test]
    fn accepts_a_shallow_operations_document_next_to_a_binary_part() {
        let mut body = Vec::new();
        body.extend_from_slice(
            b"--X\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n",
        );
        body.extend_from_slice(&json_body("query { a }"));
        body.extend_from_slice(
            b"\r\n--X\r\nContent-Disposition: form-data; name=\"0\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n",
        );
        body.extend_from_slice(&[0x89, b'P', b'N', b'G', 0xFF, 0x00]);
        body.extend_from_slice(b"\r\n--X--\r\n");
        assert_eq!(
            inspect_with(None, Some("multipart/form-data; boundary=X"), &body, false),
            None
        );
    }

    #[test]
    fn rejects_multipart_bodies_with_too_many_boundaries() {
        let body = format!(
            "--E\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n{}\r\n--E--\r\n",
            String::from_utf8(json_body(&nested(21))).expect("json")
        );
        let content_type =
            "multipart/form-data; boundary=a; boundary=b; boundary=c; boundary=d; boundary=E";
        assert_eq!(
            inspect_with(None, Some(content_type), body.as_bytes(), false),
            Some(Violation::Uninspectable)
        );
    }

    #[test]
    fn rejects_an_incomplete_body() {
        let body = b"{\"query\":\"{ a ";
        assert_eq!(
            inspect_with(None, Some("application/json"), body, true),
            Some(Violation::Incomplete)
        );
        assert_eq!(
            inspect_with(None, Some("application/json"), body, false),
            Some(Violation::Uninspectable)
        );

        // A complete shallow document in the prefix does not make a truncated
        // body safe: a second, deeper operation may follow in the stream.
        assert_eq!(
            inspect_with(
                Some("operationName=Deep"),
                Some("application/graphql"),
                b"query Shallow { a }",
                true
            ),
            Some(Violation::Incomplete)
        );
    }

    #[test]
    fn ignores_non_graphql_queries() {
        let body = b"{\"query\":\"select * from users\"}";
        assert_eq!(
            inspect_with(None, Some("application/json"), body, false),
            None
        );
    }

    #[test]
    fn bounds_parser_memory() {
        let mut query = String::from("query {");
        for index in 0..=MAX_NODES {
            query.push_str(&format!(" a{index}"));
        }
        query.push('}');
        assert_eq!(
            inspect_with(None, None, query.as_bytes(), false),
            Some(Violation::TooComplex)
        );
    }

    #[test]
    fn rejects_oversized_batches() {
        let batch = |count: usize| {
            let items = (0..count)
                .map(|index| format!("{{\"query\":\"{{ a{index} }}\"}}"))
                .collect::<Vec<_>>()
                .join(",");
            format!("[{items}]")
        };
        assert_eq!(
            inspect_with(
                None,
                Some("application/json"),
                batch(MAX_CANDIDATES).as_bytes(),
                false
            ),
            None
        );
        assert_eq!(
            inspect_with(
                None,
                Some("application/json"),
                batch(MAX_CANDIDATES + 1).as_bytes(),
                false
            ),
            Some(Violation::TooComplex)
        );
    }

    #[test]
    fn arbitrary_input_never_panics() {
        let mut state = 0x0BAD_F00D_DEAD_BEEFu64;
        for _ in 0..2_000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let length = (state % 96) as usize;
            let mut body = Vec::with_capacity(length);
            for _ in 0..length {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                body.push((state >> 33) as u8);
            }
            let _ = inspect_with(None, Some("application/json"), &body, false);
            let _ = inspect_with(None, Some("application/graphql"), &body, true);
            let _ = inspect(
                Some("query=%7B"),
                &HeaderMap::new(),
                &body,
                true,
                Limits {
                    max_depth: 5,
                    max_fields: 10,
                    block_introspection: false,
                },
            );
        }
    }

    #[test]
    fn graphql_over_websocket_envelopes_are_inspected() {
        let headers = HeaderMap::new();
        let limits = Limits {
            max_depth: 20,
            max_fields: 1000,
            block_introspection: true,
        };

        for body in [
            br#"{"type":"start","id":"1","payload":{"query":"{__schema{types{name}}}"}}"#
                .as_slice(),
            br#"{"type":"subscribe","id":"1","payload":{"query":"{__schema}"}}"#.as_slice(),
        ] {
            assert_eq!(
                inspect(None, &headers, body, false, limits),
                Some(Violation::Introspection)
            );
        }

        let deep = format!(
            "{{\"type\":\"subscribe\",\"id\":\"1\",\"payload\":{{\"query\":{}}}}}",
            serde_json::to_string(&nested(21)).expect("encode")
        );
        assert!(matches!(
            inspect(None, &headers, deep.as_bytes(), false, limits),
            Some(Violation::TooDeep { .. })
        ));
    }

    #[test]
    fn operation_envelopes_without_a_document_fail_closed() {
        let headers = HeaderMap::new();
        let limits = Limits {
            max_depth: 20,
            max_fields: 1000,
            block_introspection: true,
        };
        for body in [
            br#"{"type":"start","id":"1","payload":{}}"#.as_slice(),
            br#"{"type":"subscribe","id":"1","payload":null}"#.as_slice(),
            br#"{"type":"start","payload":{"query":123}}"#.as_slice(),
        ] {
            assert_eq!(
                inspect(None, &headers, body, false, limits),
                Some(Violation::Uninspectable)
            );
        }
    }

    #[test]
    fn non_operation_envelopes_are_not_graphql_documents() {
        let headers = HeaderMap::new();
        let limits = Limits {
            max_depth: 20,
            max_fields: 1000,
            block_introspection: true,
        };
        for body in [
            br#"{"type":"connection_init","payload":{}}"#.as_slice(),
            br#"{"type":"ping"}"#.as_slice(),
            br#"{"type":"complete","id":"1"}"#.as_slice(),
        ] {
            assert_eq!(inspect(None, &headers, body, false, limits), None);
        }
    }

    #[test]
    fn multipart_unreadable_operations_part_fails_closed_even_when_file_part_has_query() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            "multipart/form-data; boundary=X".parse().unwrap(),
        );
        // `operations` contains a JSON number overflow that serde_json rejects
        // while lenient origin parsers (Node/Python) accept and execute the
        // second duplicate `query`; a file part carries a decoy benign query.
        let body = concat!(
            "--X\r\n",
            "Content-Disposition: form-data; name=\"operations\"\r\n\r\n",
            "{\"query\":1e400,\"query\":\"{ __schema { types { name } } }\"}\r\n",
            "--X\r\n",
            "Content-Disposition: form-data; name=\"0\"; filename=\"decoy.txt\"\r\n",
            "Content-Type: text/plain\r\n\r\n",
            "{\"query\":\"{ a }\"}\r\n",
            "--X--\r\n"
        );
        let limits = Limits {
            max_depth: 20,
            max_fields: 1000,
            block_introspection: true,
        };
        assert_eq!(
            inspect(None, &headers, body.as_bytes(), false, limits),
            Some(Violation::Uninspectable)
        );
    }

    fn url_encode(value: &str) -> String {
        let mut encoded = String::new();
        for byte in value.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    encoded.push(byte as char);
                }
                b' ' => encoded.push_str("%20"),
                _ => encoded.push_str(&format!("%{byte:02X}")),
            }
        }
        encoded
    }
}
