# Engine gaps

Vulnerabilities the daily CVE intake could not cover with a rule because the
change belongs in the engine rather than in the rule set. The daily agent
appends a row here instead of publishing a rule the newest release cannot
parse: one unknown construct makes every install reject the whole candidate
set, so the rule has to wait for a release.

A row is a request for a source change, not for a rule. Resolve it by
implementing the capability and cutting a release, then delete the row: git
history keeps the record and this file stays short. The coverage row still
tracks the rule, which can follow in a later daily update.

Status values: `open` (not addressed) and `verify` (the existing mitigation or
the need for a source change is unconfirmed). Delete a row once its release
ships, or once a `verify` confirms the existing mitigation; git history keeps
the record. Do not keep `fixed` rows. Keep each row on one line; a `|` inside
a cell breaks the table.

| CVE | Product | Engine change | Why a rule cannot cover it | Reported | Status |
| --- | --- | --- | --- | --- | --- |

No open engine gaps as of 2026-12-05. The base64 SAML decoding gap
(CVE-2026-123798 and CVE-2026-123802) is implemented on main as `limits.saml`;
installs gain it with the next binary release, and the managed rule set does not
depend on it because the check is an engine limit. Generic JSON/XML nesting
depth and the GraphQL batch/depth differentials are handled by the request-body
checks added in the 0.18.0 release. The 2026-12-05 local intake implemented
ZIP entry CRC-32 verification (`limits.upload_expansion`, CVE-2026-144590),
repeated multipart `charset` parameter rejection (`limits.form`,
CVE-2026-142592), and draft-76 WebSocket handshake rejection
(CVE-2026-140003) on main; those engine limits ship with the next binary
release, and no managed rule depends on them.

The 2026-12-18 intake recorded engine gaps for Symfony Validator Image
dimensions (CVE-2026-151744), multipart CSV file payloads (CVE-2026-149609),
and XML hidden in JSON/form strings using an alternate encoding
(CVE-2026-151738). The image dimension and CSV rows were resolved: image
parsing was implemented and the CSV review confirmed text/csv file parts were
already in scope. The XML UTF-16/UCS-4 gap was closed by retaining a
control-stripped candidate for invalid-UTF-8 decoded forms. The XML encoding
residual was then closed: embedded XML declarations naming UTF-7, ISO-2022, or
EBCDIC are rejected before rules and EBCDIC XML signatures are detected in
decoded forms. The UriSigner parser-normalization gap was also closed: when a
configured signing parameter (default `_hash`) is present, the engine rejects
PHP-normalized aliases, conflicting duplicate scalar names, empty names, and
forms over 1000 pairs, with array-style names repeatable and custom signing
parameter names configurable. No open engine gaps remain.
