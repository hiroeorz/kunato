# Attack coverage tracker

Status of common WAF attack classes against the bundled set shipped with Kunato
(`rules.example.yaml`, mirrored by `dist/rules.yaml`) and the mechanisms in
`src/` (rule engine, protocol/resource limits, protection). Snapshot date:
2026-12-29; the managed set carries 721 rules.

This file is a living tracker: update the verdicts and evidence whenever the
bundled rules or the engine capabilities change (see the "Attack Coverage
Tracking" section in `AGENTS.md`).

Legend:

- ✅ **Covered** — bundled rule or built-in mechanism stops the attack.
- 🔶 **Partial** — limited (CVE-specific only, mitigation only, or conditional).
- ❌ **Gap** — nothing bundled; most gaps can be closed with local YAML rules.

Note: the engine matches `path`, `method`, `source_ip`, `headers`, `cookies`,
`regex` over query/body/cookies/headers/path/response_body, `status`,
`response_headers`, plus `threshold` categories and per-rule `limit`, so a ❌
often means "no signature shipped", not "impossible". Engine checks outside that
match language — GraphQL depth/complexity, strict body sizing,
`limits.upload_inspection`, the `allowed_hosts` Host/authority policy, the
request-head rejection of dotted header names,
`protection.behavior` source/authentication signals, SQL executable-comment
expansion and ordinary block-comment collapsing in query/body/cookie/header
matching views, and the default-enabled `admin_access` gate — address classes
no regex expresses. `content_routes`
is an explicit local opt-out of body-targeting rules for authored-content
endpoints rather than a coverage mechanism, so it removes body coverage on those
routes and does not change the bundled verdicts.

## 1. Injection

| Attack | Status | Evidence / notes |
| --- | --- | --- |
| SQL Injection | ✅ | `sql-injection`: UNION (including padded `/*...*/`, `--`, and `#` comments between UNION and SELECT, closed after the local lab bypassed a fixed 20-character gap), boolean (`OR`/`AND`/`XOR`/`HAVING` with decimal, hexadecimal, binary, scientific, and prefixed literal comparisons, `quote-boolean-comment-taunts` for quote-breakout truthy/falsy predicates terminated by SQL comments such as `1#' OR 2-- -`, `' OR true#`, `{"email":"' OR 1--"}`, and `') OR 1--`, `quote-column-predicate-comment` for quote-breakout column comparisons terminated by SQL comments such as `{"email":"' OR id IS 15--"}`, `{"email":"' OR role='accounting'--"}`, and `' OR email IS NOT NULL--`, `quote-adjacent-boolean-taunts` for whitespace-free `'OR'1'='1`/`'XOR'0'='1`, `pipe-boolean-taunts` for `1||1=1`, `1'&&1=1`, `1' && 2>1`, and `'||'1'='1`, `quote-arithmetic-predicate` for keyword-free MySQL arithmetic predicates such as `1'*(password>'5e')+'0` and `1'*(1)+'0`, `quote-between-in-predicate` for quote-breakout `BETWEEN`, `IN (...)`, `DIV`, and bare `XOR` blind predicates, `order-by-column-probe` for quote-prefixed `1' ORDER BY 1--`, `case-when-predicate` for `CASE WHEN ... THEN ... END`, and `sql-if-conditional-oracle` for MySQL `IF(cond, t, f)` in SQL boolean/quote contexts), stacked, time-based (comment-obfuscation resistant), blind inference (`blind-inference-functions` covers `ASCII`/`ORD`/`SUBSTR`/`MID`/`LEFT`/`RIGHT`/`LOCATE`/`INSTR`/`POSITION`/`STRCMP`/`CHAR_LENGTH`/`HEX`/`UNHEX`/`REVERSE`/`CONV`/`ELT`/`FIELD`/`CONCAT` comparisons), `sql-info-function-predicate` for `database()`/`version()`/`user()`/`schema()` comparisons or quote-breakout predicates (`1#' OR database()=0x...-- -`), executable comments (query, body, cookie, and header matching views expand MySQL executable-comment contents and collapse ordinary block comments to spaces for the ordinary SQL rules, closing the BaaRai/ARTEX `extractvalue/**/(` and `(/**/SELECT` bypass; the explicit rule remains a fallback), metadata functions, and quote-terminated comment tails (`admin'--`, `'#`, `'/*`, including JSON string-terminated forms such as `{"username":"admin'--"}`) delimited so JSON CLI arguments such as `["--port"]` and `["--"]` keep passing; `boolean-inequality` covers `AND 2>1`/`OR 2>1`/`HAVING 2>1`, `numeric-comparison` covers bare `id=2>1` second-order seeds (including top-level `Cookie: id=1>0` via cookie-pair matching), `numeric-arithmetic-predicate` covers quote-free numeric arithmetic boolean predicates (`{"id":"5*(1=1)"}`, `{"id":"5*(1=2)"}`, `(1=1)*5`, `{"id":"5*(1)"}`, `{"id":"5*0"}`) while keeping hyphenated IDs, UUIDs, dates, and ordinary arithmetic (`5*(1+2)`) allowed, `numeric-id-quote-probe` rejects bare quote-breakout probes on explicit numeric ID parameters (`id=1'`, `user_id=42"`, `{"id":"1'"}`, `Cookie: id=1'`) while keeping prose apostrophes and valid JSON strings allowed, `blind-inference-like` covers `LIKE`/`REGEXP`/`RLIKE` with identifier, function, or literal left-hand operands plus quote-breakout `&&`/`||`/`XOR` across query, body, cookies, and headers, cookies are included in every SQL signature, and high-confidence SQL signatures (`union-select`, boolean/arithmetic/case/order-by/if/info-function/between-in predicates, `blind-inference-like`, `comment-obfuscation`, `stacked-queries`, `time-based`, `blind-inference-functions`, `mysql-executable-comments`, `database-metadata`, `sql-error-based-functions`) also inspect request `headers` (closing `Referer`/`X-Forwarded-For` SQLi while same-origin `Referer` remains exempted); `pulpcore-orm-lookup-json` and `pulpcore-orm-lookup-form` reject Django ORM lookup keys on the group users API (CVE-2026-119380); the Nagios XI dashboards_v2 id injection (CVE-2026-150230) is stopped by union-select; and the MediaWiki Cargo CargoExport where injection (CVE-2026-151297) is blocked by `mediawiki-cargo-export-where-sqli` on the Special:CargoExport path and by `mediawiki-cargo-export-where-sqli-query` on index.php?title=; the Hestia database-password stacked SELECT SLEEP(5) request (CVE-2026-84983) is stopped by stacked-queries |
| NoSQL Injection | ✅ | `nosql-injection`: Mongo operators (`$where/$ne/$regex`, ...); `mongo-operators` blocks the Grails nested `token.$ne` parameter (CVE-2026-93663) while `token=abc` passes |
| OS Command Injection | ✅ | `command-injection`: shell metacharacters, newline separators before command words, `$()`/backticks, `shell-input-redirection-read` for Bash built-in file reads (`$(</etc/passwd)`), `shell-builtins` for POSIX/Bash shell builtins (`;set`, `;cd /;cd etc`, `;read a<index.php`, `;export`, `;declare`, `;eval`, `;exec`, `;source /...`, POSIX `. <path>`) scoped away from query-parameter assignments and English prose, `shell-control-flow` for POSIX/Bash loops, conditionals, subshell/brace groups, loop redirections (`done<passwd`), and commands hidden behind `do`/`then`/`else` (`;while :;do php -r ...;break;done`, `;while read -r l;do echo "$l";done<passwd`), brace expansion, `/bin/`, `cmd.exe`, `powershell`, and bash `/dev/tcp` reverse shells (HestiaCP CVE-2026-111627), inspecting `query`, `body`, and `cookies` across all non-path signatures (safe because cookie matching evaluates each `;`-delimited cookie pair separately); the Foreman remote-execution `effective_user` value (CVE-2026-12405) and the otterdog webhook `eval()` sink (CVE-2026-123870) have their own signatures in `cve-2026-11-09-signatures`; the agentic chain regression found and covers the newline-separator gap. The path target matches only executable shapes (`/bin/sh`, `cmd.exe`, `powershell.exe`), so article slugs such as `powershell-tpm` reach the upstream; `shell-utilities` covers post-exploitation utilities (`date`, `od`, `stat`, `test`, `ln`, `gzip`, `printenv`, `whereis`, `hexdump`, `readlink`, `nohup`, `lsof`, ...) after `;`/`|`/`&` or a newline, closing both the local lab's allowed-binary bypass and the Strix DVWA `;printenv` bypass; `shell-extended-utilities` adds the file/text disclosure, hardware/OS recon (`arch`, `logname`, `tty`, `uptime`, `df`, `du`, `ss`, `htop`, `vmstat`, `iostat`, `pgrep`, `pstree`, `lastlog`, `hostnamectl`, `lsb_release`, `dmidecode`, `lspci`, `lsusb`, `lsmod`, `blkid`, `getconf`, `objdump`, `readelf`, `ldd`, `expr`, `bc`, `seq`, ...) and execution utilities outside the core list (including `rev`, `fold`, `strings`, `nl`, `wc`, `diff`, `less`, `more`, `paste`, editors, comparison/hash/encoding tools, archive readers, data processors, interpreters, transfer clients, and privilege/namespace helpers) across `;`, `|`, `&&`, `||`, `&`, newline, `$()`, and backtick separators while keeping query parameter names such as `&view=store` and `&file=...` allowed; `shell-recon-commands` covers common-word Linux recon commands (`who`, `w`, `users`, `groups`, `free`, `top`, `last`, `finger`, `pinky`, `locale`, `cal`, `sar`, `ip a/addr/route`) scoped to explicit shell operators (excluding bare newline and `&`) and command-end or `-flag` boundaries so multiline English prose and query parameters stay allowed; `shell-script-utility` blocks `script -c` execution without catching HTML-entity `script` tags; `shell-path-glob-execution` blocks separator-preceded `/bin`/`/sbin`/`/usr/bin` paths and globbed/quoted directories (`;/usr/bin/i?`, `;/usr/bin/wh*ami`, `;/usr/bin/c?t`, `;/???/c?t`, `;/bin/c'[a]'t`) while keeping benign URLs such as `https://example.com/bin/item?id=1` allowed; `shell-which-probe` blocks `;which <binary>` enumeration without blocking prose (`hello; which one?`); `shell-ifs-evasion` blocks `$IFS`/`${IFS}` whitespace substitution after shell separators; `shell-empty-expansion-obfuscation` blocks POSIX empty/positional parameter expansions (`\n$@id`, `\n$*whoami`, `\n$1id`, `;i$@d`, `$()`, empty backticks) while keeping benign currency prose (`$10`, `$5off`) allowed; `shell-quote-obfuscated-command` blocks empty-quote concatenation, mid-word quote splits, mixed quote+glob words (`;c'[a]'t`), a quoted fragment ending a command word (`;i'd'`), a leading quoted fragment followed by unquoted characters (`;'i'd`, `; 'i'd`), adjacent quoted fragments with no unquoted bytes (`;'i''d'`, `;"c""a""t"`, `;''"id"`), and Bash ANSI-C quoting (`;$'id'`, `;$'\x69\x64'`) (`;''hostname`, `;""id`, `;h''ostname`, `;c'a't`); `shell-quoted-command` blocks fully single- or double-quoted shell commands, utilities, builtins, and executable paths after a shell separator (`;'id'`, `;"whoami"`, `;'cat' '/var/www/html/config/config.inc.php'`, `;'php' '-r' ...`, `;'/bin/cat'`, `;('id')`); `shell-prefix-command` blocks POSIX input redirections (`;</var/www/html/config/config.inc.php cat`) and inline environment assignments (`;A=1 id`, `;IFS=/ read a<index.php`) placed before the command word while excluding bare `&` from assignments so query parameters such as `&x=1+cat` stay allowed; `shell-variable-command-assembly` blocks chained assignments plus a named variable expansion (`;a=i;b=d;$a$b`, `;a=id;${a}`) while limiting the final expansion to named-variable syntax so monetary and ordinary `$` prose stays allowed; `shell-backslash-obfuscated-command` blocks backslash-escaped command words (`;\hostname`, `;w\hoami`, `;u\name`, `;\h\o\s\t\n\a\m\e`) while skipping JSON string escapes (`;\r\n\t`); `shell-and-binaries` and `shell-binary-path` also list `curl`, `wget`, `python`/`perl`/`ruby`/`php`/`node`, the utilities above, and the other command names under `/bin/`, which also covers `/usr/local/bin/...` paths because they contain `/bin/...`, so absolute-path forms such as `/bin/curl` and `/usr/local/bin/php` are stopped; the Hestia command-injection CVEs (CVE-2026-137009, CVE-2026-84979, CVE-2026-84980, CVE-2026-84981, CVE-2026-84984, CVE-2026-154143, CVE-2026-154146) are stopped by shell-metacharacters, shell-and-binaries, command-substitution, and the existing Struts expression-injection signature, while `hestia-cron-command-injection` adds the cron -e/newline variant |
| JDBC Injection | ✅ | `jdbc-injection`: MySQL/MariaDB file-read and deserialization parameters (`allowLoadLocalInfile`, `allowUrlInLocalInfile`, `autoDeserialize`) and H2/HSQLDB `INIT=RUNSCRIPT`/`CREATEALIAS` in a caller-supplied `jdbcUrl` (AllData CVE-2026-111613, Apache Kylin CVE-2026-68571); benign datasource URLs keep passing |
| PHP Configuration Injection | ✅ | `config-injection.php-ini-directives` and `php-url-include` block `auto_prepend_file`/`auto_append_file` values and `allow_url_include`/`allow_url_fopen` enabled flags in query, form, and JSON bodies (pfSense CE timezone CVE-2026-111222) |
| LDAP Injection | ✅ | `ldap-injection`: filter breakout (`*)(`, `)(\|(`, `)(attr=`), operator chains (`\|(uid=`, `&(cn=`), wildcard attributes (`(objectClass=*`, `(userPassword=*`), and wildcard credentials on the login paths (`*` as the whole value or anywhere in a user/uid/email parameter across query, form, JSON bodies, and top-level cookies); query/body/cookies/headers, plus and percent encodings included |
| XPath Injection | ✅ | `xpath-injection`: predicate breakouts (`']//`, `'] \| //`, `or //user[...]`), blind-inference functions (`count(/*)`, `string-length(name(/*[1]))`, `substring(//...)`, `contains(//...)`), quote-based function probes (`or name(`), and string taunts (`or '1'='1`, `or ''='`); numeric taunts (`or 1=1`) are also covered by `sql-injection` |
| XML Injection | 🔶 | XXE (`<!DOCTYPE[`/`<!ENTITY`) is generic and blocked; the Symfony XmlEncoder and Xml constraint DOCTYPE shapes (CVE-2026-149611, CVE-2026-151738) are blocked by the same generic rule for UTF-8 bodies and for wide-encoded XML inside JSON/form strings, while generic XML structure injection and SOAP deserialization are CVE-specific |
| ESI / SSI Injection | ✅ | `symfony-esi-ssi-markers` blocks ESI include/remove/comment and SSI directives in query, body, headers, and cookies, while plain text that mentions `esi:include` passes (CVE-2026-149617) |
| SSTI | ✅ | `ssti`: generic arithmetic probes and engine gadgets for Jinja/Twig (`{{7*7}}`, dunder access), Freemarker (`<#assign`, `?new()`), Velocity (`$class.inspect`, `#set($`), ERB/JSP (`<%=`), Thymeleaf (`*{}`), and Smarty (`{7*7}`); the Craft CMS `app/render-elements` Twig signing oracle (CVE-2026-124430) has a dedicated return-URL rule and the Apache OFBiz FreeMarker parameter (CVE-2026-82910) is stopped by the template gadgets; the Grav media-metadata Twig injection (CVE-2026-130735) is stopped by the arithmetic and gadget signatures; `${`/`%{` are covered by `cve-2019-signatures.struts-expression-injection`; the CVE-specific set is retained; XWiki nested code macros and WikiManager page parameters are blocked by `xwiki-nested-code-macro` and `xwiki-wikimanager-macro-param` (CVE-2026-152762, CVE-2026-154961, CVE-2026-152679, CVE-2026-151563, CVE-2026-151668), and `xwiki-filemanager-name-macro` blocks File Manager titles carrying nested macros (CVE-2026-155102) |
| Expression Language Injection | 🔶 | Same: CVE-specific (Ivanti EPMM, Struts OGNL, Nexus JavaEL, ...) |
| MediaWiki wikitext / parser-function injection | ✅ | `mediawiki-path-wikitext` blocks wikitext in paths (CVE-2026-151292), `mediawiki-oauth-header-wikitext` blocks wikitext in OAuth header values (CVE-2026-151293), `mediawiki-externaldata-getdb-directory` blocks caller-selected `#get_db_data` directories (CVE-2026-151298), `mediawiki-externaldata-scribunto-nul` blocks the NUL preprocess shape (CVE-2026-153354), and `dot-dot-slash` covers the ExternalData archive traversal (CVE-2026-151314) |
| Nginx configuration injection | 🔶 | `wiredoor-skip-auth-routes-injection` blocks curly braces (including JSON Unicode escapes) inside the `skipAuthRoutes` value on `POST /api/cli/expose/http` while a safe skip-auth path passes (CVE-2026-151423); the fixed 1.8.3 validator forbids braces, whitespace, `#`, quotes, separators, and control characters. This is a CVE-specific signature, so the general class remains partial |
| CRLF Injection / HTTP Header Injection | ✅ | `protocol-anomalies.crlf-injection` (`%0d%0a` etc. in path/query/headers) plus `open-redirect.redirect-parameter-crlf` (CR/LF bytes or decoded `\u000d\u000a`/`%0d%0a` inside redirect-parameter JSON/form bodies), `mail-address-field-newline` and `mail-name-header-newline` reject newlines in email address fields and in a `name` field followed by an SMTP header or data-terminating dot while message-body newlines pass (CVE-2026-140858) |

## 2. XSS and Browser-Side

| Attack | Status | Evidence / notes |
| --- | --- | --- |
| Reflected XSS | ✅ | `xss`: script/iframe/object/embed, broad event-handler list (media, animation, window lifecycle such as `hashchange`/`popstate`/`pagehide`/`beforeunload`/`unload`, pointer, and touch handlers included), `tag-event-handlers` matches any `on...=` inside a tag across whitespace, `/`, ASCII control bytes, HTML5 quoted attribute values containing `<` or `>` (`title=">"` parser-differential fix found by Strix), and quote-adjacent HTML5 separators so an unlisted handler or quoted `>` cannot bypass it while plain text (`online=true`) and JSON strings stay allowed, `meta-refresh-tag` blocks `<meta http-equiv="refresh">` auto-navigation/hash-trigger markup while benign `<meta name="description">` passes, `svg-smil-event-handlers` blocks SMIL `<set>`/`<animate>` elements (also quoted-`>` aware) assigning `on...` event handlers or URL attributes (`attributeName=onmouseover`, `attributeName=xlink:href`) while benign SVG visual animations (`opacity`, `fill`) pass, `javascript:`/`vbscript:` and `data:text/html` (including ASCII control bytes and HTML5 numeric/named references inserted inside the scheme or MIME type while leaving plain space-separated prose alone), and DOM sinks (dot and single/double/backtick bracket notation on `document`, `window`, `self`, `top`, `parent`, and `globalThis`); matched in query, body, header, and cookie values with chained percent-to-entity decoding (including HTML5 uppercase named and semicolon-less numeric references) and space-replaced/stripped normalization of non-whitespace ASCII control bytes across all four targets |
| Stored XSS | 🔶 | Input-side detection uses the same rules and `xss` matches header and decoded cookie values, so header-injection stored XSS (Crafty Controller CVE-2026-18516) is stopped at the input; output-time context escaping is the application's job. The ProcessWire page-title save request (CVE-2026-151424) is stopped by event-handlers before the title is stored. the Hestia self-signed certificate organization script-tag request (CVE-2026-84978) is stopped at input by the xss script-tags rule. `response-leaks` ships no XSS signatures |
| DOM Based XSS | 🔶 | `dom-sinks` (`document.cookie`, `document['cookie']`, ``document[`cookie`]``, `document.location`, `window['location']`, `window['eval']`, `eval(` etc.) exists but the root cause is client-side |
| HTML Injection | 🔶 | script/iframe-like tags are blocked; generic tags (`<div>`) pass |
| JavaScript Injection | ✅ | `javascript-uri` plus `dom-sinks` |
| CSS Injection | 🔶 | `css-injection` blocks `<style>`/`</style>` breakout (query/body/headers), `expression()`/`-moz-binding:`/`url(javascript:)` (headers included), remote `@import` and `url(...)` loads (including single-slash and slash-less `https:` forms while keeping relative `/...` URLs allowed), and the attribute-selector `[...^=...]{...url(...)}` exfiltration shape. `behavior:`/`binding:` stay unmatched (plain-text collisions; dead targets), and context-aware sanitization plus same-origin exfiltration remain application-side. Sites with user-authored CSS need an override |
| Open Redirect | 🔶 | `open-redirect.redirect-parameter-url` blocks absolute (including single-slash, backslash, slash-less `https:evil.example`, leading-whitespace JSON values, and control-obfuscated scheme/slash forms) and protocol-relative targets on the common parameter names (including Liferay `FORWARD_URL` and `noSuchEntryRedirect`, CVE-2024-25608), `redirect-cookie-url` checks the same targets in `Cookie` headers (alongside engine cookie-pair matching), and `redirect-parameter-crlf` blocks CR/LF response-splitting sequences in JSON/form redirect, `redirect_uri`, `url`, `callback`, and `location` bodies while leaving pretty-printed JSON untouched; opt-in `limits.hardening.redirects` checks configured parameters against an allowed-host list (including `redirect_uri`). The check runs on every decoded query form (not only the raw one) so an encoded pair separator or parameter name is still inspected; custom parameter names and same-site absolute redirects still need the policy list; `mediawiki-centralautologin-wikiid` rejects wikiid values containing dots or slashes on the checkLoggedIn endpoint (CVE-2026-151291) while enwiki passes |
| Clickjacking | ❌ | No detection. Mitigation is possible via `response_headers.set` (`X-Frame-Options`/CSP), i.e. header policy rather than detection |

## 3. Path and File Operations

| Attack | Status | Evidence / notes |
| --- | --- | --- |
| Path Traversal / Directory Traversal | ✅ | `path-traversal` plus `path-normalization`; raw and percent-decoded (2 passes) plus normalized path forms all match, which also closes the Armeria encoded-separator normalization bypass (CVE-2026-121823) and the GleezCMS `/media` traversal (CVE-2026-117127). The lab-only CVE-2021-41773 fixture confirms the direct `.%2e` traversal canary extraction is blocked by the decoded path rule. `bare-dot-dot-parameter` catches slash-less parent-directory values (`file=..`, `{"file":".."}`, JSON `\u002e.` after unescaping, and `Cookie: file=..`) in file/path parameters while ordinary filenames and search queries pass; `legacy-three-dot-traversal` catches runs of three or more dots that `LegacyNormalizePath` collapses into `..`, `backslash-traversal` catches `\..\` segments and the `..?` split, and `aspnet-cookieless-token-smuggling` catches a cookieless `/(X(...))/`/`/(S(...))/` token followed by a colon, three-dot, or backslash smuggle (CVE-2026-142748); named session cookies additionally inspect `sid` and `PHPSESSID` for raw or encoded traversal (`spiral-sid-cookie-traversal`, `php-session-id-cookie-traversal`), `repeated-path-separator`, `dot-path-segment`, and `dense-double-slash-segments` cover Tomcat's cubic context-path normalization (CVE-2026-137599) while `GET //assets/app.js` still passes, `tomcat-trailing-slash-jsp-write` blocks JSP/JSPX trailing-slash WebDAV writes on PUT/DELETE/PROPPATCH (CVE-2026-138046), and `symfony-uploadedfile-json-path` plus `symfony-uploadedfile-json-metadata-first` block JSON objects that combine an absolute path or stream scheme with `originalName`, `test`, or `mode` (CVE-2026-149613); the Grafana CVE-2025-4123 and FortiWeb CVE-2026-142383 KEV traversal shapes are blocked by the existing encoded-separator and dot-dot rules; `vertx-raw-backslash-path` rejects a raw backslash in the path (CVE-2026-150091), and `grails-accept-version-traversal` checks the Accept-Version header for traversal tokens and `file:`/`classpath:` (CVE-2026-154630); `overlong-utf8-traversal` blocks overlong UTF-8 slash/backslash/dot encodings (`%c0%af`, `%c1%9c`, `%c0%ae`, and 3/4-byte equivalents) and `unicode-slash-traversal` blocks Unicode slash and fullwidth-dot lookalikes (`U+FF0F`, `U+FF3C`, `U+2215`, `U+2044`, `U+29F8`, `U+29F9`, `U+FE68`, `U+FF0E`) paired with `..` while ordinary Japanese fullwidth slashes (`東京／大阪`) pass; the Tinyhttp res.download query traversal (CVE-2026-150205) is blocked by dot-dot-slash while report.txt passes; the TYPO3 Content Blocks GUI save request with `../../../../tmp/evil` (CVE-2026-149892) is stopped by dot-dot-slash |
| Local File Inclusion (LFI) | ✅ | Same rules plus `php-wrappers` (`php://filter|input|data|stdin|stdout|stderr|output|memory|temp|fd`, `expect/zip/phar/rar/ogg/glob/ssh2.*/compress.zlib/compress.bzip2/compress.lzf://`, tolerating embedded control bytes); `dot-dot-slash`, `sensitive-system-files`, `sensitive-system-files-normalized`, `php-wrappers`, `slash-dot-dot-traversal`, `overlong-utf8-traversal`, `unicode-slash-traversal`, and all `remote-file-inclusion` rules also inspect `cookies`; `sensitive-system-files` and `sensitive-system-files-normalized` cover common `/etc/` disclosure files (`passwd`, `shadow`, `group`, `gshadow`, `hosts`, `hostname`, `os-release`, `issue`, `resolv.conf`, `fstab`, `crontab`, `sudoers`) and `/proc/<pid>/*` while collapsing duplicate slashes and `.` segments (`//etc//passwd`, `/etc/./hostname`); `absolute-system-path-parameter` blocks absolute OS directory paths (`/etc/`, `/proc/`, `/sys/`, `/root/`, `/dev/`, `/boot/`, `/sbin/`, `/srv/`, `/opt/`, `/run/`, `/var/` (all subdirectories), `/usr/`, `/bin/`, `/lib/`, `/lib32/`, `/lib64/`, `C:\Windows\`, `C:\inetpub\`, `C:\ProgramData\`) supplied to file/include parameters (`page=/etc/hostname`, `page=/usr/share/common-licenses/GPL-3`, `page=/var/www/html/index.php`), `absolute-home-include-parameter` blocks `/home/`, `/mnt/`, and `/media/` on include/template/page parameters while keeping generic `path` config values such as `/home/user/site/index.html` and `/media/movies` allowed, and `absolute-temp-include-parameter` blocks `/tmp/` paths on include/template/page parameters (`page=/tmp/...`) while leaving transfer parameters (`file_path=/tmp/...`) allowed; `data-wrapper-include-parameter` rejects both `data:` and `data://` (including single-quoted and control-obfuscated forms) in include-style parameters, and `include-of-uploaded-script` rejects an include that names a script under an upload directory (`page=/var/www/html/hackable/uploads/w.php`) |
| Remote File Inclusion (RFI) | ✅ | `remote-file-inclusion`: include-style parameters (`include`, `require`, `page`, `template`, `file`, `module`, `load`, ...) across `query`, `body`, and `cookies` pointing at remote schemes (http/ftp/sftp/tftp/smb/nfs/gopher/dict), including single-slash, backslash, slash-less (`https:host`), and control-obfuscated forms that browsers normalize to `//`, protocol-relative `//`, or UNC `\\` hosts; per-host allowlisting is not expressible |
| Malicious File Upload | 🔶 | The upload rules also block MSL, MVG, PostScript, and `.avs` AviSynth coder scripts that ImageMagick and ffprobe would execute during attachment analysis (CVE-2026-122006). Filename rules (`executable-filenames`, `script-filenames`, `binary-filenames`, `server-config-filenames`, `json-executable-filenames` for JSON `"filename"`/`"fileName"`/`"file_name"` payloads including JVM/shared-library extensions, `query-executable-filenames` for raw/zero-body write APIs passing `filename=`/`filename*=` in the query string, and `upload-path-query-executable-filenames` scoped to upload routes on `GET` so benign download endpoints such as `GET /download?filename=index.php` pass) reject PHP/JSP/JSPX/JSPF/JSPA/SSI (`.shtml`/`.shtm`)/ASP/CGI/Python/shell/executable names including `pht`/`phps`, trailing-dot, trailing-semicolon, and NTFS alternate-data-stream suffixes, Ruby and extra shell or Windows script hosts, JVM archives and shared libraries, and `.htaccess`/`.user.ini`, in quoted, unquoted, RFC 5987 (`filename*=`), and JSON key forms. `src/upload.rs` likewise classifies `.shtm`/`.shtml` as active web and `.jspf`/`.jspa` as explicitly dangerous while trimming trailing semicolons alongside dots and whitespace. For non-multipart upload endpoints (form-urlencoded or JSON) outside `upload_inspection`, `upload-php-code-tag` and `upload-server-script-tag` reject PHP open tags and JSP/ASP directives or scriptlets posted to upload paths while leaving CMS theme/template editors elsewhere and binary marker bytes alone, and `php-webshell-payload` rejects PHP tags invoking superglobals or command/code execution sinks across query and body. `limits.upload_inspection` (engine default `strict`; `mismatch` inspects only safe claims) rejects an executable header or active markup at the leading position, server-side script markers (`<?php`, `<?=`, `<%`, and PHP short tags whose body looks like code — including empty-statement `;`, compound `{`, unary-operator, leading dummy-statement, and construct-plus-call forms such as `<?;echo ...` and `<? echo shell_exec(...)`) anywhere in the inspected part, and any part that claims an image, PDF, office, media, or font type without starting with that format's signature, so source code renamed to `.jpeg` or `.pdf` is rejected. A non-multipart write request whose declared type or path names an executable or script, or that claims a binary/safe type, has its raw body scanned for the same markers, format mismatches, and archive bombs, covering WebDAV and API uploads. Archive expansion rejects encrypted entries and compression methods it cannot inspect, validates that every local header is listed in the central directory, and rejects BZIP2/XZ/Zstandard/7z/RAR archives it cannot expand. Expanded gzip and ZIP content is scanned for executable, script, and active-web markers, so a compressed `<?php` payload is rejected before the origin can decompress it. Executable/markup bytes beyond the leading position, script code after a valid signature, and parts outside the inspected prefix under `body_inspection: stream` remain uninspected |
| Web Shell Upload | 🔶 | Same as above plus CVE-specific signatures (`jspws`, shared DAV paths), `upload-php-code-tag` / `upload-server-script-tag` (non-multipart PHP/JSP/ASP tags on upload paths), and `php-webshell-payload` (`<?php`/`<?=` with superglobals or command/code execution sinks); the upload check scans the whole inspected part for server-side script markers, so a `GIF89a` + padding + `<?php` polyglot is rejected at any offset, `server-config-filenames` rejects the `.htaccess` handler remap that would make an image executable, and signature verification rejects a text or source file stored as an image, short-tag detection rejects `<? system(...)` behind an image signature, and raw write bodies to an executable path are scanned. Known shell filenames (`b374k`, `c99`, `r57`, `wso`, `alfa`, `indoxploit`, `p0wny`, `filesman`) are rejected wherever they sit (`common-webshell-artifacts`), script extensions under upload directories are refused even when the upload happened outside Kunato (`uploaded-script-access`), and a `200` response whose title names a known shell from a script path is replaced (`webshell-page-title`); that response block hides the output and ends the interaction but does not undo a command that already ran. Archive contents are decompressed and scanned for script/executable/active-web markers, expansion is bounded, and unsupported/encrypted archives are refused; active markup/executable bytes beyond the leading position, script code after a valid signature, and parts outside the inspected prefix remain uninspected |
| Double Extension | ✅ | Both the filename regexes (keeping `\b` boundaries) and `limits.upload_inspection` (`strict` mode) reject server-side script double extensions behind safe upload claims (`shell.php.jpg`, `payload.phtml.png`, `shell.aspx.gif`, `x.jsp.jpeg`) while allowing benign multi-dot names (`photo.v2.jpg`, `doc.pl.pdf`, `archive.tar.gz`), and `uploaded-script-access` blocks direct execution attempts against embedded script double extensions under upload directories |
| MIME Type Spoofing | ✅ | `limits.upload_inspection` (engine default `strict`) checks every multipart file part against its declared type or safe filename extension, requires the part to start with the signature of a verifiable claimed format (JPEG, PNG, GIF, AVIF, HEIC, PDF, ZIP/OOXML/ODF, OLE/RTF, MP3, MP4, Ogg, FLAC, Matroska, WAV/AVI, WOFF/WOFF2, SFNT), and rejects executable, server-side script, or HTML/XML/SVG content with `403` before rule evaluation; types it cannot verify (for example `image/jxl`) still verify the filename extension's format, a declared type that disagrees with the extension (`shell.php` behind `image/heic`, or `photo.jpg` behind `text/html`) is rejected in `strict` mode, `mismatch` inspects only safe claims while `strict` also covers generic `application/octet-stream` claims, `off` disables the check, and an upload over `max_body_bytes` is prefix-only under `body_inspection: stream`. Raw write bodies whose declared type or path names an executable or script are scanned for the same markers |
| Null Byte Injection | ✅ | `protocol-anomalies.null-byte` rejects `%00` in the path and query; the path is matched in its raw, once-decoded, and twice-decoded forms, so `%2500` and `%252500` are caught while a quadruple-encoded `%25252500` (three decodes) is not. The `malicious-upload` filename rules match a dangerous extension on either side of the terminator (`webshell.jpg%00.php`, `webshell.php%00.jpg`, quoted, unquoted, and `filename*=` forms); a raw NUL byte in a part header is answered with `400` by the form guard. A NUL inside the extension (`webshell.ph%00p`) is only caught when the content carries a script marker, and sources matched by an `ALLOW` rule such as `trusted-sources` skip the filename and path rules, leaving only the engine content check. On `/_ux/` upload endpoints, `symfony-ux-upload-nul-token` rejects a NUL in a token or policy field, and the multipart NUL field shape is rejected by the form guard with `415` (CVE-2026-152723) |
| Arbitrary File Reference / Download | 🔶 | Traversal and `sensitive-files` block known shapes; IDOR-style download abuse is undetectable in principle |

## 4. HTTP Protocol Abuse

| Attack | Status | Evidence / notes |
| --- | --- | --- |
| HTTP Request Smuggling | 🔶 | hyper's strict framing (rejects TE/CL conflicts, malformed chunked bodies (including Tomcat's CVE-2026-136767 chunk header), and a Transfer-Encoding on GET/HEAD), `embedded-http-request-in-body`, CVE signatures, black-box probes. No generic TE/CL semantics rule |
| HTTP Request Splitting | 🔶 | `crlf-injection` plus embedded-HTTP inspection |
| HTTP Response Splitting | 🔶 | Same (CRLF in path/query/headers plus `open-redirect.redirect-parameter-crlf` in JSON/form redirect bodies is blocked) |
| HTTP Parameter Pollution (HPP) | 🔶 | `parameter-pollution` blocks duplicate privilege and redirect fields, and the default-enabled `limits.hardening.duplicate_parameters` rejects conflicting duplicate query/form parameters and JSON keys with an allowlist for legitimate list parameters, after normalizing PHP parameter names (`.`/space/`[` to `_`). The default `strict: false` checks only privilege, identity, and redirect names so ordinary repeated arrays pass; `strict: true` checks every name. Nested parser-differential cases and duplicates inside fields the allowlist does not model remain uncovered; when a configured signing parameter (default `_hash`) is present the engine rejects PHP-normalized aliases, conflicting duplicate scalar names, empty names, and forms over 1000 pairs, even when duplicate checking is disabled; array-style names may repeat and custom UriSigner hash parameter names are configured via `limits.hardening.duplicate_parameters.signing_parameters`, while `hash-parameter-alias` and `ambiguous-signed-parameter` remain for `.hash` signatures (CVE-2026-149628); raw C0/TAB/C1 bytes are rejected by the URI parser, so the published raw-control primitive is not observable and the reachable parser-differential shapes are covered |
| Host Header Injection | 🔶 | Full enforcement when `allowed_hosts` is configured: a missing, malformed, duplicate, or unlisted Host (HTTP/1.1) or `:authority` (HTTP/2 / HTTP/3) is rejected with `400`/`421` before body buffering and rule evaluation, and `ALLOW` rules cannot bypass it. An HTTP/1.x request with neither a Host field nor an absolute-form authority is rejected with `400` even when `allowed_hosts` is unset, so a Host-conditioned rule and the forwarded request cannot disagree about the origin virtual host. Fresh `kunato init --acme-domain` installs seed the list and accept `--allowed-host`; manual certificate/TLS-proxy installs and existing configs opt in, and an absolute-form authority that disagrees with `Host` is rejected, a `Host`/`:authority` carrying userinfo is rejected with `400` even with no allowlist configured (Netty CVE-2026-147430/147431), and a client-supplied `X-Forwarded-Host` is replaced with the Host header. Routing overrides (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Prefix`, method overrides) are removed before forwarding. A request header name that contains a dot is rejected with `400` before rule evaluation: PHP rewrites `.` to `_` when it maps a header into `$_SERVER`, so `X.Authenticated.User` and `X-Authenticated-User` would otherwise reach the origin as the same key (FrankenPHP CVE-2026-128023). `malformed-host-header` and `oversized-host-header` remain as defense in depth when the policy is unset (the Rack/Forwarded allowlist CVEs are CVSS 4.8, below the bundling bar); the Invoice Ninja password-reset Host-header poisoning (CVE-2026-150223) is rejected only when `host`/`allowed_hosts` is configured (comment-only), and `grails-default-tenant-host` rejects a Host whose first label is DEFAULT (CVE-2026-113467) while app and defaultish hosts pass; the dotless-host variant requires an FQDN-only allowlist |
| Invalid Content-Length / Transfer-Encoding | 🔶 | Kunato's request-head checks reject duplicate Host, duplicate Content-Length, duplicate Content-Type, CL+TE, and non-chunked Transfer-Encoding before forwarding, an `Expect` other than a single `100-continue` is rejected with `417` and the satisfied expectation is stripped before forwarding so an origin never has to answer an interim response or leave a rejected request's body unread (CVE-2026-147420), and chunked trailer fields are dropped instead of forwarded uninspected; the lab's per-framing direct controls show no smuggled request reaches the origin. CVE-specific rules add defense in depth; no generic TE/CL semantics rule |
| HTTP Method Abuse | ✅ | `bad-methods` (TRACE/TRACK/CONNECT/DEBUG and `__proto__`) plus specific WebDAV rules (LOCK timeout abuse, COPY/MOVE destination, PROPPATCH namespace flood, trailing-slash JSP/JSPX writes); the `__proto__` token closes Hono's TrieRouter prototype pollution (CVE-2026-150301). Method conditions match the wire method — Rack-style `_method` overrides are not resolved, but Rack only accepts standard methods, so `bad-methods` cannot be bypassed. Non-canonical case variants of standard methods (`get`, `pOsT`) are rejected with `400` before rule evaluation, closing the method-case authorization-bypass class (OpenNMS CVE-2026-111235). A `CONNECT` request is rejected with `405` at head validation before the body is read, so a non-consuming origin cannot parse tunnelled content as a second request even when `bad-methods` is overridden, and a method longer than 32 bytes is rejected with `400` so an origin that sizes a buffer from `:method` never sees one (mod_http2 CVE-2026-138782) |
| Abnormal HTTP Headers | 🔶 | `protocol-anomalies` plus CVE-specific (invalid Priority, oversized Range, ...); dotted header names are rejected with `400` (CVE-2026-128023); generic cases need rules. A request target that is not origin-form or absolute-form is rejected with `400` before rules: an HTTP/1.1 authority-form target and an HTTP/3 header block without `:path`/`:scheme` would otherwise be forwarded as `/` while path conditions saw an empty path; asterisk-form is accepted only for `OPTIONS` |
| Oversized Header / Request | ✅ | Headers over 32 KiB or 100 fields get 431, paths over 8 KiB get 414. Head limits are enforced before body ingestion and inspection-memory reservation on HTTP/1.1, HTTP/2, HTTP/3, and WebSocket handshakes, including when a declared body never arrives; a non-DATA HTTP/3 request-stream frame (with a QUIC-varint type and declared length, including non-minimal HEADERS encodings) over `max_header_bytes` is rejected before its payload is retained, while DATA frames are streamed. Request bodies over `max_body_bytes` (8 MiB default) are evaluated on the inspected prefix when body-targeting rules, a GraphQL endpoint, or multipart upload inspection need it; a matching ALLOW forwards, a matching BLOCK uses its response, and if neither decides the body gets 413. The decision uses the bytes actually read, so chunked and HTTP/2 / HTTP/3 bodies are covered. `limits.body_inspection: stream` is the documented opt-out for applications that need larger uploads; it inspects only the prefix and logs a warning when the configuration loads |
| HTTP/2 Rapid Reset and similar layer DoS | 🔶 | Mitigated by `max_concurrent_streams`, ping timeouts, and connection caps; no dedicated signature (framing cannot be expressed in the black-box list either). Rust proxy tests replay Rapid Reset, a CONTINUATION flood, and an oversized HPACK header block while a normal HTTP/2 request still succeeds; the lab `h2` suite adds the same variants over TLS with a fresh normal connection after each attack, and the `h3` suite adds normal, malformed-stream, and reset-stream HTTP/3 cases |
| Slow HTTP / Connection Exhaustion | 🔶 | The sandbox `slow` suite holds 8 partial-header connections for 2 seconds and the independent normal client stays 200 while Kunato stays within 256 MiB/64 pids. The `availability` suite adds a slow-body `408`, a slow-read probe, per-source and global connection caps with `503`, and an upstream-response timeout with `504`; the `connect` suite adds a slow upstream connect with `502`; the `backpressure` suite adds a low-rate burst with `429`/`503` shedding and recovery, and the `restart` suite adds SIGTERM under load with recovery. Header/body read timeouts, a write-progress deadline (`connection_idle`), connection caps, a per-source inspection-memory quota, and byte-by-byte rate-limit charging bound the impact; an HTTP/3 connection cancels its request tasks when the QUIC connection ends, bounds upstream response body reads, and bounds both close paths, so neither a stalled origin nor a peer withholding control-stream credit can retain the connection guard; no dedicated slow-request signature |
| Sustained Load / Throughput | 🔶 | The sandbox `load` suite runs 50 requests/second for 60 seconds with p95/p99, success, RSS, restarts, immediate recovery, and metrics checks (p95 49.2 ms, p99 53.4 ms, 100% success, no block/rate-limit/overload/upstream-timeout movement). Fixed-runner trend, not a capacity claim |
| HTTP Desync | 🔶 | Same handling as smuggling; Kunato re-frames every forwarded request, so a client-controlled leftover cannot become the next backend request (PHP-FPM CVE-2026-129289 is origin-side: disable `fastcgi_keep_conn`) |
| Legacy WebSocket Handshakes | ✅ | Draft-76 handshakes carry `Sec-WebSocket-Key1` and `Sec-WebSocket-Key2`; Kunato rejects either field with `400` before opening an upstream connection, so the upstream parser never derives the overflowing 32-bit value (CVE-2026-140003). RFC 6455 handshakes (`Sec-WebSocket-Key` and `Sec-WebSocket-Version: 13`) continue to forward |
| WebSocket Compression Bomb | 🔶 | `permessage-deflate` inflates a message before the origin enforces its message limit, so a small compressible message can expand past it (permessage-deflate-ruby CVE-2026-140011). Kunato does not negotiate extensions and its own 1 MiB bound applies to received frames, but the bound a compressed tunnel must respect is the origin's patch |
| WebSocket Application Payload | ✅ | Text and binary messages are reassembled up to `limits.websocket_message_bytes` (1 MiB default) in both directions. Client-to-server messages are matched against body-target rules; server-to-client messages are matched against response-phase rules that inspect `response_body`, with the `101` handshake response scoping status and headers and a matching `BLOCK` closing the tunnel with code `1008` instead of delivering the message. Rules without a `response_body` condition never apply to frames, so header-only response rules do not close tunnels. Oversized messages close with `1009`, malformed frames with `1002`, and inspection-budget exhaustion with `1013`. WebSocket extensions are not negotiated, so frames stay uncompressed. Per-rule limits use the same source-keyed window as HTTP for client messages, and binary payloads and server-to-client text are matched lossily. An established tunnel evaluates each message against the configuration current at that moment, including `content_routes` (removing a route re-enables body rules on open tunnels), so a hot reload or `rules_update` applies without a reconnect, and each client-to-server message is charged to the source's request budget (a rate limit or ban closes with `1008`). Verified by Rust proxy tests (client payload, server payload, fragmented server message, over-limit fragmented message, header-only rule, reload following, benign delivery) and the `websocket` lab suite (client payload block and server push block/benign) |

Protocol compatibility: before HTTP/1.1 forwarding, split request `Cookie`
fields are joined with `; ` in field order without decoding their bytes
(RFC 9113, section 8.2.3). This covers HTTP/2, HTTP/3, and HTTP/1.1 WebSocket
handshakes and prevents upstream parsers from comma-joining or dropping session
cookies. Rule evaluation retains the original fields, and response `Set-Cookie`
fields remain separate. Proxy regression tests cover both directions. This is
a forwarding correction, not a new cookie-tampering detection mechanism; the
attack verdicts below are unchanged.

Proxy resource and compatibility guards: the 256 MiB inspection budget remains
reserved while request contexts wait on the upstream and while buffered bytes
are retained in replayed request/response frames, clones, or slices. Capacity
pressure returns `503`; a slow upstream cannot detach retained prefixes from the
budget. Status/header-only response rules do not buffer bodies, preserving
streaming behavior. WebSocket handshakes strip all Connection-nominated fields
in both directions before rebuilding upgrade headers, and HTTP/3 HEAD responses
suppress content for rule blocks and generated errors. Unit and proxy regression
tests exercise these paths without adding attack signatures or changing verdicts.

## 5. API Attacks

| Attack | Status | Evidence / notes |
| --- | --- | --- |
| REST API Injection | ✅ | Generic injection rules inspect query/body/cookies with Content-Type-aware decoding |
| GraphQL Injection / Abuse | 🔶 | Complexity limits cover POST JSON, GET `query`, and `application/graphql` documents, and `start`/`subscribe` envelopes inside a GraphQL WebSocket tunnel; a normal GET probe and a shallow `application/graphql` body pass. One CVE-specific injection case is caught by metadata rules |
| GraphQL Introspection Abuse | 🔶 | `limits.graphql.block_introspection` rejects `__schema` and `__type` queries with `403` on GraphQL endpoints by default; `api-discovery.graphql-introspection` remains a logging backstop. The harness cannot assert LOG behavior; `allowed.txt` pins that `__typename` queries and the logged paths stay forwarded |
| GraphQL Query Depth / Complexity | ✅ | `limits.graphql` expands fragments and caps both selection depth (default 20) and expanded field count (default 1000) across every document in a request, including JSON batches, a top-level `query` beside a `type`/`payload` envelope, and `payload.query` in `graphql-ws` `start` / `graphql-transport-ws` `subscribe` tunnel messages, on recognized GraphQL paths; over-limit documents get `400`, and a body larger than `max_body_bytes` gets `413` rather than being forwarded with an uninspected remainder. Selection parsing uses a bounded explicit stack, retaining support for a configured depth of 1000 without consuming one native stack frame per nested selection. Cycles, duplicate fragment definitions, executable descriptions, and parser node budgets are handled, and JSON-shaped requests whose parser depth exceeds the engine limit fail closed. Verified by unit and proxy tests, a WebSocket envelope close test, and `blocked.txt` (deep, fragment-chain, fragment-amplification, and alias-flood shapes) |
| API Parameter Tampering | ❌ | Business-logic dependent |
| Mass Assignment | 🔶 | `mass-assignment.privileged-field-assignment` blocks high-risk assignments such as `is_admin=true` and `permission=root` in query/form/JSON bodies; `privileged-level-assignment` blocks numeric level zero/admin values in user objects while ordinary log levels pass. `role=admin` alone is not blocked because legitimate admin APIs use it; nested authorization logic remains application-side. |
| Excessive Data Exposure Requests | 🔶 | `response-leaks.password-hash-field` blocks a JSON response that serializes a 32+ hex `password`/`passwd`/`password_hash` field, so the legacy API hash leak is stopped at the response boundary; default-enabled `limits.response_dlp.credit_card` (`mode: block`) blocks HTTP responses and WebSocket server frames that expose unmasked 13–19 digit IIN/BIN + Luhn valid payment card numbers (PANs) either inside structured card fields (`cardNum`, `card_number`, `pan`, etc.) or as unlabeled bulk dumps meeting `bulk_threshold` and `min_luhn_ratio` (filtering out masked values, timestamps, and random 16-digit IDs, with `exclude_paths` for docs pages and coupling into response-block behavioral tracking). Encoded/transformed output exfiltration, other PII classes, and data past `max_response_body_bytes` remain application-side |
| API Endpoint Enumeration | 🔶 | Scanner UA blocking, rate limits, behavioral `404`/distinct-path flags, and the continuity score that accumulates repeated probing across windows; `enumeration` and `sequence` default to `BLOCK` |
| API Version Abuse | ❌ | No rules |
| Cache Deception | 🔶 | `cache-deception.authenticated-static-suffix` and the default-enabled `limits.hardening.cache_deception` (configurable suffixes/cookie names) block authenticated requests addressed as static assets; cache-key normalization outside the suffix/cookie heuristic remains deployment-specific |
| Content-Type Spoofing | ❌ | No rules |
| JSON/XML Payload Tampering | 🔶 | JSON escapes, multipart, and form-urlencoded bodies are decoded for inspection; detection depends on signatures |
| Schema Validation Violations | ❌ | No schema validation feature |
| API Rate Limit Evasion | ✅ | Limits key on the resolved client IP: direct peer by default, or a bounded assertion from explicitly configured `client_ip.trusted_proxies`. XFF is walked right to left through trusted hops; malformed/missing assertions from trusted peers get `400`. Untrusted peers cannot change identity with headers. IPv6 is aggregated by prefix (default /64), preventing rotation within that prefix from obtaining fresh budgets. Shared-IP users remain grouped |

## 6. Authentication and Login Attacks

| Attack | Status | Evidence / notes |
| --- | --- | --- |
| Brute Force | 🔶 | `login-throttle.login-attempts` bundles a per-source `limit` (10 requests/60s) over `POST`/`PUT`/`PATCH` to the common login paths (`wp-login.php`, `xmlrpc.php`, `users/sign_in`, `admin/login`, `login`, `logon`, `signin`, `sign_in`, `sign-in`, `j_security_check`, `session`); transparent within budget, then BLOCK plus ban escalation. Protection also flags per-source `401`/`403` bursts on authentication paths (`protection.behavior.auth`) and aggregates global bursts for distributed attempts; the continuity score adds rule blocks, structural rejections, and encoded retries across windows; these signals default to `BLOCK` (scraping alone defaults to `LOG`). The limit's firing is covered by unit tests, not `blocked.txt` (the harness runs with protection disabled and sends each request once). The offline `kunato edr` analysis and the opt-in `console.edr` live task read bounded per-source authentication-failure telemetry and flag a source whose failures are spread across an hour below the throttle; the synthetic evaluation caught a 10-failure/hour source in all six attack hours and reported one shared-egress false positive. Both report evidence and do not block automatically; the default `behavior.auth` paths also include `/j_security_check`, covering Tomcat's LockOutRealm login endpoint (CVE-2026-118580) |
| Password Spraying | 🔶 | Same throttle, bans, and per-source auth-failure flags slow a single source; `protection.behavior.global_auth` aggregates failures across sources and, with `action: BLOCK`, rejects subsequent auth requests for `ban`. The engine default remains LOG and the shipped config blocks both signals plus continuity; attacker source diversity is not otherwise modeled |
| Credential Stuffing | 🔶 | Same as brute force; the global auth-failure window records credential lists rotated across many source IPs, and, with the shipped `action: BLOCK`, mitigates subsequent attempts globally; continuity adds repeat-offender weight across windows, but individual stolen credentials cannot be identified. The hourly `kunato edr` analysis also aggregates a bounded distinct-source sketch and flags a many-source, few-failures-per-source campaign on one authentication path; the synthetic 60-source campaign was detected in its hour, with a 64-register estimate of 48 sources |
| Empty-password login | ✅ | `login-empty-password` rejects empty `password`/`passwd`/`pwd`/`pass`/`j_password` fields on common login endpoints, including `/j_security_check`, while non-empty credentials pass (CVE-2026-153857); fixed in Vert.x 4.5.37 and 5.2.4 |
| Account / Login Enumeration | 🔶 | `response-leaks.login-enumeration-message` blocks common "user not found"/"invalid username" error text on authentication paths; application-specific wording needs a local response rule |
| MFA Flooding | 🔶 | Rate limits only |
| OTP Brute Force | 🔶 | Rate limits only |
| SAML Response Manipulation | 🔶 | `limits.saml` decodes base64 and DEFLATE `SAMLResponse`/`SAMLRequest` values from form and JSON bodies before rule evaluation. `strict` rejects malformed or oversized messages (including a form/JSON body cut at `max_body_bytes`, which could carry the field past the inspected prefix), DTDs, duplicate IDs, signature references that do not name their enclosing element, and plaintext assertions outside the direct children of the message `Response` (including a wrapper element named `Response` and a root-level assertion); field names are recognized through the same percent and JSON escapes the extractors decode. `max_decoded_bytes` is a request-wide budget and at most four messages are inspected, so repeating a DEFLATE bomb in thousands of fields cannot multiply the work; a hinted JSON body this build cannot parse (out-of-range numbers, deep arrays) fails closed in `strict` mode, and large hinted bodies are processed on the blocking pool. `multi_assertion` defaults to `block` and rejects multiple subjects; `unsigned` defaults to `log` and can be raised to `block` when every identity provider signs its response. XML signature verification and canonicalization remain impossible at the WAF, so the service provider must still be patched (CVE-2026-123798, CVE-2026-123802); CVE-2026-120017 (SAP NetWeaver) requires `limits.saml.unsigned: block` or SAP Security Note 3849308, because the default `log` does not stop unsigned assertions |
| Session ID Anomalies | ❌ | No rules |
| Cookie Tampering | 🔶 | Only specific CVE shapes (forged `STATE_COOKIE`, rememberMe `rO0`, ...) |
| JWT Tampering | 🔶 | The `jwt` category blocks unsecured (`alg:none`) and signature-less tokens, `kid`/`jku`/`jwk`/`x5u`/`x5c` key-lookup injection, and the zero-signature CVE-2022-21449 PoCs, across headers/cookies/query/body; default-enabled `limits.jwt.scalar_identity_claims` decodes compact JWT payloads and rejects array- or object-typed standard scalar claims (`sub`/`iss`/`jti`/`exp`/`nbf`/`iat`/`auth_time`), singular identity/attribute claims (`id`, nested `data.id`, `user_id`, `role`, `email`, etc. — blocking Sequelize `WHERE UserId IN (...)` array gadgets), and embedded NoSQL `$` query operators while preserving OIDC multi-value claims (`aud`, `roles`, `groups`, `firebase.identities`). Arbitrary scalar claim tampering and re-signing with an unknown weak secret remain undetectable |
| JWT Algorithm Confusion | 🔶 | The `none`-algorithm subset is blocked by `jwt.none-algorithm`; default-enabled `limits.jwt.algorithm_confusion` observes 2xx upstream responses per origin to cache served PEM (`PUBLIC KEY`, `RSA PUBLIC KEY`, `EC PUBLIC KEY`, `CERTIFICATE`, including PKCS#1↔SPKI conversions) and RSA JWKS public keys for exact HMAC verification against `HS256`/`HS384`/`HS512` tokens, and blocks asymmetric-to-symmetric downgrades once an origin is observed issuing asymmetric JWTs (`RS*`/`PS*`/`ES*`/`EdDSA`) without issuing symmetric HMAC JWTs (ignoring client-reflected tokens so reflection endpoints cannot poison the state). Opt-in `limits.jwt` additionally pins `allowed_algorithms`, `exp`, `iss`, and `aud`. Headers, cookies, the query string, JSON/form bodies, and five-part JWEs are inspected; an enabled pinning policy makes the body an inspection consumer (supported content encodings are decoded and an over-limit body is rejected in strict mode), and body inspection applies form percent decoding and JSON string unescaping, so `%2E` and `\u002E` separators do not hide a token. Invalid base64url headers, headers that are not JSON objects, headers nested past 16 levels, headers missing a string `alg`, and encrypted tokens that cannot satisfy a claim policy fail closed instead of being treated as opaque. Asymmetric signatures with unknown keys are still not verified. |

## 7. Authorization and Access Control

| Attack | Status | Evidence / notes |
| --- | --- | --- |
| IDOR / BOLA | ❌ | Undetectable in principle at the WAF layer |
| Forced Browsing | 🔶 | `sensitive-files` (BLOCK/404) plus `admin-interfaces` (LOG by default); the default-enabled `admin_access` gate applies a configurable default state and time-limited `open`/`close` overrides to declared administrative functions, and a closed request gets `404` before forwarding |
| URL Manipulation | 🔶 | Path normalization, matrix parameters, encoded separators, encoded ASCII control characters in paths (`protocol-anomalies.control-characters-in-path`, covering `%09`/`%0b`/`%0c`/`%1f`/`%7f` and double-encoded forms), and non-whitespace ASCII control characters in queries (`protocol-anomalies.control-characters-in-query`, covering `%01`–`%08`/`%0b`/`%0c`/`%0e`–`%1f`/`%7f`, double-encoded, and entity-decoded forms while leaving `%09` TAB untouched) are blocked; literal `#`-suffix request targets are truncated by the URI parser before rule evaluation and forwarding, and a raw-upstream proxy regression test asserts the fragment is not forwarded (CVE-2026-149647); general parameter tampering is not |
| Fragment-confused path | ✅ | `cve-2026-11-13-signatures.oauth2-proxy-encoded-fragment-path` rejects a raw or once-decoded `%23` in the path, the OAuth2 Proxy skip-auth bypass primitive (CVE-2026-41059). Query values may still carry `%23`; a site that needs a literal encoded hash in a path needs a local override |
| Parameter Tampering | ❌ | Business-logic dependent |
| Privilege-Escalation Requests | ❌ | No generic rule (many CVE-specific auth-bypass signatures exist) |
| Trusted Header Spoofing | ✅ | Request-head validation rejects underscore aliases of trusted identity and proxy headers (`remote-*`, `x-remote-*`, `x-forwarded-*`, `x-original-*`, `x-auth-request-*`, `x-authenticated-*`, `x-role`, and legacy identity headers) with `400` before rules, closing GoDoxy's `stripClientIdentity()` bypass (CVE-2026-152637); `typo3-client-context-header` rejects any client `TYPO3-Context` header (CVE-2026-149849); `pangolin-client-p-host` requires both the browser gateway path and `p-host`, closing the gateway target disclosure (CVE-2026-149952). Ordinary underscore headers and canonical hyphenated headers pass; the engine overwrites X-Forwarded-For and strips Forwarded/CF-Connecting-IP, `hestia-session-header-injection` blocks PHP session-serialization markers in the remaining client-IP headers (CVE-2026-84976), and the CF-Connecting-IP login variant (CVE-2026-84977) is neutralized before forwarding |
| Internal Route Exposure | ✅ | `mailu-internal-dkim-vault` blocks `/internal/rspamd/vault/v1/dkim` on public ingress, closing the unanchored Nginx `/api` bypass that exposed private DKIM keys (CVE-2026-149986) |
| Admin Interface Access Attempts | 🔶 | `admin_access` (enabled by default with `default: open`) applies a configured default state and time-limited `open`/`close` overrides to declared admin/plugin/update functions; `open`/`close` can target everything, one client, or one function through the loopback listener, and the most recent matching command wins. It loads built-in presets for WordPress, Rails, Laravel, generic `/admin` panels, phpMyAdmin, Adminer, Tomcat/JBoss consoles, Solr, Spring Actuator, Nextcloud, Ghost, and TYPO3 (with exclusions for WordPress `admin-ajax.php`/`admin-post.php` and Actuator health/info). The gate matches every decoded and normalized path form (`%77p-admin`, `//wp-admin`, `/x/../wp-admin`), strips servlet matrix parameters (`;jsessionid=...`) and segment-boundary ASCII control, trailing-space, or trailing-dot padding (`/admin%09`, `/admin%20`, `/admin.`, `/x/..%09/admin`) before paths and exclusions, denies with `404` before body reads in the closed state, and still runs the full WAF pipeline for open requests. Without a declaration, `admin-interfaces` logs at default (BLOCK is the documented hardening) plus CVE-specific admin paths (AEM, h2-console, ...) and the Rails dashboards (`sidekiq`, `pghero`, `flipper`, `blazer`, `delayed_job`, `good_job`) |
| Hidden Endpoints / Non-Public APIs | ❌ | No rules; `admin_access` covers only declared functions |

## 8. Server-Side Attacks

| Attack | Status | Evidence / notes |
| --- | --- | --- |
| SSRF | ✅ | `ssrf`: metadata endpoints (including control-padded dotted quads), loopback (127/8, `localhost`, `[::1]`, `[::]`), RFC1918 ranges, link-local, CGNAT, decimal/hex/octal address forms (including `encoded-dotted-ipv4-addresses` for dotted octal/hex/mixed IPv4 such as `http://0254.021.0.1:8080/` and `http://0xac.0x11.0x0.0x1/` while keeping public decimal IPv4 like `1.0.0.1` and domains like `01.example.com` allowed), `unicode-dot-internal-addresses` for ideographic/fullwidth full-stop separators (`U+3002`, `U+FF0E`, `U+FF61`), spaces after scheme slashes (`http:// 172.17.0.1`), IPv6 ULA/link-local/mapped/transition forms, protocol-relative values (`//` and `\\`, including control-padded separators), slash-less, single-slash, and backslash scheme separators (`http:127.0.0.1`, `https:localhost`, `http:\\localhost\x`, `http:/127.0.0.1`, `file:/`, `file:\\`, and control-obfuscated schemes), non-HTTP schemes, `file:` (including Unicode slash lookalikes and overlong UTF-8 `%c0%af`/`%c1%9c` separators), `dangerous-non-http-schemes` (`gopher:`, `dict:`, and `tftp:` with `/` or `\` regardless of parameter name or multi-label internal hostname such as `gopher://blog.internal:6379/_INFO`), and single-label hosts such as `vuln` or `metadata`, in query, body, headers, and cookies; a bare internal host, IP, or scheme (`url=localhost`, `url=127.0.0.1:22`, `url=0x7f000001`, `url=file:/tmp/data`, `url[]=file:readme`, and quoted JSON string forms including leading whitespace and Unicode+percent escapes such as `{"url":"127.0.0.\u002531"}` / `{"url":"\u002566ile:/"}`) in URL-like parameters (including array-bracket `[]` forms and short names such as `u`, `a`, `link`, and `img`) is matched without a `://`, because application code often prepends the scheme; a custom parameter name outside that list still needs the application URL policy or `limits.hardening.ssrf`; same-origin `Referer`/`Origin` values (absolute http(s) URLs whose authority matches the request) are ignored for header payload rules so ordinary browser traffic is not blocked, while cross-origin, `null`, `javascript:`, and malformed values are still inspected; opt-in `limits.hardening.ssrf` adds configured internal hosts and suffixes and normalizes tab/CR/LF, `\` as `/`, and zero/one/two separators after a special scheme, so `http:/internal`, `http:\internal`, and `http:internal` are rejected; the host is canonicalized (Unicode dot variants and inet_aton decimal/octal/hex/mixed/shortened forms) before the configured-host comparison. Unconfigured multi-label internal names over HTTP(S) remain outside static reach; `nagios-classic-dashlet-wrapper-ssrf` blocks classic-dashlet-wrapper.php requests carrying args=, covering the unauthenticated base64-JSON url1 SSRF (CVE-2026-150218) while the wrapper without args passes |
| XXE | ✅ | `xxe` matches an internal subset, `<!ENTITY`, and external `SYSTEM`/`PUBLIC` doctypes; external entities are also unreachable through an uninspectable charset because request and response body charset checks run after decompression and cover BOM-less wide encodings and in-band XML `encoding` declarations. CVE-specific rules add defense in depth; body control normalization strips NUL bytes before matching and invalid-UTF-8 decoded forms also retain a control-stripped candidate, so BOM-bearing and non-ASCII UTF-16/UCS-4 XML with a DOCTYPE hidden in a JSON or form string is still caught (CVE-2026-151738); embedded XML declarations naming UTF-7, ISO-2022, or EBCDIC are rejected with 415 before rules and EBCDIC XML signatures are detected in decoded forms |
| Unsafe Deserialization | 🔶 | Dense CVE-specific signatures (`rO0AB`, WDDX, ObjectStateFormatter, XStream, OFBiz, ...); `ruby-deserialization` adds generic Marshal (`BAh7`, encoded raw `%04%08`) and YAML `!ruby/` shapes for Ruby/Rails; `dotnet-anticsrf-objectstateformatter-blob` adds the unkeyed ObjectStateFormatter `__CSRFTOKEN`/`__CSRFCOOKIE` gadget shape across cookies, headers, query, and body (CVE-2026-131914), `onlyoffice-viewstate-gadget` blocks the TypeConfuseDelegateMono LosFormatter gadget type markers in an `.aspx` POST without blocking ordinary login ViewState (CVE-2026-142119, KEV), and `php-deserialization` covers the PHP session-upload-progress object marker (CVE-2026-115560, CVE-2026-126714); the http.sys `machineKey` disclosure that feeds a ViewState gadget chain is blocked at its 8.3 short-name probe (`windows-short-names`) and its multipart range trigger (`iis-multipart-open-range-probe`, CVE-2026-145705); other runtimes remain CVE-specific |
| RCE Payloads | ✅ | `command-injection` plus JNDI/OGNL/EL known-exploits plus the CVE set |
| Prototype Pollution | 🔶 | `prototype-pollution.pollution-paths` blocks `__proto__` and `constructor.prototype` / `constructor['prototype']` (including single/double/backtick bracket forms) in query, body, cookies, and headers, alongside CVE-specific signatures (Kibana Timelion, React RSC `__proto__:then`); the `bad-methods` rule rejects a `__proto__` HTTP method (Hono CVE-2026-150301), and `directus-deep-builtin-prototype-pollution` blocks the JSON `deep` parameter with top-level inherited built-in method names (GHSA-3422-566c-6jgv) |
| Object Injection | 🔶 | CVE-specific (Joomla, Yii, CraftCMS, ...) |
| Log4Shell / JNDI Injection | ✅ | `known-exploits.log4shell` plus nested lookups (`${${...}}`) and `javax.naming.InitialContext` |
| Metadata-Service SSRF | ✅ | `ssrf.metadata-endpoints` |
| SOAP WS-Addressing callback SSRF | ✅ | `cve-2026-11-13-signatures.axis2-wsa-non-anonymous-replyto` admits only the W3C anonymous `ReplyTo`/`FaultTo` address; any other callback host is blocked, and internal or metadata targets also hit the `ssrf` rules (CVE-2026-123753) |
| Internal Network Discovery | 🔶 | Loopback and metadata endpoints are blocked; arbitrary internal IPs are not (rate limits still apply) |

## 9. CMS and Framework Attacks

| Attack | Status | Evidence / notes |
| --- | --- | --- |
| WordPress Exploits | 🔶 | CVE rules plus WP paths (wp-config, xmlrpc logged, and `wp-login.php` / `xmlrpc.php` under `login-throttle`). `wordpress-enumeration` blocks the numeric author archive query (`?author=N` and `/index.php?author=N`) and the unauthenticated REST users endpoint in both the `?rest_route=/wp/v2/users` and `/wp-json/wp/v2/users` shapes, including the `?_method=GET` POST-body form; other public REST collections stay reachable. Plugin CVEs are out of scope by policy |
| Joomla / Drupal and other CMS | ✅ | Many CVE-specific signatures |
| Apache / nginx / IIS Exploits | ✅ | Same (nginx capture overflow, Range abuse, many httpd CVEs) |
| PHP / Laravel Exploits | 🔶 | `laravel-debug-endpoints` (`/telescope`, `/_debugbar`), Composer file discovery, generic PHP object-injection shapes, and Horizon LOGging; the Wavelog QSL filename and oqrs SQL injection (CVE-2026-55506, CVE-2026-55508), the Virtualizor social-login SQL injection (CVE-2026-135174), the AVideo standalone FFmpeg endpoint (CVE-2026-63304, CVE-2026-63305), the Silverstripe i18n task writer (CVE-2026-91115), the Paymenter Livewire confirmed action (CVE-2026-103026), the Grav Twig injection (CVE-2026-130735), the baserCMS theme-file traversal (CVE-2026-62955), and the Vvveb `.phar` upload (CVE-2026-126380) are stopped by class rules or the `cve-2026-11-25-signatures` category; Laravel/Symfony CVE signatures remain thin, and WordPress plugin CVEs are out of scope by policy (details below); PHP engine memory-corruption shapes are covered in the php2shell subsection below |
| Java / .NET Exploits | ✅ | Struts/Spring/Log4j and the framework CVE signatures, plus the Spring Actuator sensitive-path rules and generic Java deserialization shapes; `cve-2026-11-25-signatures` adds the Axis 1 SOAP fault class load (CVE-2026-90436, KEV), the OFBiz CMS Groovy/FreeMarker reflection (CVE-2026-82960, CVE-2026-85627), the XWiki REST HQL property join (CVE-2026-61689), and the Idunno.AntiCsrf ObjectStateFormatter blob (CVE-2026-131914, KEV); `cve-2026-12-18-signatures` adds the ONLYOFFICE ViewState gadget markers (CVE-2026-142119, KEV); SharePoint, Jira, TeamCity, and Zr.Admin.NET traversal (CVE-2026-70193, CVE-2026-21590, CVE-2026-132236, CVE-2026-129464) is stopped by `path-traversal` |
| Vite / Nuxt Frontend Exposure | ✅ | `vite-dev-endpoints` blocks `/@fs/`, `/@vite/`, `/@id/`, `/__vite_ping`, and `/__nuxt_devtools__`; production `/_nuxt` assets and `@user` profile paths are pinned as allowed |
| AI / LLM Service Exposure | 🔶 | `ai-service-management` blocks Ollama model management and Jupyter kernel/terminal endpoints, and `prompt-injection` blocks common instruction-override/chat-template strings. Gradio/Flowise/vLLM CVEs have no stable request shapes, and prompt injection remains semantically bypassable. |
| Node.js / Next.js Exploits | 🔶 | Next.js CVE signatures (middleware subrequest, image optimizer SSRF, RSC route variants, route-match headers), `nextjs-dev-endpoints`, and `prototype-pollution`; the npm ecosystem is watched daily and bundled only when a request shape exists (details below) |
| Django / Python Framework Exploits | 🔶 | `django-debug-endpoints`, `settings.py` discovery, `python-deserialization`, and the Django DEBUG page rule; the aiohttp field flood (CVE-2026-128126) and the Gunicorn protocol-line buffering (CVE-2026-134821) are bounded by the form field count and the path/header limits; Django CVEs stay application-side (details below) |
| Struts / Spring | ✅ | S2-xxx, Spring4Shell, and the framework CVE signatures |
| Rails / Laravel | 🔶 | Rails: CVE-2019-5418 (`Accept` traversal), `rails-debug-endpoints` (dev-only `/rails/info`, `/rails/mailers`, `/rails/conductor`, `/letter_opener`), config/log/storage discovery, generic Ruby deserialization, and the bundled Rack multipart DoS shapes (CVE-2026-34827/34829); the Active Storage attachment-decoder chain (CVE-2026-122006, GHSA-v924-7rp8-4mxh) is covered by the upload check and the `cve-2026-11-09-signatures` coder rules, the decoder-from-filename variant (CVE-2026-126186) by the widened `avsynth-script-filename` (quoted, unquoted, and RFC 5987 forms), the Rack multipart scan-buffer growth (CVE-2026-125111) by the form part bound, and the `Forwarded` preference (CVE-2026-126083) by the proxy header strip, and the remaining 2025-2026 component CVEs (Rack::Static, Puma, Action View) are not virtual-patchable or not yet bundled. Laravel: only `laravel-ignition-endpoint` |
| CVE-Based Virtual Patching | ✅ | Core feature: `cve-2010` ... `cve-2026` categories plus the daily `rules_update` (SHA256 verification, atomic swap) |
| Admin / Debug Endpoint Discovery | 🔶 | `admin-interfaces` (LOG) including the Rails dashboards and Laravel Horizon, the per-stack dev-endpoint categories (Rails, Django, Next.js, Laravel, Vite) in BLOCK, plus CVE-specific debug paths (AEM console, actuator, ...); declared administrative functions can be hidden behind the `admin_access` gate, which answers in the closed state with `404`; the opt-in `installer-endpoints` category answers setup/install paths with `404` once installation is complete |

### Ruby on Rails coverage

Rails-specific attack surface beyond the CVE categories above; the rules live in
`rails-debug-endpoints`, `ruby-deserialization`, `cve-2026-04-signatures`,
`cve-2026-11-09-signatures`, the `sensitive-files` extensions, and the Rails
additions to `admin-interfaces`.

| Area | Status | Evidence / notes |
| --- | --- | --- |
| Rails CVE virtual patching | 🔶 | CVE-2019-5418 (`Accept` traversal), the Rack multipart DoS shapes (CVE-2026-34827/34829), and the Active Storage ImageMagick/AviSynth coder chain (CVE-2026-122006, GHSA-v924-7rp8-4mxh) are bundled; other 2025-2026 component advisories are below the CVSS bar, have no stable request shape, or are patch-side (left-out comments in `blocked.txt`) |
| Dev-only endpoints | ✅ | `rails-debug-endpoints` BLOCKs `/rails/info`, `/rails/mailers`, `/rails/conductor`, and `/letter_opener` |
| Ops dashboards | 🔶 | `admin-interfaces` LOGs `/sidekiq`, `/pghero`, `/flipper`, `/blazer`, `/delayed_job`, `/good_job`; raise to BLOCK once admin addresses are allowlisted |
| Secrets, config, logs, storage | ✅ | `sensitive-files` 404s `master.key`, `credentials/` keys, `database.yml`, `storage.yml`, `/log/*.log`, and the `/storage/` root |
| Ruby deserialization | ✅ | `ruby-deserialization` covers base64 Marshal (`BAh7`), encoded raw `%04%08`, and YAML `!ruby/` tags across query/body/cookies; signed wrappers (`signed_id`, GlobalID, `MessageVerifier`) are not statically detectable |
| Multipart scan-buffer growth | ✅ | `limits.form.max_parts` bounds the part count the Rack parser scans, so the aligned-small-parts buffer growth (CVE-2026-125111) is rejected with `413` before the origin parses the body. Repeated `charset` parameters in a part `Content-Type` are rejected as malformed, closing the Rack `Encoding.find` load-path loop (CVE-2026-142592); competing `filename` metadata closes the Formidable regex (CVE-2026-142184) |
| Multipart boundary differentials | ✅ | The engine flattens every declared boundary (up to four) and falls back to raw percent passes beyond that, closing the CVE-2026-26961 WAF-bypass class |
| Multipart filename precedence | ✅ | The form guard rejects a part that carries both `filename` and `filename*` instead of guessing, and the upload check and filename signatures use the RFC 5987 `filename*` value the Go/Python/Node.js/Java parsers prefer (CVE-2026-104269 class) |
| Client identity headers | ✅ | Client-supplied `Forwarded`, `X-Real-IP`, `X-Client-IP`, `CF-Connecting-IP`, `True-Client-IP`, and every `X-Forwarded-*` field Kunato does not write itself (including `X-Forwarded-Uri`, `X-Forwarded-Port`, `X-Forwarded-Prefix`, and `X-Forwarded-Server`) are stripped from every forwarded request, and `X-Forwarded-For` is rewritten from the resolved client address. Dotted header names are rejected first, so a PHP `$_SERVER` alias such as `X.Forwarded.For` cannot bypass the strip (CVE-2026-128023). This closes the Rails `RemoteIp` `Forwarded` preference (GHSA-2gff-2mmg-m73p) and the OAuth2 Proxy `X-Forwarded-Uri` skip-auth bypass (CVE-2026-40575) for applications reached through the proxy; `filemaker-extended-privilege-header` rejects FileMaker's internal fmphp trust header on `/fmi/xml/` (CVE-2026-86934, KEV) |
| `_method` overrides | 🔶 | Method conditions match the wire method; Rack accepts only standard overrides, so `bad-methods` cannot be bypassed. `rails-method-override-non-ascii` rejects non-ASCII, percent-expanded, and overlong override values, closing the Ruby2Shell case-conversion path (CVE-2026-132825); ordinary ASCII overrides still pass |
| Host / X-Forwarded-Host | 🔶 | When `allowed_hosts` is configured, a client-supplied `X-Forwarded-Host` is replaced with the Host header and unlisted Host / `:authority` names are rejected with `421` before rule evaluation. A request with no Host and no authority is rejected with `400`, so the upstream client never synthesizes a Host that no rule evaluated. Fresh ACME installs seed the list from `--acme-domain`; manual installs opt in |
| Attachment processing: ImageMagick / ffprobe | ✅ | `cve-2026-11-09-signatures` blocks MSL, MVG, PostScript, and `.avs` AviSynth uploads, including raw direct-upload bodies (CVE-2026-122006, GHSA-v924-7rp8-4mxh); `limits.upload_inspection` rejects a script behind an image or media claim. A valid image is masked from body matching, so only unverified or script parts reach the rules | The decoder-from-filename variant (CVE-2026-126186) is covered by `avsynth-script-filename`, which now matches the unquoted and RFC 5987 filename forms as well as the quoted one, and by the media-signature check when the part claims a media type.
| Patch-side only | ❌ | Active Storage libvips variants (CVE-2026-66066) and Rack::Static prefix exposure (CVE-2026-34785) have no stable request shape — upgrade the gems |
| Application-side | ❌ | CSRF, strong parameters/mass assignment, authorization, and `secret_key_base` exposure cannot be fixed by the WAF |

Functional Rails routes (`/rails/active_storage/*`, `/rails/action_mailbox/*`,
`/cable`) are deliberately passed through and pinned by the near-miss guards in
`allowed.txt`: ordinary uploads to the Active Storage routes stay allowed, while
the attachment payloads that select a dangerous decoder are blocked. Active
Storage signed URLs are JSON-then-base64 wrappers and do not match the Marshal
signatures.

### Django, Next.js, and Node.js coverage

| Area | Status | Evidence / notes |
| --- | --- | --- |
| Django debug exposure | ✅ | `django-debug-endpoints` BLOCKs `/__debug__/` (debug toolbar); `settings.py` and `local_settings.py` probes are 404ed through `sensitive-files` |
| Django DEBUG pages | ✅ | `response-leaks.django-debug-page` BLOCKs the technical 404/500 page that dumps settings, `SECRET_KEY`, SQL, and source; response rules are outside the black-box harness and have no request-line tests |
| Django CVE shapes | 🔶 | No stable request signatures: CVE-2026-15307 (GeoDjango GDAL file writes/SSRF, 8.8) needs a crafted raster upload, and the cache/validator advisories are below the bar or application-side |
| Python deserialization | ✅ | `python-deserialization` covers base64 pickle (`gAJ`/`gAS`/`gAR` prefixes), encoded raw `%80%0[24]`, and YAML `!!python/` tags |
| Next.js dev exposure | ✅ | `nextjs-dev-endpoints` BLOCKs `/__nextjs*` and `/_next/webpack-hmr`; `/_next/static`, `/_next/data`, and `/_next/image` stay pinned as allowed guards |
| Next.js CVE shapes | 🔶 | Middleware subrequest (CVE-2025-29927), image optimizer SSRF (CVE-2024-34351), RSC variants, and route-match cache poisoning are bundled; preview/draft-mode abuse is indistinguishable from legitimate preview traffic |
| Prototype pollution | ✅ | `prototype-pollution.pollution-paths` blocks `__proto__` and constructor-prototype paths in query, body, cookies, and headers, `bad-methods` rejects a `__proto__` HTTP method (Hono CVE-2026-150301), and `directus-deep-builtin-prototype-pollution` blocks the built-in-key JSON `deep` variant (GHSA-3422-566c-6jgv); runtime-to-RCE gadget chains stay application-side |
| npm ecosystem | 🔶 | Daily sources reduce the blind spot (Node.js releases, npm advisories); individual npm CVEs are bundled only when a stable request shape exists |
| Node.js runtime classes | ❌ | llhttp/HTTP smuggling and permission-model issues are protocol or engine concerns, not URL signatures |

### PHP, Java, frontend, and AI service coverage

| Area | Status | Evidence / notes |
| --- | --- | --- |
| Laravel debug exposure | ✅ | `laravel-debug-endpoints` BLOCKs `/telescope` and `/_debugbar`; the Horizon dashboard stays in `admin-interfaces` (LOG) |
| Composer and lockfile discovery | ✅ | `sensitive-files` 404s `composer.json` and `composer.lock` |
| PHP object injection | ✅ | `php-deserialization` blocks serialized `O:`/`C:` object values across cookies, query, and body |
| PHP session upload progress | ✅ | The session-upload-progress field is only dangerous with an object marker in the request, which `php-deserialization` matches in multipart, URL-encoded, and query forms (CVE-2026-115560, CVE-2026-126714) |
| PHP header alias ambiguity | ✅ | A request header name containing a dot is rejected with `400` before rule evaluation, so PHP's `.`-to-`_` mapping cannot alias an identity or forwarded header (CVE-2026-128023) |
| Spring Actuator | ✅ | `spring-actuator` BLOCKs the secret- and state-dumping endpoints (`env`, `heapdump`, `mappings`, `jolokia`, `shutdown`, ...); `health` and `info` stay pinned as allowed |
| Java deserialization | ✅ | `java-deserialization` covers base64 `rO0AB` and the encoded stream header `%AC%ED%00%05`; raw bytes are unmatched by design |
| Axis 1 SOAP fault class load | ✅ | `cve-2026-11-25-signatures.axis1-soap-fault-exception-class` rejects a `<detail>` whose first child is `<exceptionName>` (CVE-2026-90436, KEV); Axis 1 is EOL, so migrate to Axis2 or apply the patch |
| OFBiz CMS reflection | ✅ | `cve-2026-11-25-signatures.ofbiz-cms-reflection-payload` scopes the Groovy and FreeMarker reflection markers to `/cms/control/`, and `java-runtime-exec`/`ssti.template-gadgets` cover the payload forms (CVE-2026-82960, CVE-2026-85627) |
| XWiki REST HQL join | 🔶 | `cve-2026-11-25-signatures.xwiki-rest-hql-property-join` rejects a query that names both `BaseObject` and a property class; a deployment that serves legitimate HQL property joins must override it, and disabling HQL/XWQL REST queries remains the fix (CVE-2026-61689) |
| SeaDoc absolute destination | ✅ | `cve-2026-11-25-signatures.seadoc-absolute-destination` rejects an absolute `filename`/`path` value on the confluence-to-wiki endpoint (CVE-2026-129167) |
| AVideo automation endpoint | ✅ | `cve-2026-11-25-signatures.avideo-standalone-automation-endpoint` closes `/plugin/API/standAlone/`, whose payload is encrypted and therefore not inspectable (CVE-2026-63304, CVE-2026-63305) |
| Silverstripe i18n task writer | ✅ | `cve-2026-11-25-signatures.silverstripe-i18n-task-writer` rejects a `writer` argument on the i18n task; run the task from the CLI (CVE-2026-91115) |
| Paymenter Livewire confirmed action | ✅ | `cve-2026-11-25-signatures.livewire-execute-confirmed-action` rejects the `executeConfirmedAction` method call (CVE-2026-103026) |
| Idunno.AntiCsrf deserialization | ✅ | `cve-2026-11-25-signatures.dotnet-anticsrf-objectstateformatter-blob` rejects a multi-hundred-byte ObjectStateFormatter blob in `__CSRFTOKEN`/`__CSRFCOOKIE` while a genuine serialized GUID passes (CVE-2026-131914, KEV) |
| Spring Data SpEL arguments | ✅ | `spring-data-rest-spel-patch` now checks query and cookies as well as the body, so a repository argument carrying a SpEL type reference is blocked (CVE-2026-123886) |
| Axis2 request-body bounds | ✅ | `limits.max_body_bytes` and `limits.form` bound form, multipart, MTOM, and SOAP bodies before Axis2 reads them; Axis2 2.0.2 also ships its own per-builder limits (CVE-2026-123770) |
| ASP.NET data-source filter recursion | ✅ | `cve-2026-11-13-signatures.telerik-filter-nested-expressions` rejects a `filter` or `$filter` value carrying 16 or more group opens in the query or a form body, the Telerik `FilterParser` stack-overflow shape (CVE-2026-106154) |
| Vite / Nuxt dev exposure | ✅ | `vite-dev-endpoints` BLOCKs the Vite internals and Nuxt devtools; production assets stay open |
| AI / notebook service management | 🔶 | `ai-service-management` BLOCKs the Ollama model-management and Jupyter kernel/terminal endpoints; deployments that drive them through Kunato need an override |
| AI/LLM CVE shapes | 🔶 | Gradio (FileExplorer traversal, `proxy_url` SSRF), vLLM, and Flowise (sandbox escapes, OAuth token leaks) advisories have no stable request signatures; generic pickle, traversal, and SSRF layers apply |
| PHP and Maven ecosystems | 🔶 | Packagist, FriendsOfPHP, and the `composer`/`maven` advisories are refreshed daily; individual CVEs are bundled only with a stable request shape |

### PHP engine memory corruption (php2shell)

CVE-2026-109618 interrupts partially initialized PHP state on OOM; cleanup can
consume that state in the same request. CVE-2026-109619 retains request-owned
state across worker requests and can be triggered by non-OOM fatal errors and
initialization diagnostics too. FPM is not generally immune. The request shapes
live in `cve-2026-10-signatures`, with origin-facing form limits in `limits.form`,
optional scoped PHP controls in `php`, and disclosure heuristics in `response-leaks`.

| Area | Status | Evidence / notes |
| --- | --- | --- |
| OOM amplifier (multipart empty uploads) | 🔶 | `php2shell-nested-empty-upload` handles quoted, single-quoted, unquoted, reordered, spaced, empty-index, long-index, and padded metadata; decoded empty-upload metadata also has a canonical inspection form. The 32-part signature and default structural limits cap count, nesting, empty uploads, names, and cumulative work. These are heuristics, not a PHP allocator model |
| Multipart resource amplification | ✅ | Default `limits.form` enforces part/header count, per-part header bytes, field/filename bytes, nesting, field/empty-file count, and cumulative metadata complexity before ALLOW and forwarding. Malformed/ambiguous inputs are rejected. URL-encoded forms receive field-count/name/nesting checks too; unit and integration tests cover exact limits and benign forms |
| `post_max_size` bypass (lengthless / chunked / compressed) | 🔶 | Enabled form limits require complete actual decoded bodies on every transport, including stream mode and ALLOW; decoded oversize or incomplete forms get 413. Chunked multipart also has a bundled signature. HTTP/2/HTTP/3, gzip, and chunked integration tests pin the size/structure policy, but input limits cannot bound arbitrary application allocations and can be explicitly disabled |
| Upload-progress stale-state consumption | 🔶 | The opt-in `php` profile blocks parsed configured progress field names, even without a file, or all multipart when unused. It is scoped by actual hosts/path prefixes and not enabled globally because upload progress can be legitimate. Custom names and positive/negative scopes have regression tests |
| Worker-memory disclosure via session cookies | 🔶 | Bundled `php2shell-session-cookie-leak` blocks PHPSESSID values of 400 or more characters; `php2shell-session-cookie-control-bytes` detects short encoded-control leaks in multipart transactions. The opt-in PHP profile validates configured cookie names, decoded length and character pattern before body buffering/response ALLOW, even without response rules. Integration tests preserve Rails cookies and prevent leaking rejected headers; smaller or alternate-channel disclosures remain possible |
| RCE after the stale-state step | ❌ | The corruption happens inside the PHP process after the fatal; a WAF cannot see the heap, so patching PHP is the only complete fix |

The 2026-10-22 structural/signature regression adds 14 blocked shapes and six
benign guards. Full-corpus forwarding misses fell from 14 to 0; false blocks
remained 0, and final upstream accesses equaled all 454 allowed requests. Existing
malformed-framing probes retain protocol rejections (one intentionally stalled
framing probe times out without reaching the upstream). Response/profile paths
are integration-tested rather than claimed as request-corpus coverage.

## 10. Reconnaissance

| Attack | Status | Evidence / notes |
| --- | --- | --- |
| Vulnerability Scanner | ✅ | 20+ tools blocked by User-Agent (sqlmap, nikto, nmap, nuclei, Acunetix, ...) |
| Directory / File / Endpoint Enumeration | 🔶 | Scanner UA, `limit`, rate limits, behavioral `404`/distinct-path flags, and the continuity score (rule blocks, blocked admin paths, encoded retries); `enumeration` and `sequence` default to `BLOCK`, but a prober that never returns in a later window still passes |
| Directory Index Browsing | 🔶 | `directory-index.directory-index-html` blocks default Apache/nginx HTML autoindex pages with a 403 in the response phase; nginx JSON/XML autoindex formats and custom Apache templates are not covered, and autoindex should still be disabled upstream |
| Default Web Server Pages | 🔶 | `default-pages` blocks the stock Apache (`Apache2 Ubuntu/Debian Default Page`, `It works!`, RHEL/CentOS test page), nginx (`Welcome to nginx!`), and IIS (`IIS Windows Server`) pages at `/`, `/index.html`, `/index.nginx-debian.html`, and `/iisstart.htm` with a 403 in the response phase; localized or custom templates and other document names are not covered, and removing the default content upstream remains the primary defense |
| Backup File Discovery | ✅ | `sensitive-files.backup-and-dump-files` (`.bak/.old/.sql/.swp`, ...) and `backup-archives` (`.zip/.tar.gz/.tgz/.7z/.rar` with a backup, dump, database, or web-root stem) |
| `.git` / `.env` / Config File Discovery | ✅ | `sensitive-files.credentials-and-config` (hidden behind a 404), now including Rails `master.key`, `database.yml`, `storage.yml`, and `credentials/` keys, plus `log-files` (`/log/*.log`) and `active-storage-root` (`/storage/`). VCS metadata names with trailing dots or spaces (for example `/.git./HEAD` and `/.git%20/HEAD`) are matched too, because Windows-style origin path handling strips them before reaching the file system. `.env` now accepts the same trailing slash, whitespace, tab, or backslash forms (`/.env/`, `/.env%20`, `/.env%09`, `/.env%5C`); the local pentest lane found all four reaching the origin |
| Apache Status Pages | ✅ | `sensitive-files.apache-status-endpoints` 404s `/server-status` and `/server-info` (including subpaths); mod_status/mod_info expose workers, requests, and filesystem paths |
| phpinfo-style Information Endpoints | ✅ | `sensitive-files.phpinfo-endpoints` 404s `/phpinfo`, `/phpinfo.php`, `/php_info.php`, `/phpversion.php`, and `/.phpinfo.php`; generic `info.php`/`test.php` names are intentionally left alone to avoid breaking application files |
| Swagger/OpenAPI Endpoint Discovery | 🔶 | `api-discovery.swagger-endpoints` LOGs the conventional routes (`/swagger*`, `/swagger-resources`, `/v2|v3/api-docs`, `/api-docs`, `/openapi.json|yaml`); raise the category to BLOCK when the docs are not public. The harness pins that these paths stay forwarded (LOG is not assertable there) |
| Admin Page Discovery | 🔶 | `admin-interfaces` logs by default; `admin_access` makes declared administrative functions and its built-in WordPress/Rails/Laravel/phpMyAdmin/Adminer/Tomcat/JBoss/Solr/Actuator/Nextcloud/Ghost/TYPO3 presets behave like missing paths (`404`) in the closed state |
| Error Message Collection | 🔶 | `response-leaks` (stack traces, SQL errors, Server version) plus `response_headers.remove`; `sql-error-message` blocks legacy SQL syntax errors plus PHP 8 `mysqli_sql_exception`, `PDOException`, `SQLSTATE[...]`, MySQL `XPATH syntax error`, and Node/Sequelize/sqlite3 (`SQLITE_ERROR:`, `"code":"SQLITE_ERROR"`, `SequelizeDatabaseError`, `sequelize/lib/dialects/*/query.js`) responses, while the remaining response rules stay LOG by default |
| CMS/Framework Fingerprinting | 🔶 | Server header hiding only |

## Experimental decoy evidence

Experimental `decoys` adds local lures, bounded recognition of returned
fictional HTTP API credentials, stateless Phantom Vulnerability Mirage Oracles
(`jwt`, `sqli`, `ssti`, `idor`), and opt-in Asymmetric Defense Coupling
(`decoys.coupling`). It does not change the bundled class counts or verdicts:
ordinary occurrences remain passive unless the owner sets `on_occurrence: BLOCK`,
`on_reuse: MIRAGE` (or `LOG`/`BLOCK`) affects only the owned fake API, and
passive occurrences never trigger bans, throttling, or admin lockdowns. When
`decoys.coupling.enabled` is true, confirmed active decoy engagement (beacon,
restore-trail `hop >= 2`, qualified sink/export credential reuse, or Phantom
Mirage probes) applies origin-only soft Gravity throttling (`429`, without hard
ban escalation), records one deduplicated `SequenceKind::DecoyEngagement`
continuity dimension per `sequence.short_window` (requiring a second genuine
attack signal under default `min_dimensions: 2`), and optionally arms a bounded
auto-expiring `admin_access` lockdown on CORS-immune credential/Phantom probes.
It cannot observe AWS, database, or external Git credential use outside
Kunato's request path.

The shipped and generated configurations enable shape families, ghost
replacement of 404s, discovery documents, the fake API ladder, the restore
trail, `on_reuse: MIRAGE`, `camouflage.mode: origin`, `phantom.enabled: true`,
and `coupling.enabled: true` (Two-Tier `gravity`, `sequence` with single-window
`fast_ban`, and stateless `oracle_degradation` active; `lock_admin_access`
opt-in alongside `admin_access`); set the site's public origin before use.
`default_site` also answers a direct IP or an unknown Host with that site's
lures, while `allowed_hosts` remains authoritative. Omitting `decoys` (or
omitting `phantom` / `coupling` inside `decoys`) keeps those subsystems
disabled, so existing configurations do not acquire new routes or enforcement.
Confident families own sensitive path shapes before rule evaluation, so a
request that would have been hidden by the `sensitive-files` rules now receives
a local lure instead; the rule match is no longer recorded for that request.
These defaults do not broaden the evidence into a general attack coverage
verdict.

`tests/proxy/decoys.rs` exercises cross-source correlation, HTTP/1.1/2/3,
normal-traffic preservation, route ownership, response-header finalization,
quotas, incomplete observation, reload, family routes, ghost 404 replacement,
discovery documents, the ladder, the POST webhook, native JWTs, the cookie-free
dotenv lure with its standing JWT, `default_site`, occurrence enforcement,
Phantom Mirage Oracles, Asymmetric Defense Coupling (origin-only Gravity,
deduplicated `sequence`, isolated `admin_access` lockdown precedence, NAT
safety, and `mode: detection`), Phase 4 Semantic Steering, Phase 5 AI
Adaptivity Telemetry, Phase 6 Mirage MCP (including lure-advertised MCP
endpoints) plus Shadow Reality (including full `<site.shadow>/*` subtree
containment, `/logout`, and `/admin%09` capture), and Phase 7 multi-agent /
role-splitting defenses (Fast-Path Coupling banning Tier-2 engaged attackers
inside window 1, Two-Tier Dynamic Gravity with mutation/block penalties and
ghost-decoy exemption, stateless Oracle Degradation in `camouflage` and `shadow`
modes, with opt-in cross-worker breadcrumbs defaulting off under `camouflage.mode: origin` so degraded responses mirror observed origin security headers, verified static custom headers, `ETag` style, static wildcard CORS on secret-free blocks, and 2xx JSON collection envelopes without synthetic `X-Request-Id`/`X-Ops-*` leaks, including `on_probing: true` for probing-confirmed sources and response-phase `BLOCK` coupling into `sequence`, Gravity with bounded stealth tarpit delays, `probing`, `under_fire`, and `oracle_degradation`), SPA `200 text/html` soft-404 ghost discovery for strictly non-HTML machine discovery and OpenAPI/SQL/SSH paths (`decoys.ghost.spa_soft_404`), stealth error pages and wire `Retry-After`
obfuscation with capped `probe_extension`, origin-consistent camouflage under `camouflage.mode: origin` (validated `Host`/scheme on `default_site`/alias lures, `/var/www/html` fallback doc root, passive upstream `Server`/`X-Powered-By`/API-header/JSON-envelope fingerprinting, and realistic multi-section `phpinfo()` HTML), origin-route decoy credential
propagation via `OriginCredentialReuse`, cross-IP session cookie and `Authorization: Bearer` token tainting via
`SequenceKind::SessionTaint` with head-level cross-IP Tier-2 decoy coupling inheritance, iterative evasion-probing detection via
`protection.behavior.probing`, and distributed route-level fuzzing mitigation
via `protection.behavior.under_fire`). `lab/decoy_probe.py` with
`lab/cases/decoys.json` compares disabled/LOG/BLOCK/MIRAGE and asserts per-case
origin receipts, joins issuance/reuse by hashed token ID, and checks that raw
and percent-encoded tokens do not appear in WAF logs. This is experimental
mitigation/observation evidence, not proof of same-person attribution or
guaranteed effectiveness against every adaptive AI agent. See
[design and limits](decoy-design.md),
[Phase 1 stealth](decoy-phase1-stealth.md),
[Phase 2 Phantom Oracles](decoy-phase2-phantom.md),
[Phase 3 Asymmetric Defense Coupling](decoy-phase3-coupling.md),
[Phase 4 Semantic Steering](decoy-phase4-steering.md),
[Phase 5 AI Adaptivity Telemetry](decoy-phase5-telemetry.md),
[Phase 6 Shadow Reality & Mirage MCP](decoy-phase6-shadow-mcp.md), and
[Phase 7 Multi-Agent & Role-Splitting Defense](decoy-phase7-multi-agent-defense.md).

## 11. Bot and Automation

| Attack | Status | Evidence / notes |
| --- | --- | --- |
| Malicious Bot | 🔶 | User-Agent signatures plus behavioral `404` enumeration, iterative WAF evasion-probing (`behavior.probing`), distributed route-level under-fire fuzzing (`behavior.under_fire`), authentication-abuse, `200`-only scraping, and continuity flags; probing, under-fire, enumeration, authentication, and continuity default to `BLOCK`, scraping defaults to `LOG` and the shipped config raises it to `BLOCK`. No JS challenge |
| Scraping / Crawling Abuse | 🔶 | SEO/AI crawlers are logged; `behavior.scraping` flags a source walking distinct `200` non-static paths, and the shipped config enables it with `BLOCK`. A slow, multi-source scraper below the threshold still passes. |
| Account Creation Bots / Login Bots | 🔶 | Rate limits and bans only |
| Inventory Hoarding / Ticket Scalping | ❌ | Not covered |
| Coupon Abuse / Carding / Card Cracking | ❌ | Not covered (business logic) |
| Fake Account Creation / Content and Comment Spam | ❌ | No content rules (rate limits only) |

## 12. DoS and Resource Exhaustion

| Attack | Status | Evidence / notes |
| --- | --- | --- |
| HTTP / GET / POST Flood | ✅ | Per-IP token bucket (429), global RPS and connection budget (503), automatic ban |
| Slow HTTP / Slowloris / Slow POST | ✅ | `header_read` 10s and `body_read` 30s timeouts, a 32-connection per-IP cap, an HTTP/2 first-request deadline, and a `connection_idle` watchdog for connections with no request in flight |
| Large POST Bodies | ✅ | Bodies over `max_body_bytes` (8 MiB default) are evaluated on the inspected prefix when body rules, a GraphQL endpoint, or upload inspection need it; a matching ALLOW forwards, a matching BLOCK uses its response, and if neither decides the body is rejected with 413. Padding past the limit therefore cannot hide a signature from the rules that are evaluated, and the limit is counted from the bytes actually read (chunked and HTTP/2 / HTTP/3 included). `limits.body_inspection: stream` restores prefix-only streaming for larger uploads, and encoded bodies that cannot be fully decoded are still rejected. Rate/connection caps remain the outer bound |
| Archive Expansion (gzip / ZIP bomb) | 🔶 | `limits.upload_expansion` (enabled by default, 64 MiB per archive, 64 MiB per request, 4096 entries) decompresses uploaded gzip and ZIP parts during upload inspection and rejects an archive that expands past the budget with 413. Detection uses the gzip magic or a ZIP EOCD record, so a renamed part and a self-extracting prefix are still checked; a detected archive that cannot be parsed is rejected with 400, while a name that merely claims an archive keeps the existing content checks. ZIP deflate entries are counted by their actual output, ZIP64 offsets are adjusted for a self-extracting prefix, encrypted or unsupported-compression entries fall back to the declared size, every stored and deflated entry's CRC-32 is verified against the central directory (a mismatch is malformed, `400`), and a zero-entry EOCD with a hidden local header is rejected as malformed. Nested archives are not expanded, and under `body_inspection: stream` only the inspected prefix is checked |
| Image dimension bombs | ✅ | `limits.upload_image` (default 16384 by 16384 and 64000000 pixels; `0` disables each bound) parses declared dimensions for PNG, JPEG, GIF, WebP, AVIF, HEIC, BMP, TIFF, and ICO upload parts and rejects images over the bounds with `413` before forwarding; structurally invalid headers are ignored and normal images pass, covering Symfony Validator Image CVE-2026-151744 |
| ReDoS Payloads | ✅ (immunity) | Rust `regex` is linear-time (no backtracking) and load-time guards reject pathological patterns, so ReDoS cannot be induced; no detection needed |
| High-Cost Search Floods | 🔶 | Rate and global limits are charged by inspected body size (one token per 256 KiB); regex scanning stays linear but is not otherwise capped per byte. The body text is converted once per request and reused by every body rule instead of re-materializing lossy text per rule, decoded forms are bounded to three times the body (24 MiB ceiling), and a body of 64 KiB or more holds one of a bounded set of request-evaluation CPU permits, shedding with `503` when every worker is already scanning a body. Upload expansion is bounded per request by `limits.upload_expansion.max_total_bytes` (64 MiB) and runs on the blocking pool with a semaphore sized to the available parallelism, so a multipart request cannot multiply decompression work across parts or stall the async workers |
| WebDAV LOCK timeout loop | ✅ | CVE-2026-152877 (lighttpd): a comma-separated `Timeout` value in a `LOCK` request that does not begin with Second- loops forever in `mod_webdav_lock()`; `webdav-lock-timeout-malformed` blocks that shape while valid Second- lists (including comma-separated lists) pass; no fixed upstream release was available at review time |
| GraphQL Complexity DoS | ✅ | `limits.graphql` rejects documents over the depth or expanded-field limit and rejects any GraphQL body larger than `max_body_bytes` (`413`) instead of forwarding an uninspected remainder; fragment cycles and expansion bombs are rejected, so a single request cannot force unbounded selection processing. Rate limits remain the outer bound for request volume. GraphQL operations carried over a WebSocket tunnel are parsed from both `graphql-ws` `start` and `graphql-transport-ws` `subscribe` envelopes for depth, field count, and introspection before forwarding; an operation envelope without an extractable document closes with `1008` |
| API Resource Exhaustion | 🔶 | Rate limits and connection caps |
| Argon2 cost-parameter DoS | ✅ | `directus-argon2-high-cost-verify` rejects clearly above-default memory, iteration, or parallelism values in a caller-supplied Argon2 hash on the Directus utility and GraphQL endpoints while a normal explicit verification request passes (GHSA-vj8w-6ggc-jp53) |
| Image transform dimension DoS | ✅ | `directus-asset-transform-oversize` rejects GET/HEAD asset transform targets above the default 6000 dimension while normal sizes pass; deployments with a different configured transform limit need an override (GHSA-x6rf-prwv-q8pp) |
| Numeric / array-index amplification | ✅ | `numeric-array-index` rejects 7+ digit bracket indices (parse-nested-form-data CVE-2026-150447, Axios CVE-2026-151515); `long-numeric-literal` rejects 192+ digit tokens (Grails CVE-2026-138230 and CVE-2026-138316, stricter than the vendor's 1000-character fix and within the regex compiler limit); `long-scientific-exponent` rejects 4+ digit exponents (Grails CVE-2026-138232); normal indices, `1e6`, and short IDs pass; the same bracket-index rule covers the CXF Aegis arrayType shape (CVE-2026-130013); CSV headers with large numeric indices are matched by `symfony-csv-numeric-header` and `symfony-csv-form-numeric-header` in direct text/csv bodies, form fields, and text/csv file parts (CVE-2026-149609) |
| Multipart boundary complexity | ✅ | Request-head validation rejects malformed or oversized multipart boundaries (over 70 bytes) for every multipart media type, covering the CXF CVE-2026-126696 boundary-search cost; normal multipart/form-data and multipart/related boundaries pass |
| JSON object key amplification | ✅ | `limits.json.max_keys` (default 256 per object; `0` disables) rejects over-limit JSON objects with `400` before rules and forwarding, covering Parse Server's many-dot-notation-key write DoS (CVE-2026-151499); small JSON bodies pass |
| Deeply nested structured bodies | ✅ | The structured depth guard rejects JSON and XML past 128 levels with `400` before rules and forwarding. This stops the Node deep malformed JSON (CVE-2026-143945) and the Axios deep object (CVE-2026-151522) while depth-100 and depth-20 bodies pass; the same guard prevents parser stack exhaustion for the body types it recognizes |
| h2c upgrade body buffering | 🔶 | HTTP/1.1 requests that combine an h2c upgrade with a chunked body are rejected with `400` by Connection-header validation before forwarding (CVE-2026-147782); the h2c-upgrade-with-body rule remains available for h2c upgrade bodies that reach rule evaluation |
| CSV header index amplification | ✅ | `symfony-csv-numeric-header` and `symfony-csv-form-numeric-header` reject dotted numeric headers with 4+ digits in direct `text/csv` bodies and form/multipart form fields while normal shallow CSV headers pass (CVE-2026-149609); multipart file payloads remain masked by upload inspection |
| HTML formatting element amplification | ✅ | `symfony-htmlsanitizer-formatting-chain` rejects 64+ adjacent formatting start tags in a body while normal closed HTML passes (CVE-2026-151736) |

## 13. Evasion and WAF Bypass

| Attack | Status | Evidence / notes |
| --- | --- | --- |
| URL Encoding / Double URL Encoding | ✅ | Raw plus up to two percent-decode passes are matched for path, query, body, and cookie values (`+` stays literal in cookies); path forms are normalized at every pass, so a double-encoded separator plus `..` cannot route past a path rule or `ALLOW`; other header values are matched as received |
| Unicode Encoding | 🔶 | JSON `\u0075` is decoded, but no Unicode normalization (documented in `docs/development.md`) |
| Overlong UTF-8 | 🔶 | No normalization; specific byte patterns (e.g. `%c0%af`) are caught by raw patterns only |
| Case Variation | ✅ | Main rules use `(?i)` |
| Comment Insertion | ✅ | SQL keyword adjacency tolerates whitespace and `/*...*/`, `--`, and `#` comments (UNION/SELECT, ALL/DISTINCT, and time-based function/parenthesis); the local lab added the padded-comment regression, and `comment-terminated-string` covers a quote closed by `--`/`#` without a following keyword |
| Null Byte | ✅ | `%00` blocked |
| Payload / Parameter Fragmentation | 🔶 | Embedded-HTTP inspection and multipart flattening exist; general fragmentation is unhandled |
| Alternative Content-Type | 🔶 | Content-Type-aware decoding plus percent passes for unknown types; evasion itself is not detected. A body whose declared charset (including `utf-7`, `iso-2022`, and EBCDIC code pages), XML declaration, BOM, BOM-less wide signature, or textual-body NUL cannot be read is rejected with `415` when body inspection is active; the check runs on the decoded body and on multipart parts, so gzip and `_charset_` cannot hide it, and response bodies with response rules are replaced with `502`. Decoded JSON/form/multipart request body forms are also checked for embedded XML declarations naming UTF-7, ISO-2022, or EBCDIC and for EBCDIC XML signatures. ASCII-compatible encodings such as `shift_jis` remain accepted |
| Content-Encoding Compression | ✅ | gzip (all members), deflate, br, and zstd bodies are decompressed for inspection, stacked up to three layers; zstd frames are capped at 256 per body and a frame flood is rejected as malformed. When a body rule exists, a body that cannot be fully decoded within the limit is rejected (413 over-limit, 415 unsupported, 400 malformed) instead of being forwarded uninspected |
| Chunked Encoding Abuse | 🔶 | Rejected at the protocol layer (hyper) |
| Multipart Boundary Abuse | ✅ | every declared boundary is checked (up to four, closing the CVE-2026-26961 parser-differential class); a `boundary` declaration the parser cannot read (unterminated quote, control or non-ASCII byte, token outside RFC 2046, or more than four boundaries) is rejected with `400` before the body is read, while a legal quoted boundary containing spaces is inspected. Default `limits.form` enforces real 64-part/1 KiB name and per-part header/complexity limits and rejects malformed or ambiguous metadata instead of silently falling back: competing `filename`/`filename*` parameters and repeated part `Content-Type` `charset` parameters are malformed, so the Rack `Encoding.find` loop (CVE-2026-142592) and the Formidable filename regex (CVE-2026-142184) never see the request. The part-flood/Rack DoS signatures and expanded `php2shell-nested-empty-upload` complement this structural policy; disabling it explicitly leaves only bounded prefix/signature inspection |
| JSON/XML Structure Evasion | 🔶 | JSON escapes are decoded; no dedicated structural detection |
| Obfuscated JavaScript / SQL | ✅ | Whitespace- and comment-tolerant regexes |
| WAF Fingerprinting | 🔶 | `error_page.mode: stealth` (and default `error_page.stealth_for_engaged: true` for decoy-engaged or banned sources) removes Kunato branding and `/__kunato/error.png`, `protection.ban.obfuscate_retry_after` masks ban countdowns, and `decoys.coupling.oracle_degradation` obscures repeated `403` rule-block boundaries for confirmed attackers; fundamental block behavior still cannot be hidden entirely |
| Rule Bypass Payloads | ❌ | Cannot be guaranteed; the black-box suite is the ongoing control |
| ALLOW Rule Shadowing | ✅ | Engine-level: `ALLOW` rules are compiled into unanimous matching (every path form, every value of a repeated header/cookie, every form of each `in` target) and their `headers`/`cookies`/`response_headers`/`regex` patterns must be fully anchored as verified from the parsed regex (top-level alternation and escaped anchors are rejected). Body-targeting `ALLOW` rules additionally require a complete body, so a forged duplicate value, an appended marker, or a truncated body cannot shadow a later `BLOCK` |

## Core Priority List Summary

| Core item | Status |
| --- | --- |
| SQLi / XSS / Command Injection | ✅ |
| Path Traversal / LFI / RFI | ✅ |
| SSRF | ✅ |
| XXE / RCE payloads | ✅ |
| Malicious file upload | 🔶 (script, binary, and server-config filename rules with trailing-dot/NTFS suffix handling, MSL/MVG/PostScript/AviSynth coder scripts, plus declared-type/content and archive CRC checks) |
| HTTP Protocol Abuse | 🔶 (mostly protocol-layer strictness) |
| Credential Stuffing / Brute Force | 🔶 (bundled login throttle, per-IP rate limits, bans, per-source auth-failure flags, a global auth block shipped in BLOCK mode, continuity across retries, and offline hourly analysis of bounded per-source failures) |
| Bot | 🔶 (User-Agent signatures plus behavioral probing, auth-failure, 200-only scraping, and continuity flags; no JS challenge) |
| API Abuse | 🔶 (GraphQL depth/complexity is capped and introspection is blocked by default; API-docs discovery is logged; schema and business logic uncovered) |
| Known CVE Exploits | ✅ (daily virtual patching) |
| HTTP Flood | ✅ |

## Local security lab evidence

The ffuf sandbox suite checks the discovery verdicts on DVWA: `/.git/config`,
`/.env`, `/.svn/entries`, `/.htaccess`, `/.DS_Store`, `/backup.sql`,
`/config.php.bak`, `/phpinfo.php`, and `/wp-config.php` are blocked without
origin receipts, `/admin` is logged by `bare-admin-path`, `/wp-admin/` is
logged, and 18 legitimate paths retain their status and body length. The
2026-10-24 run confirmed the remaining verdicts; the `/admin` case changed on
2026-10-25 when `etherpad-admin-bypass` became opt-in. The behavior phase
enables
`protection.behavior.enumeration` with `BLOCK`; the enumeration source is banned
(403/429) and the separate normal client stays at 200.

The authenticated ZAP baseline logs in, spiders 193 control and 215 protected
authenticated URLs, and runs the passive scan through the WAF while the normal
client stays healthy. ZAP active scanning is deferred: a scoped plan still
exited at activeScan start with ZAP 2.17.0 (code 2, empty report), and the
pinned image is the latest published stable digest. Active injection controls
therefore remain the sqlmap UNION dump, the Nuclei CVE-2021-41773 canary, and
goTestWAF.

The 2026-10-24 mutation sandbox suite ran 15 reviewed attacks and 10 benign
near-misses: all 15 attacks were blocked with no origin receipt and all 10
benign cases reached the origin unchanged. The transforms covered keyword
case, block comments, newlines, JSON and form bodies, parameter pollution,
alternative XSS tags, dot padding, shell separators, command substitution, and
header values. The pinned OWASP CRS 4.3.0 comparison agreed on all 25 decisions
(`agree-block` 15, `agree-allow` 10); it is an observation, not a gate.

The 2026-10-24 benign and availability suites add five benign workflows and eight
availability checks. The benign cases (JSON API, multipart PDF upload,
percent-encoded Japanese query, 16 KiB body, chunked response) all forwarded
unchanged. The availability cases held a partial body to `408`, survived a
slow read, enforced the per-source connection cap with `503` while the normal
client stayed `200`, and timed out a slow origin with `504`; RSS, restarts, and
the upstream-timeout metric stayed within bounds. The ban suite then triggered a
`429` ban from one source, observed a `200` recovery after the two-second ban,
kept the independent normal client at `200`, and recorded the ban counter. The
WebSocket suite proved PING/PONG, a fragmented text echo, and a close handshake
through the tunnel, blocked a client XSS payload with `1008`, and blocked an
origin-pushed private-key message with `1008` while a benign push was delivered.
The 2026-10-27 common and recent surface suites add 65 reviewed request cases
with direct controls. `common` ran 44 cases: 27 attacks were blocked with no
origin receipt, 13 benign cases were forwarded unchanged, and 4 discovery cases
were observed reaching the origin. It covers SSTI (Jinja/Twig, Freemarker,
Velocity), NoSQL, LDAP, XPath, PHP/Java/Python/Ruby deserialization, CRLF, SSRF
(metadata, loopback, decimal, protocol-relative), XXE, JWT `alg:none` / `kid`
traversal / `jku` / missing signature, HPP and duplicate JSON keys, and benign
API traffic. `recent` ran 21 cases: 13 attacks were blocked, 7 benign cases
passed, and 1 discovery case was observed. It covers React2Shell, the Next.js middleware subrequest and RSC
route variants, PHP2Shell nested empty uploads, the Rack multipart escape flood,
GitLab repository file read, Jenkins script console, TeamCity agent protocol,
MCP tool arguments reaching `file://` or `/etc/passwd`, AI crawler and API-client
user agents, and benign MCP initialization / empty upload traffic.

The observed cases are discovery results, not defense claims: JWT algorithm
confusion (under the default disabled policy), OAuth `redirect_uri`, BOLA,
GraphQL introspection (with the lab baseline policy), and
`X-Forwarded-Host` cache poisoning reached the origin. HPP, duplicate JSON keys,
mass assignment, cache deception, prompt injection, and registry catalog
exposure are now blocked by the bundled rules or default engine policies. The MCP
file and system-file cases were stopped by the existing
`remote-file-inclusion` and `path-traversal` rules, not by an MCP-specific
signature, and the suite does not
prove exploit execution or prevention.

The response suite exercised the response phase against the recording origin:
the private-key, SQL-error, Django-debug, long-PHPSESSID, login-enumeration, and
directory-index rules blocked with `response blocked` events (6 prevented), the
stack trace and server-version rules logged and forwarded (2 observed), and
benign 404/500/HTML bodies passed unchanged (3 passed). The GraphQL suite
rejected a 25-level selection, a 1001-alias document, a fragment cycle, a deep
GET query, an `application/graphql` alias flood, and introspection locally with
`400`/`403` and no origin receipt (6 prevented); a normal query passed, while
shallow GET and `application/graphql` probes reached the origin (2 observed).
The SSRF/XXE canary suite proved a direct control can reach the loopback sink,
read a `file://` canary, and expand an external entity, while the protected requests
were blocked by `ssrf.internal-addresses`, `ssrf.file-scheme`,
`ssrf.single-label-host`, and `xxe.doctype-and-entity` (4 prevented, 2 benign
passed). The JWT policy suite allowed a valid RS256 token and an opaque token
and rejected HS256, expired, wrong-issuer, wrong-audience, and missing-exp
tokens (5 prevented, 2 benign passed). The request-hardening suite blocked
`vuln.corp`, generic HPP, duplicate JSON, `.avif` cache deception, and an
external OAuth `redirect_uri` (5 prevented, 3 benign passed). The
credential-stuffing sequence sent 12 logins from one source; `login-throttle`
allowed 10 and blocked 2 with `rate_limited` events. The global-auth suite then
counted six failures from two front sources and blocked the next auth request
from a fresh source with `429` (2 passed, 1 prevented). The scraping suite
walked 20 distinct `200` paths from one source; `behavior.scraping` allowed 8
and blocked 12 (8 allowed, 12 blocked). The h2 suite also passed a bounded server-reset
pressure variant after Rapid Reset, CONTINUATION, and HPACK; it is a regression
for server-generated reset handling, not an exact MadeYouReset reproduction.
The full `all` run `20261027T082621-78e11d12` passed all 30 suites, including
the hardening, scraping, response, GraphQL, JWT, SSRF/XXE, credential-stuffing,
and global-auth additions together with the existing tool, protocol, and
availability controls.

The Rust proxy tests add HTTP/2 Rapid Reset,
CONTINUATION-flood, oversized HPACK, a malformed raw HTTP/3 request stream, hot
reload under load, and rules update plus reload under load; normal HTTP/2 and
HTTP/3 requests still succeed afterward.

## Notable Gaps

JWT signature forgery and arbitrary re-signing (algorithm and claim policy cannot
prove the signature), open redirect via parameters not in the configured
redirect list, HPP and duplicate JSON keys outside the configured allowlist,
cache deception outside the configured suffix/cookie heuristic, deep upload
content (content outside the inspected prefix, archive contents and nested
archives, executable or markup bytes beyond the leading position), slow or
multi-source
scraping below the opt-in thresholds, distributed authentication abuse beyond
the opt-in global window, prompt injection that avoids the bundled phrases, and
the business-logic family (IDOR/BOLA, parameter tampering; mass assignment now
has a partial rule). CSRF, IDOR, authorization gaps, and session design cannot
be fixed by a WAF at all; Kunato can only assist through custom response-phase
rules. Closing a gap usually means either a YAML rule (most request-shape gaps)
or an engine feature (behavioral and stateful checks).

PHP2Shell (CVE-2026-109618 / CVE-2026-109619) stays Partial: form resource
guards and expanded signatures reduce multipart OOM pressure, the opt-in PHP
profile can disable unused upload progress, and response checks catch some
session-cookie disclosures. Application-dependent allocations, other lifecycle
consumers, alternate disclosure channels, and shared OPcache/heap state remain
below the WAF. Patching PHP is the only complete fix.

Rails Active Storage image analysis (CVE-2026-122006, GHSA-v924-7rp8-4mxh) stays
Partial: the upload check and `cve-2026-11-09-signatures` stop the MSL, MVG,
PostScript, and `.avs` decoders and a script behind an image claim, but a later
ImageMagick coder that reaches another file-reading or delegate construct, or
bytes beyond the inspected part under `body_inspection: stream`, still depend on
the patched gem and an ImageMagick policy that denies the dangerous coders. The
Rails `RemoteIp` `Forwarded` preference (GHSA-2gff-2mmg-m73p) is not a gap: the
proxy strips the forged identity headers before forwarding, and the PHP
`$_SERVER` dot-form header alias (CVE-2026-128023) is not a gap either: a
request header name containing a dot is rejected with `400` before rule
evaluation. The decoder-from-filename variant (CVE-2026-126186) joins the same
Active Storage family the upload check and the widened `avsynth-script-filename`
signature cover.

CVE-2018-9845 (Etherpad admin bypass) has no request-level signature: the
attack is a plain `GET` of the admin page, and the Nuclei template confirms
Etherpad from the response body. The bundled `etherpad-admin-bypass` rule is
therefore opt-in (`enabled: false`); `/admin` is logged by `bare-admin-path`
instead. Patch Etherpad to 1.6.4 or later.

Behavioral detection covers `404` probing, per-source authentication failure
bursts, and a global authentication window with an opt-in `BLOCK` action. The
default remains `LOG`; a class becomes `Covered` only when the bundled default
stops the attack, not merely because a signal exists. See
[the behavioral detection notes](behavioral-detection.md).

Trusted-proxy identity resolution now keeps clients behind a CDN/load balancer
separate when `client_ip` is configured. All request protection, source rules,
and upstream canonical XFF use the same resolved IP; connection caps remain
transport-based. Unit and proxy tests cover spoofed prefixes, untrusted peers,
bounded/malformed chains, shared HTTP/2 connections, HTTP/3, WebSocket, and
authentication outcome counts. This closes a deployment limitation without
changing category verdicts or the bundled rule count; behavioral actions
still default to LOG. The snapshot date is 2026-12-16.
