//! `kunato upgrade`: rerun the official installer for a release.
//!
//! The installer remains the single source of truth for upgrading a server:
//! it replaces the binary and the systemd unit, keeps the configuration, and
//! restarts the service. This command downloads the installer published with
//! the target release (an immutable asset, the same file the documented
//! `curl ... | sudo sh` path runs) and pipes it to `sh`, exactly like that
//! manual command. The installer reads its prompts from `/dev/tty`, never
//! from stdin, and `--yes` keeps it noninteractive.

use std::io::Write as _;
use std::process::{Command, Stdio};

use crate::cli::UpgradeArgs;
use crate::error::Error;
use crate::rules_update;

/// Release downloads live under this prefix; the installer asset is published
/// by the release workflow next to the binaries.
const RELEASE_BASE: &str = "https://github.com/hiroeorz/kunato/releases";
/// The installer script is a few kilobytes; the bound keeps a hostile or
/// broken response from being read into memory.
const MAX_INSTALLER_BYTES: usize = 256 * 1024;
/// Detached minisign signature published next to the installer.
const MAX_SIGNATURE_BYTES: usize = 8 * 1024;

pub async fn run(args: UpgradeArgs) -> Result<(), Error> {
    let tag = args.version.as_deref().map(normalize_tag).transpose()?;
    if let Some(tag) = &tag {
        ensure_not_downgrade(tag, args.allow_downgrade)?;
    }
    let url = installer_url(tag.as_deref())?;

    if args.dry_run {
        println!("would download {url}");
        println!(
            "would run: sh -s --{} --yes",
            tag.as_deref()
                .map(|tag| {
                    let mut options = format!(" --version {tag}");
                    if args.allow_downgrade {
                        options.push_str(" --allow-downgrade");
                    }
                    options
                })
                .unwrap_or_default()
        );
        return Ok(());
    }

    if let Some(uid) = effective_uid()
        && uid != 0
    {
        return Err(Error::Message(
            "kunato upgrade must run as root (try: sudo kunato upgrade)".to_owned(),
        ));
    }

    let checksums_url = checksums_url(tag.as_deref())?;
    let checksums = rules_update::fetch_release_asset(&checksums_url, MAX_INSTALLER_BYTES).await?;
    let resolved_tag = resolve_target_tag(tag.as_deref(), &checksums, args.allow_downgrade)?;
    verify_release_asset(
        &checksums_url,
        &checksums,
        &resolved_tag,
        "SHA256SUMS",
        "SHA256SUMS",
        args.allow_downgrade,
    )
    .await?;

    let pinned_installer_url = installer_url(Some(&resolved_tag))?;
    let installer =
        rules_update::fetch_release_asset(&pinned_installer_url, MAX_INSTALLER_BYTES).await?;
    verify_release_asset(
        &pinned_installer_url,
        &installer,
        &resolved_tag,
        "install.sh",
        "installer",
        args.allow_downgrade,
    )
    .await?;
    if !installer.starts_with(b"#!/bin/sh") {
        return Err(Error::Message(
            "the downloaded installer does not look like a shell script".to_owned(),
        ));
    }
    if !installer_consumes_verified_checksums(&installer) {
        // Installers before v0.16.1 ignore KUNATO_VERIFIED_SHA256SUMS and
        // re-download checksums from the same origin, so replaying one would
        // bypass the checksum handoff this process just verified.
        return Err(Error::Message(
            "the downloaded installer predates the verified-checksum handoff; refusing to run a historical installer"
                .to_owned(),
        ));
    }
    let verified_checksums = write_verified_checksums(&checksums)?;
    let _cleanup = TempFileGuard(&verified_checksums);
    println!("running the installer from {pinned_installer_url}");

    let mut command = installer_command(Some(&resolved_tag), args.allow_downgrade);
    command.env("KUNATO_VERIFIED_SHA256SUMS", &verified_checksums);
    command.env("KUNATO_CURRENT_VERSION", env!("CARGO_PKG_VERSION"));
    command.stdin(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|err| Error::Message(format!("failed to run the installer: {err}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        // The installer can exit before it reads the whole script (a failed
        // precondition, for example); the exit status below is authoritative,
        // so a broken pipe here is ignored.
        let _ = stdin.write_all(&installer);
    }
    let status = child
        .wait()
        .map_err(|err| Error::Message(format!("failed to wait for the installer: {err}")))?;
    if !status.success() {
        return Err(Error::Message(format!(
            "the installer exited with {status}"
        )));
    }
    Ok(())
}

async fn verify_release_asset(
    url: &str,
    asset: &[u8],
    expected_tag: &str,
    expected_file: &str,
    label: &str,
    allow_downgrade: bool,
) -> Result<(), Error> {
    if crate::trust::RELEASE_KEYS.is_empty() {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            tracing::warn!(
                "no release signing key is embedded in this build; release assets are not verified"
            );
        });
        return Ok(());
    }
    let signature_url = format!("{url}.minisig");
    let signature = rules_update::fetch_release_asset(&signature_url, MAX_SIGNATURE_BYTES).await?;
    let signature = std::str::from_utf8(&signature)
        .map_err(|_| Error::Message(format!("{label} signature is not valid UTF-8")))?;
    verify_release_signature(
        crate::trust::RELEASE_KEYS,
        asset,
        signature,
        expected_tag,
        expected_file,
        label,
        allow_downgrade,
    )
}

/// Verify a detached minisign release signature and enforce tag, role, and
/// timestamp binding in its signed trusted comment.
///
/// Unless `allow_downgrade` is set (for an explicit historical rollback), the
/// trusted comment must carry `release:<expected_tag>`, `file:<expected_file>`,
/// and a valid signed timestamp so a historical signed asset from an earlier
/// release cannot be replayed onto a default or newer upgrade.
fn verify_release_signature(
    keys: &[&str],
    asset: &[u8],
    signature_text: &str,
    expected_tag: &str,
    expected_file: &str,
    label: &str,
    allow_downgrade: bool,
) -> Result<(), Error> {
    if keys.is_empty() {
        return Ok(());
    }
    let parsed = crate::signing::parse_signature(signature_text)?;
    match crate::trust::verify(keys, asset, signature_text)? {
        crate::trust::Verification::Verified => {}
        crate::trust::Verification::NoTrustedKeys => return Ok(()),
    }
    let comment = parsed.trusted_comment().ok_or_else(|| {
        Error::Message(format!(
            "{label} signature has no signed trusted comment; refusing an unbound release asset"
        ))
    })?;
    if parsed.timestamp().is_none() {
        return Err(Error::Message(format!(
            "{label} signature has no signed timestamp; refusing an unbound release asset"
        )));
    }
    let mut release_tag = None;
    let mut file_role = None;
    for token in comment.split_whitespace() {
        if let Some(tag) = token.strip_prefix("release:") {
            if release_tag.replace(tag).is_some() {
                return Err(Error::Message(format!(
                    "{label} signature carries duplicate release tags in its trusted comment"
                )));
            }
        } else if let Some(file) = token.strip_prefix("file:")
            && file_role.replace(file).is_some()
        {
            return Err(Error::Message(format!(
                "{label} signature carries duplicate file roles in its trusted comment"
            )));
        }
    }
    match (release_tag, file_role) {
        (Some(signed_tag), Some(signed_file)) => {
            let signed_tag = normalize_tag(signed_tag)?;
            let expected_tag = normalize_tag(expected_tag)?;
            if signed_tag != expected_tag {
                return Err(Error::Message(format!(
                    "{label} signature is bound to release `{signed_tag}`, not `{expected_tag}`"
                )));
            }
            if signed_file != expected_file {
                return Err(Error::Message(format!(
                    "{label} signature is bound to `{signed_file}`, not `{expected_file}`"
                )));
            }
            Ok(())
        }
        (None, None) if allow_downgrade => {
            // Historical releases signed before structured release comments
            // wrote `<basename> <UTC timestamp>`. Accept that legacy shape
            // only when the operator explicitly requested `--allow-downgrade`
            // and the leading token matches the expected artifact name.
            let first = comment.split_whitespace().next().unwrap_or_default();
            if first != expected_file {
                return Err(Error::Message(format!(
                    "{label} legacy signature comment names `{first}`, not `{expected_file}`"
                )));
            }
            Ok(())
        }
        _ => Err(Error::Message(format!(
            "{label} signature is missing release/file binding (`release:{expected_tag} file:{expected_file}`); refusing to run an unbound or historical asset"
        ))),
    }
}

/// Extract the single release tag declared by `SHA256SUMS`, verify it matches
/// any explicitly requested `--version`, and enforce the downgrade guard for
/// both explicit and default (`latest`) upgrades.
fn resolve_target_tag(
    requested_tag: Option<&str>,
    checksums: &[u8],
    allow_downgrade: bool,
) -> Result<String, Error> {
    let manifest_tag = parse_checksums_tag(checksums)?;
    if let Some(requested) = requested_tag {
        let requested = normalize_tag(requested)?;
        if manifest_tag != requested {
            return Err(Error::Message(format!(
                "SHA256SUMS describes release `{manifest_tag}`, not requested `{requested}`"
            )));
        }
    }
    ensure_not_downgrade(&manifest_tag, allow_downgrade)?;
    Ok(manifest_tag)
}

/// Parse the release tag shared by every entry in `SHA256SUMS`.
///
/// Release assets follow `kunato-<tag>-<target>.tar.gz`, where `<target>` is a
/// known Linux target triple (for example `x86_64-unknown-linux-musl`).
fn parse_checksums_tag(checksums: &[u8]) -> Result<String, Error> {
    let text = std::str::from_utf8(checksums)
        .map_err(|_| Error::Message("SHA256SUMS is not valid UTF-8".to_owned()))?;
    let mut resolved: Option<String> = None;
    let mut seen = std::collections::BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(digest) = parts.next() else {
            continue;
        };
        let Some(filename) = parts.next() else {
            return Err(Error::Message(format!(
                "malformed SHA256SUMS line: `{trimmed}`"
            )));
        };
        if parts.next().is_some()
            || digest.len() != 64
            || !digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::Message(format!(
                "malformed SHA256SUMS entry: `{trimmed}`"
            )));
        }
        if !seen.insert(filename.to_owned()) {
            return Err(Error::Message(format!(
                "duplicate SHA256SUMS asset `{filename}`"
            )));
        }
        let stem = filename
            .strip_prefix("kunato-")
            .and_then(|rest| rest.strip_suffix(".tar.gz"))
            .ok_or_else(|| {
                Error::Message(format!("unexpected SHA256SUMS asset name `{filename}`"))
            })?;
        let tag_raw = extract_tag_from_asset_stem(stem).ok_or_else(|| {
            Error::Message(format!(
                "cannot extract release tag from SHA256SUMS asset `{filename}`"
            ))
        })?;
        let tag = normalize_tag(tag_raw)?;
        match &resolved {
            Some(existing) if existing != &tag => {
                return Err(Error::Message(format!(
                    "SHA256SUMS mixes multiple release tags (`{existing}` and `{tag}`)"
                )));
            }
            Some(_) => {}
            None => resolved = Some(tag),
        }
    }
    resolved.ok_or_else(|| Error::Message("SHA256SUMS contains no release entries".to_owned()))
}

fn extract_tag_from_asset_stem(stem: &str) -> Option<&str> {
    // Strip the trailing `<arch>-<vendor>-<os>(-<env>)?` target triple.
    for arch in ["-x86_64-", "-aarch64-", "-armv7-", "-riscv64-"] {
        if let Some(pos) = stem.rfind(arch) {
            let tag = &stem[..pos];
            if tag.starts_with('v') && tag.len() > 1 {
                return Some(tag);
            }
        }
    }
    None
}

/// Whether the installer can consume the checksums this process verified.
/// Older releases re-download `SHA256SUMS` themselves, so executing one would
/// discard the handoff that binds the tarball to the parent-verified asset.
fn installer_consumes_verified_checksums(installer: &[u8]) -> bool {
    const MARKER: &[u8] = b"KUNATO_VERIFIED_SHA256SUMS";
    installer
        .windows(MARKER.len())
        .any(|window| window == MARKER)
}

struct TempFileGuard<'a>(&'a std::path::Path);

impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

fn write_verified_checksums(bytes: &[u8]) -> Result<std::path::PathBuf, Error> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use std::os::unix::fs::OpenOptionsExt;

    let mut random = [0u8; 8];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| Error::Message("failed to generate temporary file name".to_owned()))?;
    let mut suffix = String::with_capacity(16);
    for byte in random {
        suffix.push_str(&format!("{byte:02x}"));
    }
    let path = std::env::temp_dir().join(format!(
        ".kunato-sha256sums.{}.{suffix}",
        std::process::id()
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(path)
}

/// Reject an explicit release tag older than the running binary unless the
/// operator asked for a downgrade. A replayed release asset is otherwise a
/// silent rollback to a version with known vulnerabilities.
fn ensure_not_downgrade(tag: &str, allow_downgrade: bool) -> Result<(), Error> {
    if allow_downgrade {
        return Ok(());
    }
    let current = env!("CARGO_PKG_VERSION");
    if version_less(parse_version(tag), parse_version(current)) {
        return Err(Error::Message(format!(
            "refusing to downgrade from {current} to {tag}; pass --allow-downgrade to override"
        )));
    }
    Ok(())
}

fn parse_version(tag: &str) -> (Vec<u64>, bool) {
    let tag = tag.trim().trim_start_matches('v');
    let (core, prerelease) = match tag.split_once(['-', '+']) {
        Some((core, rest)) => (core, !rest.is_empty() && tag.contains('-')),
        None => (tag, false),
    };
    let mut parts: Vec<u64> = core
        .split('.')
        .map(|part| part.parse().unwrap_or(0))
        .collect();
    parts.resize(3, 0);
    (parts, prerelease)
}

fn version_less(a: (Vec<u64>, bool), b: (Vec<u64>, bool)) -> bool {
    if a.0 != b.0 {
        return a.0 < b.0;
    }
    a.1 && !b.1
}

/// Build the shell invocation for the downloaded installer. The environment is
/// cleared: `kunato upgrade` runs as root, so a variable inherited from the
/// caller (`KUNATO_BASE_URL`, `PATH` with a planted `curl`) must not steer the
/// install. `PATH` is pinned to the standard system directories so the script
/// finds `curl`, `tar`, and `sha256sum` without trusting the caller's `PATH`.
fn installer_command(tag: Option<&str>, allow_downgrade: bool) -> Command {
    const FALLBACK_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

    let mut command = Command::new("/bin/sh");
    command.arg("-s").arg("--");
    if let Some(tag) = tag {
        command.arg("--version").arg(tag);
    }
    if allow_downgrade {
        command.arg("--allow-downgrade");
    }
    command.arg("--yes");
    command.env_clear();
    command.env("PATH", FALLBACK_PATH);
    command
}

/// Validate and normalize a release tag: `0.4.0` and `v0.4.0` name the same
/// tag. The result is passed to the installer as an argument and embedded in
/// a URL, so only a conservative character set is accepted and a leading `-`
/// is rejected.
pub fn normalize_tag(tag: &str) -> Result<String, Error> {
    let tag = tag.trim();
    let bare = tag.strip_prefix('v').unwrap_or(tag);
    let valid = !bare.is_empty()
        && bare.len() <= 64
        && !bare.starts_with('-')
        && bare
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if !valid {
        return Err(Error::Message(format!("invalid release tag `{tag}`")));
    }
    Ok(format!("v{bare}"))
}

/// URL of the installer asset for a pinned tag, or for the latest release.
pub fn installer_url(tag: Option<&str>) -> Result<String, Error> {
    release_asset_url(tag, "install.sh")
}

/// URL of the `SHA256SUMS` asset for a pinned tag, or for the latest release.
pub fn checksums_url(tag: Option<&str>) -> Result<String, Error> {
    release_asset_url(tag, "SHA256SUMS")
}

fn release_asset_url(tag: Option<&str>, asset: &str) -> Result<String, Error> {
    Ok(match tag {
        Some(tag) => {
            format!("{RELEASE_BASE}/download/{}/{asset}", normalize_tag(tag)?)
        }
        None => format!("{RELEASE_BASE}/latest/download/{asset}"),
    })
}

/// Effective user id from `/proc/self/status`. `None` when the file cannot be
/// read (not Linux); the installer repeats the check itself, so skipping it
/// is safe.
fn effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_effective_uid(&status)
}

fn parse_effective_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|uids| uids.split_whitespace().nth(1))
        .and_then(|euid| euid.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_plain_and_prefixed_tags() {
        assert_eq!(normalize_tag("0.4.0").unwrap(), "v0.4.0");
        assert_eq!(normalize_tag("v0.4.0").unwrap(), "v0.4.0");
        assert_eq!(normalize_tag(" v0.4.0-rc.1 ").unwrap(), "v0.4.0-rc.1");
    }

    #[test]
    fn rejects_tags_that_could_confuse_the_installer_or_url() {
        for tag in [
            "",
            "v",
            "-e",
            "--evil",
            "v1.0.0 extra",
            "v1.0.0/x",
            "ü1.0.0",
        ] {
            assert!(normalize_tag(tag).is_err(), "expected `{tag}` to fail");
        }
        let long = format!("v{}", "1".repeat(80));
        assert!(normalize_tag(&long).is_err());
    }

    #[test]
    fn builds_installer_urls() {
        assert_eq!(
            installer_url(None).unwrap(),
            "https://github.com/hiroeorz/kunato/releases/latest/download/install.sh"
        );
        assert_eq!(
            installer_url(Some("0.4.0")).unwrap(),
            "https://github.com/hiroeorz/kunato/releases/download/v0.4.0/install.sh"
        );
        assert_eq!(
            installer_url(Some("v0.4.0")).unwrap(),
            "https://github.com/hiroeorz/kunato/releases/download/v0.4.0/install.sh"
        );
    }

    #[test]
    fn the_installer_runs_with_a_cleared_environment() {
        let command = installer_command(Some("v0.4.0"), false);
        let environment: Vec<_> = command.get_envs().collect();
        assert_eq!(
            environment.len(),
            1,
            "only PATH may be inherited: {environment:?}"
        );
        assert_eq!(environment[0].0, "PATH");
        let arguments: Vec<_> = command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(arguments, ["-s", "--", "--version", "v0.4.0", "--yes"]);
    }

    #[test]
    fn an_explicit_older_release_is_refused_without_opt_in() {
        let error = ensure_not_downgrade("v0.0.1", false).expect_err("must refuse");
        assert!(error.to_string().contains("downgrade"), "{error}");
        assert!(ensure_not_downgrade("v0.0.1", true).is_ok());
        assert!(ensure_not_downgrade(env!("CARGO_PKG_VERSION"), false).is_ok());
    }

    #[test]
    fn version_comparison_orders_prereleases_before_releases() {
        assert!(version_less(
            parse_version("v0.16.2-rc.1"),
            parse_version("v0.16.2")
        ));
        assert!(!version_less(
            parse_version("v0.16.2"),
            parse_version("v0.16.2-rc.1")
        ));
        assert!(version_less(
            parse_version("v0.9.9"),
            parse_version("v0.10.0")
        ));
    }

    #[test]
    fn a_historical_installer_without_the_checksum_handoff_is_refused() {
        assert!(installer_consumes_verified_checksums(include_bytes!(
            "../scripts/install.sh"
        )));
        assert!(!installer_consumes_verified_checksums(
            b"#!/bin/sh\ncurl -o SHA256SUMS \"$BASE_URL/$VERSION/SHA256SUMS\"\n"
        ));
    }

    #[test]
    fn parses_the_effective_uid() {
        assert_eq!(
            parse_effective_uid("Name:\tkunato\nUid:\t1000\t0\t1000\t1000\n"),
            Some(0)
        );
        assert_eq!(
            parse_effective_uid("Uid:\t1000\t1000\t1000\t1000\n"),
            Some(1000)
        );
        assert_eq!(parse_effective_uid("Name:\tkunato\n"), None);
    }

    #[test]
    fn checksums_tag_resolution_rejects_downgrades_even_on_default_latest_upgrade() {
        let digest_a = "a".repeat(64);
        let digest_b = "b".repeat(64);
        let older_manifest = format!(
            "{digest_a}  kunato-v0.0.1-x86_64-unknown-linux-musl.tar.gz\n\
             {digest_b}  kunato-v0.0.1-aarch64-unknown-linux-musl.tar.gz\n"
        );
        // Default upgrade (requested_tag = None) must refuse a replayed older manifest.
        let err = resolve_target_tag(None, older_manifest.as_bytes(), false)
            .expect_err("default latest upgrade must refuse downgrade");
        assert!(err.to_string().contains("downgrade"), "{err}");
        assert_eq!(
            resolve_target_tag(None, older_manifest.as_bytes(), true).unwrap(),
            "v0.0.1"
        );

        // Current or newer prerelease tag resolves cleanly; mismatched tag fails.
        let newer_manifest = format!(
            "{digest_a}  kunato-v99.0.0-rc.1-x86_64-unknown-linux-musl.tar.gz\n\
             {digest_b}  kunato-v99.0.0-rc.1-aarch64-unknown-linux-musl.tar.gz\n"
        );
        assert_eq!(
            resolve_target_tag(None, newer_manifest.as_bytes(), false).unwrap(),
            "v99.0.0-rc.1"
        );
        assert!(resolve_target_tag(Some("v99.0.0"), newer_manifest.as_bytes(), false).is_err());

        // Mixed tags inside one SHA256SUMS manifest are rejected.
        let mixed = format!(
            "{digest_a}  kunato-v99.0.0-x86_64-unknown-linux-musl.tar.gz\n\
             {digest_b}  kunato-v98.0.0-aarch64-unknown-linux-musl.tar.gz\n"
        );
        assert!(parse_checksums_tag(mixed.as_bytes()).is_err());
    }

    #[test]
    fn release_signature_requires_matching_tag_role_and_timestamp() {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        fn b64(bytes: &[u8]) -> String {
            let mut out = String::new();
            for chunk in bytes.chunks(3) {
                let mut buf = [0u8; 3];
                buf[..chunk.len()].copy_from_slice(chunk);
                let v = (u32::from(buf[0]) << 16) | (u32::from(buf[1]) << 8) | u32::from(buf[2]);
                for i in 0..4 {
                    if i <= chunk.len() {
                        out.push(ALPHABET[((v >> (18 - i * 6)) & 0x3f) as usize] as char);
                    } else {
                        out.push('=');
                    }
                }
            }
            out
        }

        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let key_id = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut pub_payload = Vec::new();
        pub_payload.extend_from_slice(b"Ed");
        pub_payload.extend_from_slice(&key_id);
        pub_payload.extend_from_slice(pair.public_key().as_ref());
        let pub_key = format!("untrusted comment: test key\n{}\n", b64(&pub_payload));

        let sign = |msg: &[u8], comment: Option<&str>| -> String {
            let sig = pair.sign(msg);
            let mut payload = Vec::new();
            payload.extend_from_slice(b"Ed");
            payload.extend_from_slice(&key_id);
            payload.extend_from_slice(sig.as_ref());
            if let Some(comment) = comment {
                let mut global_msg = Vec::new();
                global_msg.extend_from_slice(sig.as_ref());
                global_msg.extend_from_slice(comment.as_bytes());
                let global = pair.sign(&global_msg);
                format!(
                    "untrusted comment: sig\n{}\ntrusted comment: {comment}\n{}\n",
                    b64(&payload),
                    b64(global.as_ref())
                )
            } else {
                format!("untrusted comment: sig\n{}\n", b64(&payload))
            }
        };

        let asset = b"#!/bin/sh\necho ok\n";
        let keys = [pub_key.as_str()];

        // Bound tag + role + timestamp passes.
        let valid = sign(
            asset,
            Some("release:v0.36.0 file:install.sh 2026-12-27T00:00:00Z"),
        );
        verify_release_signature(
            &keys,
            asset,
            &valid,
            "v0.36.0",
            "install.sh",
            "installer",
            false,
        )
        .expect("valid bound signature");

        // Replaying another release's signature fails.
        let wrong_tag = sign(
            asset,
            Some("release:v0.35.0 file:install.sh 2026-12-27T00:00:00Z"),
        );
        assert!(
            verify_release_signature(
                &keys,
                asset,
                &wrong_tag,
                "v0.36.0",
                "install.sh",
                "installer",
                false
            )
            .is_err()
        );

        // Swapping SHA256SUMS signature onto install.sh fails.
        let wrong_role = sign(
            asset,
            Some("release:v0.36.0 file:SHA256SUMS 2026-12-27T00:00:00Z"),
        );
        assert!(
            verify_release_signature(
                &keys,
                asset,
                &wrong_role,
                "v0.36.0",
                "install.sh",
                "installer",
                false
            )
            .is_err()
        );

        // Legacy untagged comment is rejected on normal upgrades and accepted only with --allow-downgrade.
        let legacy = sign(asset, Some("install.sh 2026-12-27T00:00:00Z"));
        assert!(
            verify_release_signature(
                &keys,
                asset,
                &legacy,
                "v0.36.0",
                "install.sh",
                "installer",
                false
            )
            .is_err()
        );
        verify_release_signature(
            &keys,
            asset,
            &legacy,
            "v0.35.0",
            "install.sh",
            "installer",
            true,
        )
        .expect("legacy comment permitted with --allow-downgrade");

        // Missing trusted comment or missing timestamp is always rejected.
        let no_comment = sign(asset, None);
        assert!(
            verify_release_signature(
                &keys,
                asset,
                &no_comment,
                "v0.36.0",
                "install.sh",
                "installer",
                true
            )
            .is_err()
        );
        let no_timestamp = sign(asset, Some("release:v0.36.0 file:install.sh"));
        assert!(
            verify_release_signature(
                &keys,
                asset,
                &no_timestamp,
                "v0.36.0",
                "install.sh",
                "installer",
                false
            )
            .is_err()
        );
    }
}
