#!/usr/bin/env python3
"""Static checks for the release signing provenance gate.

The signer runs on the maintainer's machine and cannot be exercised by CI
without the offline release key, so this test pins the source facts that make
the gate effective: the release workflow attests the checksum file, the signer
verifies that attestation before minisign runs, and the signer validates the
asset set it is about to sign.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
SIGNER = ROOT / "scripts" / "sign-release.sh"
ATTESTATION = "actions/attest-build-provenance@977bb373ede98d70efdf65b84cb5f73e068dcc2a"


def main() -> int:
    failures: list[str] = []
    workflow = WORKFLOW.read_text(encoding="utf-8")
    signer = SIGNER.read_text(encoding="utf-8")

    checks = {
        "the release workflow pins the provenance action": ATTESTATION in workflow,
        "the attestation covers the checksum file": "subject-path: dist/SHA256SUMS"
        in workflow,
        "the release job can mint and store attestations": "id-token: write"
        in workflow
        and "attestations: write" in workflow,
        "the signer verifies the provenance": "gh attestation verify" in signer,
        "the signer pins the release workflow": "--signer-workflow" in signer
        and ".github/workflows/release.yml" in signer,
        "the signer pins the source tag ref": '--source-ref "refs/tags/$tag"' in signer,
        "the signer pins the tag commit digest": "--source-digest" in signer
        and 'git rev-parse --verify "${tag}^{commit}"' in signer,
        "the signer denies self-hosted runners": "--deny-self-hosted-runners" in signer,
        "the signer binds install.sh signature comment to tag and role": "release:$tag file:install.sh"
        in signer,
        "the signer binds SHA256SUMS signature comment to tag and role": "release:$tag file:SHA256SUMS"
        in signer,
        "unattested historical releases need an explicit opt-in": "--allow-unattested"
        in signer,
        "the signer validates the digest shape": "length($1) != 64" in signer,
        "the signer validates the asset set": 'index($2, "kunato-" tag "-")' in signer,
        "the release workflow runs this test": "scripts/test_release_signing.py"
        in workflow,
    }
    for label, ok in checks.items():
        if not ok:
            failures.append(label)

    # Exercise the checksum validator itself, not only its presence.
    start = signer.index("awk -v tag=\"$tag\" '") + len("awk -v tag=\"$tag\" '")
    end = signer.index("' \"$dir/SHA256SUMS\"", start)
    program = signer[start:end]
    digest_a = "a" * 64
    digest_b = "b" * 64
    good = (
        f"{digest_a}  kunato-v1.0.0-x86_64-unknown-linux-musl.tar.gz\n"
        f"{digest_b}  kunato-v1.0.0-aarch64-unknown-linux-musl.tar.gz\n"
    )
    cases = {
        "a valid checksum file passes": (good, 0),
        "a malformed digest fails": (
            "xyz  kunato-v1.0.0-x86_64-unknown-linux-musl.tar.gz\n",
            1,
        ),
        "a foreign tag fails": (
            f"{digest_a}  kunato-v2.0.0-x86_64-unknown-linux-musl.tar.gz\n",
            1,
        ),
        "a duplicate asset fails": (
            f"{digest_a}  kunato-v1.0.0-x86_64-unknown-linux-musl.tar.gz\n"
            f"{digest_b}  kunato-v1.0.0-x86_64-unknown-linux-musl.tar.gz\n",
            1,
        ),
        "an empty file fails": ("", 1),
    }
    with tempfile.TemporaryDirectory() as directory:
        program_path = Path(directory) / "sums.awk"
        program_path.write_text(program, encoding="utf-8")
        sums_path = Path(directory) / "SHA256SUMS"
        for label, (content, expected) in cases.items():
            sums_path.write_text(content, encoding="utf-8")
            result = subprocess.run(
                ["awk", "-v", "tag=v1.0.0", "-f", str(program_path), str(sums_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode != expected:
                failures.append(
                    f"{label}: exit {result.returncode}, expected {expected}"
                )

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("release signing self-test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
