#!/usr/bin/env python3
"""Static checks for the installer TOCTOU mitigations.

The installer cannot be exercised by CI without root and systemd, so this test
pins the source ordering and command shapes that keep a service-writable
directory from redirecting a root ownership or mode change:

* the services are stopped before the first state-directory mutation,
* every managed path is checked for a symlink before `install -d` touches it,
* the recursive fixups use `find -execdir` (not path-based `-exec`), and
* `chmod` skips an entry that changed type to a symlink after find's type test.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INSTALLER = ROOT / "scripts" / "install.sh"


def main() -> int:
    text = INSTALLER.read_text(encoding="utf-8")
    failures: list[str] = []

    start = text.index("initialize_configuration() {")
    stop = text.index("stop_service_if_present", start)
    check_loop = text.index("for check_dir in", start)
    first_install = text.index("install -d", start)
    rules_install = text.index('install -d -m 0750 -o kunato-updater', start)

    checks = {
        "the services stop before the first state mutation": stop < first_install,
        "the managed paths are checked before install -d": check_loop < first_install,
        "the rules directory is checked before it is created": check_loop < rules_install,
        "no path-based recursive chown remains": re.search(r"-exec chown\b", text)
        is None,
        "no path-based recursive chmod remains": re.search(r"-exec chmod\b", text)
        is None,
        "normalize_tree is defined": "normalize_tree() {" in text,
        "normalize_owner is defined": "normalize_owner() {" in text,
        "recursive chown runs from each file's directory": "-execdir chown -h" in text,
        "recursive chmod is guarded against a symlink swap": "sh -c 'mode=$1; shift;"
        in text
        and '[ -L "$path" ] || chmod "$mode" "$path"' in text,
        "the setgid certs mode is guarded": '[ ! -L "$ACME_DIR/certs" ] && chmod 2750'
        in text,
    }
    for label, ok in checks.items():
        if not ok:
            failures.append(label)

    # Exercise normalize_tree on a real tree: a regular file and directory get
    # the requested modes, and a symlink is neither followed nor retargeted.
    match = re.search(r"normalize_tree\(\) \{.*?\n\}\n", text, re.S)
    if match is None:
        failures.append("normalize_tree body is extractable")
    else:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "tree"
            (root / "sub").mkdir(parents=True)
            file = root / "sub" / "file"
            file.write_text("x", encoding="utf-8")
            file.chmod(0o777)
            link = root / "escape"
            link.symlink_to("/etc/hostname")
            target_mode = stat.S_IMODE(os.stat("/etc/hostname").st_mode)
            helper = Path(directory) / "helper.sh"
            helper.write_text(
                "#!/bin/sh\n"
                + match.group(0)
                + f'\nnormalize_tree "{root}" "$(id -u):$(id -g)" 0700 0600\n',
                encoding="utf-8",
            )
            result = subprocess.run(
                ["sh", str(helper)], capture_output=True, text=True, check=False
            )
            if result.returncode != 0:
                failures.append(f"normalize_tree runs: {result.stderr}")
            elif stat.S_IMODE(file.stat().st_mode) != 0o600:
                failures.append("normalize_tree sets the file mode")
            elif stat.S_IMODE((root / "sub").stat().st_mode) != 0o700:
                failures.append("normalize_tree sets the directory mode")
            elif not link.is_symlink():
                failures.append("normalize_tree keeps a symlink entry")
            elif stat.S_IMODE(os.stat("/etc/hostname").st_mode) != target_mode:
                failures.append("normalize_tree does not chmod a symlink target")

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1

    # Verify packaging/kunato.service does not recursively re-own /var/lib/kunato/acme
    # (which breaks kunato-console's group-read access to /var/lib/kunato/acme/certs).
    service_text = (ROOT / "packaging" / "kunato.service").read_text(encoding="utf-8")
    if "StateDirectory=kunato/acme\n" in service_text:
        failures.append(
            "kunato.service must not claim StateDirectory=kunato/acme with Group=kunato"
        )
    if "StateDirectory=kunato/acme/account\n" not in service_text:
        failures.append(
            "kunato.service must scope StateDirectory to kunato/acme/account"
        )
    if "ReadWritePaths=-/var/lib/kunato/acme/certs\n" not in service_text:
        failures.append(
            "kunato.service must grant ReadWritePaths=-/var/lib/kunato/acme/certs"
        )

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("installer safety self-test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
