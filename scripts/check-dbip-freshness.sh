#!/bin/sh
# Verify that the embedded DB-IP Lite databases in data/ are present (exactly
# one Country file and one ASN file), parseable as gzipped MMDB files, and
# within the freshness window (default 45 days, matching `ASN_STALE_MS`).
#
# Intended for scheduled freshness monitoring and release checks rather than
# per-commit CI so historical commits remain reproducible.
set -eu

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
data_dir="$root/data"
max_age_days=45
now_epoch=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --max-age-days)
            shift
            [ "$#" -gt 0 ] || { echo "missing value for --max-age-days" >&2; exit 2; }
            max_age_days="$1"
            ;;
        --now-epoch)
            shift
            [ "$#" -gt 0 ] || { echo "missing value for --now-epoch" >&2; exit 2; }
            now_epoch="$1"
            ;;
        --data-dir)
            shift
            [ "$#" -gt 0 ] || { echo "missing value for --data-dir" >&2; exit 2; }
            data_dir="$1"
            ;;
        *)
            echo "usage: $0 [--max-age-days N] [--now-epoch SECONDS] [--data-dir PATH]" >&2
            exit 2
            ;;
    esac
    shift
done

exec python3 - "$data_dir" "$max_age_days" "$now_epoch" <<'PY'
import datetime
import glob
import gzip
import os
import sys
import time

MARKER = b"\xab\xcd\xefMaxMind.com"
MAX_MMDB_BYTES = 64 * 1024 * 1024


def decode_size(buf: bytes, offset: int, size: int) -> tuple[int, int]:
    if size < 29:
        return size, offset
    if size == 29:
        return 29 + buf[offset], offset + 1
    if size == 30:
        return 285 + int.from_bytes(buf[offset : offset + 2], "big"), offset + 2
    if size == 31:
        return 65821 + int.from_bytes(buf[offset : offset + 3], "big"), offset + 3
    raise ValueError(f"unexpected MMDB size nibble {size}")


def decode_value(buf: bytes, offset: int) -> tuple[object, int]:
    ctrl = buf[offset]
    offset += 1
    dtype = ctrl >> 5
    size = ctrl & 0x1F
    if dtype == 1:  # pointer
        psize = (ctrl >> 3) & 0x3
        if psize == 0:
            ptr = ((ctrl & 0x7) << 8) | buf[offset]
            offset += 1
        elif psize == 1:
            ptr = (((ctrl & 0x7) << 16) | int.from_bytes(buf[offset : offset + 2], "big")) + 2048
            offset += 2
        elif psize == 2:
            ptr = (((ctrl & 0x7) << 24) | int.from_bytes(buf[offset : offset + 3], "big")) + 526336
            offset += 3
        else:
            ptr = int.from_bytes(buf[offset : offset + 4], "big")
            offset += 4
        val, _ = decode_value(buf, ptr)
        return val, offset
    if dtype == 0:
        dtype = buf[offset] + 7
        offset += 1
    length, offset = decode_size(buf, offset, size)
    if dtype == 2:  # utf8_string
        return buf[offset : offset + length].decode("utf-8"), offset + length
    if dtype in (5, 6, 9, 10):  # uint16/32/64/128
        return int.from_bytes(buf[offset : offset + length], "big"), offset + length
    if dtype == 7:  # map
        out = {}
        for _ in range(length):
            key, offset = decode_value(buf, offset)
            val, offset = decode_value(buf, offset)
            out[key] = val
        return out, offset
    if dtype == 11:  # array
        arr = []
        for _ in range(length):
            val, offset = decode_value(buf, offset)
            arr.append(val)
        return arr, offset
    if dtype == 14:  # bool
        return bool(length), offset
    return buf[offset : offset + length], offset + length


def read_metadata(path: str) -> dict:
    with gzip.open(path, "rb") as fh:
        raw = fh.read(MAX_MMDB_BYTES + 1)
    if len(raw) > MAX_MMDB_BYTES:
        raise ValueError(f"{path} exceeds {MAX_MMDB_BYTES} bytes uncompressed")
    idx = raw.rfind(MARKER)
    if idx == -1:
        raise ValueError(f"{path} is missing the MaxMind DB metadata marker")
    meta_buf = raw[idx + len(MARKER) :]
    meta, _ = decode_value(meta_buf, 0)
    if not isinstance(meta, dict):
        raise ValueError(f"{path} metadata root is not a map")
    return meta


def main() -> int:
    data_dir = sys.argv[1]
    try:
        max_age_days = int(sys.argv[2])
    except ValueError:
        print(f"invalid --max-age-days: {sys.argv[2]}", file=sys.stderr)
        return 2
    if max_age_days <= 0:
        print("--max-age-days must be positive", file=sys.stderr)
        return 2

    if sys.argv[3]:
        try:
            now_epoch = int(sys.argv[3])
        except ValueError:
            print(f"invalid --now-epoch: {sys.argv[3]}", file=sys.stderr)
            return 2
    else:
        now_epoch = int(time.time())

    country_path = os.path.join(data_dir, "dbip-country-lite.mmdb.gz")
    if not os.path.isfile(country_path):
        print(f"missing embedded country database: {country_path}", file=sys.stderr)
        return 1

    asn_matches = sorted(glob.glob(os.path.join(data_dir, "dbip-asn-lite-*.mmdb.gz")))
    if len(asn_matches) != 1:
        print(
            f"expected exactly 1 dbip-asn-lite-*.mmdb.gz in {data_dir}, found {len(asn_matches)}: {asn_matches}",
            file=sys.stderr,
        )
        return 1

    max_age_secs = max_age_days * 86400
    failed = False
    for path in (country_path, asn_matches[0]):
        try:
            meta = read_metadata(path)
        except Exception as exc:
            print(f"FAILED {os.path.basename(path)}: {exc}", file=sys.stderr)
            failed = True
            continue
        build_epoch = meta.get("build_epoch")
        if not isinstance(build_epoch, int) or build_epoch <= 0:
            print(f"FAILED {os.path.basename(path)}: missing valid build_epoch", file=sys.stderr)
            failed = True
            continue
        built_utc = datetime.datetime.fromtimestamp(build_epoch, datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        age_secs = now_epoch - build_epoch
        age_days = age_secs / 86400.0
        if age_secs < 0:
            print(
                f"FAILED {os.path.basename(path)}: build_epoch {built_utc} is in the future",
                file=sys.stderr,
            )
            failed = True
        elif age_secs > max_age_secs:
            print(
                f"STALE {os.path.basename(path)}: built {built_utc} ({age_days:.1f} days old > {max_age_days} days)",
                file=sys.stderr,
            )
            failed = True
        else:
            print(
                f"OK {os.path.basename(path)}: built {built_utc} ({age_days:.1f} days old <= {max_age_days} days)"
            )

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
PY
