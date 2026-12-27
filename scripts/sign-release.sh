#!/bin/sh
# Sign the published assets of a GitHub release.
#
# install.sh is published verbatim from scripts/install.sh at the tag, so it is
# signed from the tag's tree. SHA256SUMS only exists as a release asset (the
# workflow builds it), so it is downloaded first and verified against the build
# provenance attestation before it is signed. Signing a checksum file fetched
# from the same mutable channel it protects would let a compromised release
# replace the bytes the signature is meant to hold accountable.
#
# Usage:
#   scripts/sign-release.sh [--allow-unattested] vX.Y.Z
#
# --allow-unattested signs a release that predates the provenance attestation.
# The release key defaults to ~/.config/kunato/keys/release.key and can be
# overridden with KUNATO_RELEASE_KEY.
set -eu

allow_unattested=0
while [ $# -gt 0 ]; do
    case "$1" in
        --allow-unattested)
            allow_unattested=1
            shift
            ;;
        --*)
            echo "unknown option: $1" >&2
            exit 2
            ;;
        *) break ;;
    esac
done
[ $# -eq 1 ] || {
    echo "usage: $0 [--allow-unattested] <tag>" >&2
    exit 2
}
tag=$1
key=${KUNATO_RELEASE_KEY:-"$HOME/.config/kunato/keys/release.key"}

for tool in gh minisign git; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "$tool is required" >&2
        exit 1
    }
done
[ -f "$key" ] || {
    echo "release key not found: $key" >&2
    exit 1
}

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT INT TERM

# Sign exactly what the tag published, not an uncommitted local copy.
commit=$(git rev-parse --verify "${tag}^{commit}") || {
    echo "cannot resolve commit for tag $tag (git fetch --tags?)" >&2
    exit 1
}
git show "$tag:scripts/install.sh" >"$dir/install.sh" || {
    echo "cannot read scripts/install.sh at $tag (git fetch --tags?)" >&2
    exit 1
}
gh release download "$tag" --pattern SHA256SUMS --dir "$dir" --clobber

repo=$(gh repo view --json nameWithOwner -q .nameWithOwner)
if [ "$allow_unattested" -eq 1 ]; then
    echo "warning: --allow-unattested skips the build-provenance check" >&2
elif ! gh attestation verify "$dir/SHA256SUMS" \
    --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref "refs/tags/$tag" \
    --source-digest "$commit" \
    --deny-self-hosted-runners >/dev/null; then
    echo "SHA256SUMS failed build-provenance verification for $repo tag $tag ($commit); refusing to sign" >&2
    echo "use --allow-unattested only for a release that predates the attestation" >&2
    exit 1
fi

# The signing step is the last point that can reject a tampered checksum file.
# Require the exact shape the release workflow produces before minisign sees it.
awk -v tag="$tag" '
    NF != 2 { print "malformed SHA256SUMS line: " $0 > "/dev/stderr"; bad = 1; next }
    length($1) != 64 || $1 ~ /[^0-9a-f]/ {
        print "malformed SHA256SUMS digest: " $0 > "/dev/stderr"; bad = 1; next
    }
    $2 !~ /^kunato-.*\.tar\.gz$/ || index($2, "kunato-" tag "-") != 1 {
        print "unexpected SHA256SUMS asset: " $0 > "/dev/stderr"; bad = 1; next
    }
    { seen[$2]++ }
    END {
        for (name in seen) {
            if (seen[name] != 1) {
                print "duplicate SHA256SUMS asset: " name > "/dev/stderr"; bad = 1
            }
        }
        if (NR == 0) {
            print "SHA256SUMS is empty" > "/dev/stderr"; bad = 1
        }
        exit bad
    }
' "$dir/SHA256SUMS" || {
    echo "refusing to sign a malformed or unexpected SHA256SUMS" >&2
    exit 1
}
cat "$dir/SHA256SUMS"

signed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
scripts/sign-artifact.sh "$key" "$dir/install.sh" "release:$tag file:install.sh $signed_at"
scripts/sign-artifact.sh "$key" "$dir/SHA256SUMS" "release:$tag file:SHA256SUMS $signed_at"

gh release upload "$tag" "$dir/install.sh.minisig" "$dir/SHA256SUMS.minisig" --clobber
echo "uploaded signatures for $tag"
