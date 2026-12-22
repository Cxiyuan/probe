#!/usr/bin/env bash
# Negative test for the release gate: a tag whose commit differs from GITHUB_SHA
# must be rejected BEFORE status/ledger checks. Uses a temp git repo and a stub
# gh, so it is deterministic and needs no network.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

git -C "$TMP" init -q
git -C "$TMP" config user.email test@example.com
git -C "$TMP" config user.name test
echo a >"$TMP/a"
git -C "$TMP" add a && git -C "$TMP" commit -qm A
tag_commit="$(git -C "$TMP" rev-parse HEAD)"
echo b >"$TMP/b"
git -C "$TMP" add b && git -C "$TMP" commit -qm B
sha="$(git -C "$TMP" rev-parse HEAD)"
git -C "$TMP" tag vtest "$tag_commit"

mkdir -p "$TMP/bin"
cat >"$TMP/bin/gh" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *"/statuses"*)
    printf '[{"context":"qa/pass","state":"success","created_at":"2026-12-22T00:00:00Z","target_url":"https://github.com/Cxiyuan/probe-interface/actions/runs/1"}]\n'
    ;;
  *"/contents/"*)
    printf '{"head_sha":"%s","batch":"b","conclusion":"pass","evidence_sha256":"%s","evidence_url":"https://github.com/Cxiyuan/probe-interface/actions/runs/1","issued_at":"2026-12-22T00:00:00Z"}\n' "$FAKE_SHA" "$(printf 'a%.0s' {1..64})"
    ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$TMP/bin/gh"

set +e
out="$(cd "$TMP" && PATH="$TMP/bin:$PATH" FAKE_SHA="$sha" \
  GITHUB_REPOSITORY=Cxiyuan/probe-interface GITHUB_SHA="$sha" \
  GITHUB_REF=refs/tags/vtest bash "$ROOT/scripts/qa-attestation-gate.sh" 2>&1)"
rc=$?
set -e

[ "$rc" -ne 0 ] || { echo "FAIL: tag mismatch was accepted"; exit 1; }
printf '%s\n' "$out" | grep -q "points at $tag_commit, not GITHUB_SHA $sha" \
  || { echo "FAIL: missing tag-mismatch message"; printf '%s\n' "$out"; exit 1; }
printf 'PASS: tag mismatch rejected\n%s\n' "$out"
