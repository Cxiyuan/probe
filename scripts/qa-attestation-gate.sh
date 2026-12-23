#!/usr/bin/env bash
# Release gate: require a QA pass attestation bound to GITHUB_SHA.
# Usage: GITHUB_SHA=... GITHUB_REF=... PROBE_ONLY=true bash scripts/qa-attestation-gate.sh
set -euo pipefail

REPO="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY required}"
SHA="${GITHUB_SHA:?GITHUB_SHA required}"
REF="${GITHUB_REF:?GITHUB_REF required}"
PROBE_ONLY="${PROBE_ONLY:-false}"
LEDGER_REF="${QA_LEDGER_REF:-qa-ledger}"
TTL_SECONDS="${QA_ATTESTATION_TTL_SECONDS:-2592000}"  # 30 days

fail() {
    echo "::error::qa-attestation: $*" >&2
    exit 1
}

artifact_sha256() {
    local run_id="$1" name="$2" tmp="$3"
    local run_json run_head run_concl
    run_json="$(gh api "repos/$REPO/actions/runs/$run_id" 2>/dev/null)" \
        || fail "cannot read evidence run $run_id"
    run_head="$(jq -r '.head_sha // ""' <<<"$run_json")"
    run_concl="$(jq -r '.conclusion // ""' <<<"$run_json")"
    [ "$run_head" = "$SHA" ] \
        || fail "evidence run $run_id head_sha=$run_head != GITHUB_SHA $SHA"
    [ "$run_concl" = "success" ] \
        || fail "evidence run $run_id conclusion=$run_concl != success"
    gh api "repos/$REPO/actions/runs/$run_id/artifacts?per_page=100" --paginate         >"$tmp.artifacts" 2>/dev/null || fail "cannot list artifacts for run $run_id"
    local artifact_id
    artifact_id="$(jq -r --arg n "$name" '.artifacts[] | select(.name == $n) | .id' "$tmp.artifacts" | head -n1)"
    [ -n "$artifact_id" ] && [ "$artifact_id" != "null" ] \
        || fail "artifact '$name' not found in run $run_id"
    gh api "repos/$REPO/actions/artifacts/$artifact_id/zip" >"$tmp.zip" 2>/dev/null \
        || fail "cannot download artifact '$name' from run $run_id"
    sha256sum "$tmp.zip" | awk '{print $1}'
}

[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || fail "GITHUB_SHA is not a full 40-hex commit: '$SHA'"

# A real release must be a tag whose commit is exactly GITHUB_SHA. Probe-only
# runs on a branch skip this check so failure modes can be exercised without
# creating temporary tags; a tag ref is always checked.
if [[ "$REF" == refs/tags/* ]]; then
    tag_commit="$(git rev-parse "${REF}^{commit}" 2>/dev/null || true)"
    [ -n "$tag_commit" ] || fail "cannot resolve tag ref $REF"
    [ "$tag_commit" = "$SHA" ] || fail "tag $REF points at $tag_commit, not GITHUB_SHA $SHA"
elif [ "$PROBE_ONLY" != "true" ]; then
    fail "release must run from a tag ref (got $REF)"
fi

statuses="$(gh api "repos/$REPO/commits/$SHA/statuses" --paginate 2>/dev/null)" \
    || fail "cannot read commit statuses for $SHA"
# Use the newest qa/pass status, not "any success": a later failure revokes an
# earlier pass without needing to mutate history.
latest_state="$(jq -r '[.[] | select(.context == "qa/pass")] | sort_by(.created_at) | last | .state // "missing"' <<<"$statuses")"
[ "$latest_state" = "success" ] || fail "latest qa/pass status for $SHA is '$latest_state', expected success"

ledger="$(gh api "repos/$REPO/contents/attestations/$SHA.json?ref=$LEDGER_REF" \
    -H 'Accept: application/vnd.github.raw' 2>/dev/null)" \
    || fail "no ledger entry attestations/$SHA.json on $LEDGER_REF"

jq -e --arg sha "$SHA" '
  (.head_sha == $sha) and
  (.head_sha | test("^[0-9a-f]{40}$")) and
  (.conclusion == "pass") and
  (.batch | type == "string" and length > 0) and
  (.evidence_sha256 | test("^[0-9a-f]{64}$")) and
  (.evidence_run_id | type == "string" and test("^[0-9]+$")) and
  (.evidence_artifact_name | type == "string" and length > 0) and
  (.evidence_url == ("https://github.com/Cxiyuan/probe-interface/actions/runs/" + .evidence_run_id))
' <<<"$ledger" >/dev/null \
    || fail "ledger entry for $SHA failed schema/head_sha/conclusion/evidence checks"

evidence_sha="$(jq -r '.evidence_sha256' <<<"$ledger")"
evidence_url="$(jq -r '.evidence_url' <<<"$ledger")"
evidence_run_id="$(jq -r '.evidence_run_id' <<<"$ledger")"
evidence_artifact="$(jq -r '.evidence_artifact_name' <<<"$ledger")"
[ "$evidence_run_id" != "null" ] && [[ "$evidence_run_id" =~ ^[0-9]+$ ]] \
    || fail "ledger evidence_run_id is missing or not numeric"
[ "$evidence_artifact" != "null" ] && [ -n "$evidence_artifact" ] \
    || fail "ledger evidence_artifact_name is missing"
tmp="$(mktemp -d)"
actual_evidence="$(artifact_sha256 "$evidence_run_id" "$evidence_artifact" "$tmp")"
rm -rf "$tmp"
[ "$actual_evidence" = "$evidence_sha" ] \
    || fail "evidence_sha256 mismatch: ledger=$evidence_sha actual=$actual_evidence"
issued_at="$(jq -r '.issued_at' <<<"$ledger")"
issued_epoch="$(date -u -d "$issued_at" +%s 2>/dev/null || true)"
[ -n "$issued_epoch" ] || fail "ledger issued_at is not a parseable timestamp: '$issued_at'"
now_epoch="$(date -u +%s)"
age=$((now_epoch - issued_epoch))
[ "$age" -ge 0 ] || fail "ledger issued_at is in the future: issued_at=$issued_at now=$now_epoch"
[ "$age" -le "$TTL_SECONDS" ] \
    || fail "ledger entry expired: issued_at=$issued_at ttl=${TTL_SECONDS}s"

status_url="$(jq -r '[.[] | select(.context == "qa/pass")]
                     | sort_by(.created_at) | last | .target_url // ""' <<<"$statuses")"
[ "$status_url" = "$evidence_url" ] \
    || fail "qa/pass status target_url does not match ledger evidence_url"

echo "qa-attestation ok: sha=$SHA batch=$(jq -r '.batch' <<<"$ledger") evidence_sha256=$evidence_sha"
