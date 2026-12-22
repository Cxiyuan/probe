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
  (.evidence_url | test("^https://github\\.com/Cxiyuan/probe-interface/actions/runs/[0-9]+$"))
' <<<"$ledger" >/dev/null \
    || fail "ledger entry for $SHA failed schema/head_sha/conclusion/evidence checks"

evidence_sha="$(jq -r '.evidence_sha256' <<<"$ledger")"
evidence_url="$(jq -r '.evidence_url' <<<"$ledger")"
issued_at="$(jq -r '.issued_at' <<<"$ledger")"
issued_epoch="$(date -u -d "$issued_at" +%s 2>/dev/null || true)"
[ -n "$issued_epoch" ] || fail "ledger issued_at is not a parseable timestamp: '$issued_at'"
now_epoch="$(date -u +%s)"
[ $((now_epoch - issued_epoch)) -le "$TTL_SECONDS" ] \
    || fail "ledger entry expired: issued_at=$issued_at ttl=${TTL_SECONDS}s"

status_url="$(jq -r '[.[] | select(.context == "qa/pass")]
                     | sort_by(.created_at) | last | .target_url // ""' <<<"$statuses")"
[ "$status_url" = "$evidence_url" ] \
    || fail "qa/pass status target_url does not match ledger evidence_url"

echo "qa-attestation ok: sha=$SHA batch=$(jq -r '.batch' <<<"$ledger") evidence_sha256=$evidence_sha"
