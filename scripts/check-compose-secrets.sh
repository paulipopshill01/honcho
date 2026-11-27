#!/bin/sh
# check-compose-secrets.sh — host-side guard for the hardened compose-secrets
# pattern (closes Viktor F-3 residual; see
# /root/.hermes/plans/2026-11-27-compose-secrets-host-guard.md).
#
# docker-compose.yml is gitignored and never enters git history, so GitHub
# CI structurally cannot see the live file. This script is the enforcement
# point instead: run it by hand before `docker compose up`, or wire it into
# a daily host-side cron (see README / cron wiring in this repo).
#
# Usage:
#   ./scripts/check-compose-secrets.sh [compose-file-path]
#     compose-file-path defaults to "docker-compose.yml" in the CWD.
#
# Exit codes (the only contract CI/cron need):
#   0 — file matches the hardened pattern for both api and deriver services.
#   1 — any violation, OR the file/config could not be verified at all.
#       (Fail-SAFE: "cannot verify" is always treated as failure, never as
#       pass. See build-time conditions C1/C2 and Viktor's sign-off notes on
#       kanban task t_ce40e351.)
#
# What this checks (per the plan's Data flow section), for each of the
# "api" and "deriver" services in the resolved config:
#   1. environment: has no non-empty AUTH_JWT_SECRET, LLM_OPENAI_API_KEY, or
#      CACHE_URL (these must be assembled at container start from mounted
#      secret files, never sit in Config.Env — CWE-214).
#   2. volumes: includes read-only bind mounts for all four secret files
#      (honcho_app.pgpass, redis_app_pw, auth_jwt_secret, llm_openai_api_key)
#      targeting /run/secrets/*.
#   3. deriver's entrypoint resolves to docker/deriver-entrypoint.sh, not a
#      raw "python -m src.deriver" invocation (that path bypasses secret
#      assembly entirely).
#
# Coverage note (Viktor, t_ce40e351): invariant #3 (entrypoint identity) is
# asserted for the deriver service ONLY, per the plan's Data flow spec. The
# api service's entrypoint (docker/entrypoint.sh) is NOT separately asserted
# here — api is already covered by invariants #1 and #2 (its own env/volume
# checks), so this is a deliberate scope choice, not a gap.

set -eu

FILE="${1:-docker-compose.yml}"
SCRIPT_NAME="$(basename "$0")"

VIOLATIONS=0
VIOLATION_MSGS=""

fail_unverifiable() {
    # C2 (Viktor extension): anything we cannot positively confirm is a
    # FAILURE, never a silent pass. No fail-open path exists in this script.
    echo "FAIL: cannot verify ${FILE} — $1" >&2
    echo "CANNOT-VERIFY: ${SCRIPT_NAME} treats this as a failure (fail-safe)." >&2
    exit 1
}

add_violation() {
    VIOLATIONS=$((VIOLATIONS + 1))
    VIOLATION_MSGS="${VIOLATION_MSGS}  - $1
"
}

if [ ! -f "$FILE" ]; then
    fail_unverifiable "file does not exist"
fi

command -v docker >/dev/null 2>&1 || fail_unverifiable "'docker' not found on PATH"
command -v jq >/dev/null 2>&1 || fail_unverifiable "'jq' not found on PATH"

CONFIG_JSON="$(mktemp)"
STDERR_FILE="$(mktemp)"
trap 'rm -f "$CONFIG_JSON" "$STDERR_FILE"' EXIT

# Resolve the compose file exactly as `docker compose up` would (anchors,
# env-file interpolation, defaults) so we check what will actually run, not
# the raw YAML on disk.
if ! docker compose -f "$FILE" config --format json >"$CONFIG_JSON" 2>"$STDERR_FILE"; then
    STDERR_MSG="$(cat "$STDERR_FILE" 2>/dev/null || true)"
    fail_unverifiable "'docker compose config' failed to resolve the file: ${STDERR_MSG}"
fi

if ! jq -e . "$CONFIG_JSON" >/dev/null 2>&1; then
    fail_unverifiable "'docker compose config' produced unparseable JSON"
fi

# --- helper: does a given service exist in the resolved config? ------------
service_exists() {
    svc="$1"
    jq -e --arg svc "$svc" '.services[$svc] != null' "$CONFIG_JSON" >/dev/null 2>&1
}

for SVC in api deriver; do
    if ! service_exists "$SVC"; then
        # A renamed/removed service must fail loud, not pass by absence
        # (Viktor condition #1).
        fail_unverifiable "service '${SVC}' not found in resolved config — cannot verify a service that isn't there"
    fi
done

# --- invariant 1: no plaintext secret-shaped env vars -----------------------
for SVC in api deriver; do
    for VAR in AUTH_JWT_SECRET LLM_OPENAI_API_KEY CACHE_URL; do
        VALUE="$(jq -r --arg svc "$SVC" --arg var "$VAR" \
            '.services[$svc].environment[$var] // empty' "$CONFIG_JSON")"
        if [ -n "$VALUE" ]; then
            add_violation "service '${SVC}': environment.${VAR} is set (must be assembled from /run/secrets/* at container start, not present in Config.Env)"
        fi
    done
done

# --- invariant 2: all four secret files are mounted read-only --------------
for SVC in api deriver; do
    for SECRET in honcho_app.pgpass redis_app_pw auth_jwt_secret llm_openai_api_key; do
        TARGET="/run/secrets/${SECRET}"
        FOUND="$(jq -r --arg svc "$SVC" --arg target "$TARGET" \
            '[.services[$svc].volumes // [] | .[] | select(.target == $target and .type == "bind" and .read_only == true)] | length' \
            "$CONFIG_JSON")"
        if [ "$FOUND" = "0" ]; then
            add_violation "service '${SVC}': missing read-only bind mount for ${TARGET}"
        fi
    done
done

# --- invariant 3: deriver entrypoint is docker/deriver-entrypoint.sh --------
DERIVER_ENTRYPOINT="$(jq -r '.services.deriver.entrypoint // [] | join(" ")' "$CONFIG_JSON")"
case "$DERIVER_ENTRYPOINT" in
    *docker/deriver-entrypoint.sh*) : ;;
    *)
        # W-2 (CWE-532): the add_violation message must be value-free — it
        # flows to the structured facts stream that the daily cron wiring
        # relays to Buzz. A secret embedded in the live entrypoint (e.g. a
        # --jwt/--secret arg) must never be echoed into that message. Invariant
        # name + expectation only; the observed value goes to the raw
        # diagnostic stream (stderr) only, for host-log debugging.
        echo "DEBUG: service 'deriver' entrypoint resolved to: ${DERIVER_ENTRYPOINT}" >&2
        add_violation "service 'deriver': entrypoint does not invoke docker/deriver-entrypoint.sh (raw 'python -m src.deriver' or other direct invocation bypasses secret assembly; see host log/stderr for the observed value)"
        ;;
esac

# W-1 (CWE-532): this structured violation block is the ONLY stream the
# caller (compose-secrets-daily-check.sh) may treat as a source of facts for
# any outbound alert (e.g. Buzz). It MUST go to stdout, never stderr, so it
# stays structurally separate from fail_unverifiable's raw diagnostic text
# and from `docker compose config`'s stderr (STDERR_MSG), both of which can
# echo secret-bearing fragments to stderr at various shapes (interpolation
# errors, multi-line scalar continuations). Keeping the facts on a dedicated
# stream — not a grep shape filter over merged output — is what makes the
# separation structural rather than heuristic.
if [ "$VIOLATIONS" -gt 0 ]; then
    echo "FAIL: ${VIOLATIONS} violation(s) found in ${FILE}:"
    printf '%s' "$VIOLATION_MSGS"
    exit 1
fi

echo "OK: ${FILE} matches the hardened compose-secrets pattern (api + deriver)."
exit 0
