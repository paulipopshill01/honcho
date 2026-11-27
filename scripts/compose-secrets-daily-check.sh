#!/bin/sh
# compose-secrets-daily-check.sh — host-side cron wiring for
# scripts/check-compose-secrets.sh (see
# /root/.hermes/plans/2026-11-27-compose-secrets-host-guard.md, Task 4).
#
# Runs the checker against the LIVE /root/honcho/docker-compose.yml daily.
# On any failure (violation OR "cannot verify"), posts an alert to the
# Buzz #builds channel so a human sees it without watching logs.
#
# Intended to be invoked by a Hermes no_agent cronjob (cronjob_manage),
# which delivers this script's stdout verbatim. On success it prints
# nothing extra beyond the checker's own "OK: ..." line (harmless); on
# failure it ALSO best-effort posts to Buzz before exiting non-zero so the
# cron engine's own failure-notice path fires too (belt and braces).

set -eu

COMPOSE_FILE="${COMPOSE_SECRETS_FILE:-/root/honcho/docker-compose.yml}"
CHECKER="/root/honcho/scripts/check-compose-secrets.sh"
BUZZ_CHANNEL="9d57f228-33f0-40cf-9e26-01454eadd951"
BUZZ_ENV="/root/buzz/agent-keys.env"

OUTPUT="$(mktemp)"
BUZZ_LOG="$(mktemp)"
trap 'rm -f "$OUTPUT" "$BUZZ_LOG"' EXIT

set +e
"$CHECKER" "$COMPOSE_FILE" >"$OUTPUT" 2>&1
STATUS=$?
set -e

if [ "$STATUS" -eq 0 ]; then
    cat "$OUTPUT"
    exit 0
fi

echo "COMPOSE-SECRETS CHECK FAILED on $(hostname) at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "File: ${COMPOSE_FILE}"
cat "$OUTPUT"

# Best-effort Buzz alert. Never let a Buzz failure mask the real alert: the
# checker's own non-zero exit (propagated below) is the authoritative
# failure signal regardless of whether this post succeeds.
if command -v buzz >/dev/null 2>&1 && [ -f "$BUZZ_ENV" ]; then
    FORGE_PRIV="$(grep -m1 '^forge_priv=' "$BUZZ_ENV" | cut -d= -f2-)"
    if [ -n "$FORGE_PRIV" ]; then
        # V-2 (CWE-532): Buzz content must carry structured facts only — the
        # checker's violation names/paths (emitted via add_violation as
        # "  - ..." lines), never STDERR_MSG or any other raw $OUTPUT text.
        # $OUTPUT can embed `docker compose config` stderr, which can quote
        # lines straight out of the gitignored, secret-bearing live compose
        # file. Full $OUTPUT stays on the host log (this script's own
        # stdout, captured above) only — it never goes to Buzz.
        VIOLATION_FACTS="$(grep -E '^  - ' "$OUTPUT" | tr '\n' ';' | cut -c1-500)"
        if [ -z "$VIOLATION_FACTS" ]; then
            VIOLATION_FACTS="(fail-safe/cannot-verify exit, no violation list — see host log)"
        fi
        SUMMARY="exit=${STATUS} ${VIOLATION_FACTS}"
        BUZZ_SEND_STATUS=0
        BUZZ_RELAY_URL="http://100.124.232.113:84" \
        BUZZ_PRIVATE_KEY="$FORGE_PRIV" buzz messages send \
            --channel "$BUZZ_CHANNEL" \
            --content "@Dave compose-secrets daily check FAILED on $(hostname) for ${COMPOSE_FILE} — ${SUMMARY}" \
            >"$BUZZ_LOG" 2>&1 || BUZZ_SEND_STATUS=$?
        if [ "$BUZZ_SEND_STATUS" -ne 0 ]; then
            # F-2 (CWE-703): log the alert-post failure to stdout so it lands
            # in the cron job record even when the engine-side failure_deliver
            # backstop (below) is the only thing that actually reaches a human.
            echo "WARN: Buzz #builds alert post failed (exit ${BUZZ_SEND_STATUS}); engine-side failure_deliver backstop is relied on for this run:"
            cat "$BUZZ_LOG"
        fi
    fi
fi

exit "$STATUS"
