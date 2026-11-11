#!/bin/sh
set -e

# Assemble CACHE_URL from the mounted secret file at container start so the
# Redis credential never sits in Config.Env / docker inspect output (CWE-214).
#
# suppress=true: see the matching comment in docker/entrypoint.sh (api) --
# it only tunes cashews' request-path error handling, never the cache-auth
# healthcheck, which always runs an unsuppressed probe (F-3, CWE-754). This
# container's healthcheck polls DERIVER_CACHE_AUTH_LIVENESS_FILE, touched by
# QueueManager._cache_auth_monitor on every successful probe.
if [ -f /run/secrets/redis_app_pw ]; then
  REDIS_APP_PW="$(cat /run/secrets/redis_app_pw)"
  export CACHE_URL="redis://:${REDIS_APP_PW}@redis:6379/0?suppress=true"
  unset REDIS_APP_PW
fi

# F-G1 (CWE-214): AUTH_JWT_SECRET / LLM_OPENAI_API_KEY assembled from mounted
# secret files, same pattern as CACHE_URL above. The deriver has no
# HTTP/auth code path that *uses* AUTH_JWT_SECRET (F-6), but it still
# imports src.config at module load, which unconditionally instantiates
# AuthSettings -- whose validator requires JWT_SECRET whenever USE_AUTH is
# true -- so the value must still be present for config validation to pass.
if [ -f /run/secrets/auth_jwt_secret ]; then
  export AUTH_JWT_SECRET="$(cat /run/secrets/auth_jwt_secret)"
fi
if [ -f /run/secrets/llm_openai_api_key ]; then
  export LLM_OPENAI_API_KEY="$(cat /run/secrets/llm_openai_api_key)"
fi

echo "Starting deriver..."
exec /app/.venv/bin/python -m src.deriver
