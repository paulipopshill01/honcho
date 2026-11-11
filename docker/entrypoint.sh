#!/bin/sh
set -e

# Assemble CACHE_URL from the mounted secret file at container start so the
# Redis credential never sits in Config.Env / docker inspect output (CWE-214).
#
# suppress=true tells cashews not to raise Redis errors back into the
# request path -- a cache outage degrades to no caching instead of 500ing
# every request. It does NOT suppress monitoring: the api healthcheck hits
# /health/ready, which runs its own authenticated probe
# (src/cache/client.check_cache_auth) straight against Redis, bypassing this
# flag and the cashews client entirely -- a failure there escalates via the
# cache_auth_failures metric and an ERROR log (F-3, CWE-754).
if [ -f /run/secrets/redis_app_pw ]; then
  REDIS_APP_PW="$(cat /run/secrets/redis_app_pw)"
  export CACHE_URL="redis://:${REDIS_APP_PW}@redis:6379/0?suppress=true"
  unset REDIS_APP_PW
fi

# F-G1 (CWE-214): AUTH_JWT_SECRET and LLM_OPENAI_API_KEY assembled from
# mounted secret files at container start, same pattern as CACHE_URL above,
# so neither sits in Config.Env / `docker inspect` output.
if [ -f /run/secrets/auth_jwt_secret ]; then
  export AUTH_JWT_SECRET="$(cat /run/secrets/auth_jwt_secret)"
fi
if [ -f /run/secrets/llm_openai_api_key ]; then
  export LLM_OPENAI_API_KEY="$(cat /run/secrets/llm_openai_api_key)"
fi

echo "Running database migrations..."
/app/.venv/bin/python scripts/provision_db.py

echo "Starting API server..."
exec /app/.venv/bin/fastapi run --host 0.0.0.0 --workers "${API_WORKERS:-1}" src/main.py
