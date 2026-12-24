#!/usr/bin/env bash
set -Eeuo pipefail

export NODE_ENV=production
export HUSKY=0
export CI=true
export AWS_EC2_METADATA_DISABLED=true
export SECURE_UPLOAD_ENABLED=false
export SUPPRESS_NO_CONFIG_WARNING=true
export SUPPRESS_STRICTNESS_CHECK=true
export NODE_OPTIONS="--max-old-space-size=8192"
export RAYON_NUM_THREADS=1
export UV_THREADPOOL_SIZE=2
export PORT=3100

export ADMIN_TRUSTED_ORIGIN=https://localhost:3100
export SECURE_UPLOAD_ADMIN_ORIGIN=https://localhost:3100
export EVERSHOP_HOME_URL=https://localhost:3100

echo "===== ENVIRONMENT ====="

node --version
npm --version
free -m

echo "===== INSTALL POSTGRESQL ====="

if [ ! -x /usr/lib/postgresql/16/bin/initdb ]; then
  sudo apt-get update
  sudo apt-get install -y postgresql-16
fi

export PATH="/usr/lib/postgresql/16/bin:$PATH"


DBROOT="$(mktemp -d /tmp/internship-final-db.XXXXXXXX)"

chmod 755 "$DBROOT"

mkdir "$DBROOT/socket"
sudo chown -R postgres:postgres "$DBROOT"

sudo -u postgres -- /usr/lib/postgresql/16/bin/initdb \
  -D "$DBROOT/data" \
  --auth-local=trust \
  --auth-host=scram-sha-256 \
  --encoding=UTF8 \
  --no-locale

sudo -u postgres -- tee -a "$DBROOT/data/postgresql.conf" >/dev/null <<EOF
listen_addresses = ''
unix_socket_directories = '$DBROOT/socket'
port = 55433
shared_buffers = '32MB'
max_connections = 20
EOF

sudo -u postgres -- /usr/lib/postgresql/16/bin/pg_ctl \
  -D "$DBROOT/data" \
  -l "$DBROOT/postgres.log" \
  -w start

trap 'sudo -u postgres -- /usr/lib/postgresql/16/bin/pg_ctl -D "$DBROOT/data" -m fast -w stop || true' EXIT

unset DATABASE_URL PGHOST PGPORT PGDATABASE PGUSER
unset PGPASSWORD PGSERVICE PGOPTIONS
unset DB_SSLCERT DB_SSLKEY DB_SSLROOTCERT

export DB_HOST="$DBROOT/socket"
export DB_PORT=55433
export DB_NAME=internship_final_runtime_test
export DB_USER=postgres
export DB_PASSWORD=""
export DB_SSLMODE=disable

createdb -h "$DB_HOST" \
  -p "$DB_PORT" \
  -U "$DB_USER" \
  "$DB_NAME"

CONTAINER_ENV_ARGS=()

for KEY in \
  JWT_ADMIN_SECRET \
  JWT_ADMIN_REFRESH_SECRET \
  JWT_CUSTOMER_SECRET \
  JWT_CUSTOMER_REFRESH_SECRET \
  CART_RECOVERY_TOKEN_SECRET \
  ORDER_TRACKING_TOKEN_SECRET
do
  export "$KEY=$(openssl rand -hex 48)"
  CONTAINER_ENV_ARGS+=(-e "$KEY")
done


if [ -n "${VALIDATION_CONTAINER_IMAGE:-}" ]; then
  IMAGE="$VALIDATION_CONTAINER_IMAGE"

  ARGS=(
    --network none
    --volume "$DB_HOST:$DB_HOST"
    -e NODE_ENV
    -e PORT
    -e DB_HOST
    -e DB_PORT
    -e DB_NAME
    -e DB_USER
    -e DB_PASSWORD
    -e DB_SSLMODE
    -e AWS_EC2_METADATA_DISABLED
    -e SECURE_UPLOAD_ENABLED
    -e ADMIN_TRUSTED_ORIGIN
    -e SECURE_UPLOAD_ADMIN_ORIGIN
    -e EVERSHOP_HOME_URL
    -e SUPPRESS_NO_CONFIG_WARNING
    -e SUPPRESS_STRICTNESS_CHECK
    "${CONTAINER_ENV_ARGS[@]}"
  )

  echo "===== CONTAINER MIGRATIONS ====="

  docker image inspect "$IMAGE" >/dev/null

  docker run --rm "${ARGS[@]}" \
    --entrypoint node "$IMAGE" \
    final-migration-recovery.mjs

  echo "Container Database Migrations: PASS"

  (
    NAME="internship-runtime-${GITHUB_RUN_ID:-$$}-${GITHUB_RUN_ATTEMPT:-1}"

    docker run -d --name "$NAME" \
      "${ARGS[@]}" "$IMAGE" >/dev/null

    trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT

    READY=false

    for i in $(seq 1 60); do

      test "$(docker inspect -f '{{.State.Running}}' "$NAME")" = true

      if docker exec "$NAME" node -e '
        fetch("http://127.0.0.1:3100/", {
          signal: AbortSignal.timeout(5000)
        }).then(async r => {
          const body = await r.text();
          if (r.status !== 200 || !body.trim()) {
            process.exitCode = 1;
          } else {
            console.log("Container Storefront HTTP Status: 200");
          }
        }).catch(() => { process.exitCode = 1; });
      '; then
        READY=true
        break
      fi

      sleep 2
    done

    test "$READY" = true

    echo "Docker Container HTTP Runtime: PASS"

    docker rm -f "$NAME" >/dev/null
    trap - EXIT

    echo "Test Container Cleanup: PASS"
  )

  echo "Production Deployment: NOT PERFORMED"
  exit 0
fi

echo "===== INSTALL DEPENDENCIES ====="

npm ci --include=dev \
  --ignore-scripts \
  --no-audit \
  --no-fund

echo "===== COMPILE APPLICATION ====="

npm run compile:db
npm run compile

mkdir -p config themes extensions public media

echo "===== ISOLATED MIGRATIONS ====="

node final-migration-recovery.mjs

echo "===== PRODUCTION WEBPACK BUILD ====="

npm run build

echo "===== GENERATED ARTIFACTS ====="

du -sh .evershop

find .evershop -type f -name '*.js' \
  | head -30 || true

test -n "$(find .evershop -type f -name '*.js' -print -quit)"


echo "===== ACTUAL APPLICATION HTTP RUNTIME ====="

(
  set -Eeuo pipefail

  RUNTIME_DIR="$(mktemp -d)"
  chmod 700 "$RUNTIME_DIR"

  node packages/evershop/dist/bin/start/index.js \
    > "$RUNTIME_DIR/application.log" 2>&1 &

  APP_PID=$!

  trap 'kill "$APP_PID" 2>/dev/null || true; wait "$APP_PID" 2>/dev/null || true' EXIT

  STATUS="000"

  for i in $(seq 1 60); do
    if ! kill -0 "$APP_PID" 2>/dev/null; then
      echo "Application Process: STOPPED"
      exit 1
    fi

    STATUS="$(curl --noproxy '*' \
      -s --max-time 5 \
      -o "$RUNTIME_DIR/response.html" \
      -w "%{http_code}" \
      http://127.0.0.1:3100/ || true)"

    if [ "$STATUS" = "200" ]; then
      break
    fi

    sleep 2
  done

  echo "Storefront HTTP Status: $STATUS"

  test "$STATUS" = "200"
  test -s "$RUNTIME_DIR/response.html"
  kill -0 "$APP_PID"

  echo "Application HTTP Runtime: PASS"
)


echo "===== BUILD COMMAND COMPLETED ====="
echo "Full Artifact And Runtime Verification: REQUIRED"
echo "Production Deployment: NOT PERFORMED"
