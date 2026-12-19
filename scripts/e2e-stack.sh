#!/usr/bin/env bash
# Start (up) or remove (down) a disposable production-like stack for browser
# tests: MySQL 8, the backend image (DEBUG=false), and the nginx frontend on
# 127.0.0.1:${E2E_PORT:-18300}. Never run it against real data.
set -euo pipefail
BACKEND_IMAGE=${BACKEND_IMAGE:-pysyspass-backend:e2e}
FRONTEND_IMAGE=${FRONTEND_IMAGE:-pysyspass-frontend:e2e}
PORT=${E2E_PORT:-18300}
NET=e2e-net

case "${1:-}" in
  up)
    docker network create --subnet 172.31.91.0/24 "$NET" >/dev/null
    docker run -d --rm --name e2e-db --network "$NET" -e MYSQL_ROOT_PASSWORD=*** -e MYSQL_DATABASE=syspass -e MYSQL_USER=syspass -e MYSQL_PASSWORD=syspass -e MYSQL_ROOT_HOST=% \
      mysql:8.0@sha256:7dcddc01f13bab2f15cde676d44d01f61fc9f99fe7785e86196dfc07d358ae2b --skip-name-resolve >/dev/null
    # TCP, not the socket: MySQL's first-run init server accepts socket clients
    # only, then restarts; waiting on the socket races that restart.
    until docker exec e2e-db mysql --protocol=tcp -h127.0.0.1 -uroot -p*** -e "select 1" syspass >/dev/null 2>&1; do sleep 2; done
    # The MySQL image creates MYSQL_USER as user@localhost only. The bootstrap
    # and backend connect from container IPs, so grant syspass remote access.
    docker exec e2e-db mysql --protocol=tcp -h127.0.0.1 -uroot -p*** -e \
      "CREATE USER IF NOT EXISTS 'syspass'@'%' IDENTIFIED BY 'syspass'; GRANT ALL ON syspass.* TO 'syspass'@'%'; FLUSH PRIVILEGES;"
    # Bootstrap the disposable schema through the sanctioned path (init_db.py)
    # with schema mutation allowed, BEFORE the app starts. The backend keeps
    # SQLALCHEMY_SCHEMA_GUARD=true at startup: the guard blocks *runtime* DDL,
    # and the schema is already in place when the app starts, so
    # bootstrap_database_on_startup() is a no-op and never trips the guard.
    docker run --rm --network "$NET" \
      -e DATABASE_URL=mysql+pymysql://syspass:syspass@e2e-db:3306/syspass \
      -e SQLALCHEMY_SCHEMA_GUARD=false \
      "$BACKEND_IMAGE" python init_db.py
    # nginx proxies to the host name "backend".
    # No --rm: keep the container (and its logs) if startup fails.
    # Disposable stack: backups are published unencrypted under the explicit
    # ADR-0013 administrator exception; each plaintext archive is audited via
    # EventLog (backup.exception.unencrypted). No keyring is provisioned in CI.
    docker run -d --name backend --network "$NET" --ip 172.31.91.20 \
      -e DATABASE_URL=mysql+pymysql://root:***@e2e-db:3306/syspass -e DEBUG=false \
      -e SECRET_KEY="$(openssl rand -hex 24)" -e ENCRYPTION_KEY="$(openssl rand -hex 24)" \
      -e SYSPASS_PASSWORD_SALT="$(openssl rand -hex 30)" -e TRUSTED_PROXY_HOSTS='["172.31.91.10"]' \
      -e AUTO_INIT_DB_ON_STARTUP=true -e WEB_CONCURRENCY="${WEB_CONCURRENCY:-1}" \
      -e AUDIT_HMAC_KEY=ci-test-audit-hmac-key-for-stack-scripts \
      -e BACKUP_ALLOW_UNENCRYPTED=1 "$BACKEND_IMAGE" >/dev/null
    docker run -d --rm --name e2e-frontend --network "$NET" --ip 172.31.91.10 -p "127.0.0.1:${PORT}:8080" \
      "$FRONTEND_IMAGE" >/dev/null
    for _ in $(seq 1 90); do
      curl -sf "http://127.0.0.1:${PORT}/health/ready" >/dev/null && { echo "stack ready on :${PORT}"; exit 0; }
      sleep 2
    done
    docker logs backend 2>&1 | tail -40
    exit 1
    ;;
  down)
    docker rm -f e2e-frontend backend e2e-db >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    ;;
  *)
    echo "usage: $0 up|down" >&2
    exit 2
    ;;
esac
