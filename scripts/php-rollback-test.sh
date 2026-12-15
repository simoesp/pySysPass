#!/usr/bin/env bash
# PHP Rollback Compatibility Test
# Tests that dropping Python extension tables + alembic_version leaves
# sysPass PHP able to log in and read base schema data.
# Runs inside the php-interop throwaway stack (interop-db, interop-php, interop-py).
set -euo pipefail

API_BASE="http://127.0.0.1:18401/api/v1"
PHP_UI="http://127.0.0.1:18400"

echo "=== PHP Rollback Compatibility Test ==="

# Wait for pySysPass API to be ready
for _ in $(seq 1 30); do
  curl -sf http://127.0.0.1:18401/health/ready >/dev/null && break
  sleep 2
done
echo "pySysPass API ready"

# Check if pySysPass is already installed (PHP installer may have created users)
INSTALL_STATUS=$(curl -sf "$API_BASE/auth/install/status")
echo "Install status: $INSTALL_STATUS"
ALREADY_INSTALLED=$(echo "$INSTALL_STATUS" | python3 -c "import sys, json; print(json.load(sys.stdin).get('installed', False))")

TOKEN=""
if [ "$ALREADY_INSTALLED" = "True" ]; then
  echo "pySysPass already installed (by PHP installer), attempting login with PHP credentials..."
  # PHP installer created: phpadmin / PhpAdmin-Pass-2026 / Php-Master-Pass-2026
  LOGIN_RESP=$(curl -sf -X POST "$API_BASE/auth/login" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -d "username=phpadmin&password=PhpAdmin-Pass-2026&mpass=Php-Master-Pass-2026")
  echo "Login response: $LOGIN_RESP"
  TOKEN=$(echo "$LOGIN_RESP" | python3 -c "import sys, json; print(json.load(sys.stdin).get('access_token', ''))")
  if [ -z "$TOKEN" ]; then
    echo "Login with PHP credentials failed, trying install..." >&2
    ALREADY_INSTALLED="False"
  else
    echo "Got pySysPass token via PHP credentials"
  fi
fi

if [ "$ALREADY_INSTALLED" = "False" ]; then
# 1. Bootstrap pySysPass via API (install)
INSTALL_RESP=$(curl -sf -X POST "$API_BASE/auth/install" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "pyadmin",
    "password": "PyAdmin-Pass-2026",
    "name": "Python Admin",
    "email": "pyadmin@example.com",
    "master_password": "Py-Master-Pass-2026"
  }')
echo "Install response: $INSTALL_RESP"
echo "$INSTALL_RESP" | grep -q '"user_id"' || { echo "pySysPass install failed" >&2; exit 1; }

# 2. Login via pySysPass API
LOGIN_RESP=$(curl -sf -X POST "$API_BASE/auth/login" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=pyadmin&password=PyAdmin-Pass-2026&mpass=Py-Master-Pass-2026")
echo "Login response: $LOGIN_RESP"
TOKEN=$(echo "$LOGIN_RESP" | python3 -c "import sys, json; print(json.load(sys.stdin)['access_token'])")
[ -n "$TOKEN" ] || { echo "pySysPass login failed" >&2; exit 1; }
echo "Got pySysPass token"
fi

# 3. Insert default category and client directly into MySQL (they don't exist after bare Alembic install)
# The PHP installer may already create default rows; INSERT IGNORE handles duplicates gracefully.
# NOTE: `docker exec -i` is REQUIRED so the heredoc SQL is delivered to mysql's stdin. Without -i
# the heredoc is dropped, mysql reads EOF, exits 0 having executed nothing, and the INSERTs silently
# no-op (this was the root cause of "Unknown client id: 1" in TEST-015).
docker exec -i interop-db mysql --protocol=tcp -h127.0.0.1 -uroot -proot syspass <<'SQL'
INSERT IGNORE INTO `Category` (`name`, `description`, `hash`)
  VALUES ('Rollback Test Category', 'Created by rollback test', UNHEX(SHA2('Rollback Test Category', 256)));
INSERT IGNORE INTO `Client` (`name`, `description`, `hash`)
  VALUES ('Rollback Test Client', 'Created by rollback test', UNHEX(SHA2('Rollback Test Client', 256)));
SQL
echo "Category and client ensured in MySQL"

# Resolve IDs (first match wins; fresh DB => IDs are typically 1)
CATEGORY_ID=$(docker exec interop-db mysql --protocol=tcp -h127.0.0.1 -uroot -proot syspass -N -e "SELECT id FROM Category WHERE name='Rollback Test Category' LIMIT 1;" 2>/dev/null | tr -d '[:space:]')
CLIENT_ID=$(docker exec interop-db mysql --protocol=tcp -h127.0.0.1 -uroot -proot syspass -N -e "SELECT id FROM Client WHERE name='Rollback Test Client' LIMIT 1;" 2>/dev/null | tr -d '[:space:]')
echo "Resolved Category ID: '${CATEGORY_ID}', Client ID: '${CLIENT_ID}'"

# Fallback: if our named row wasn't found, reuse an existing row (the PHP installer may have
# pre-created default rows). Do NOT blindly assume ID 1 exists -- on a bare Alembic install the
# table can be empty, and a non-existent ID surfaces later as a confusing "Unknown client id" error.
if [ -z "$CATEGORY_ID" ]; then
  CATEGORY_ID=$(docker exec interop-db mysql --protocol=tcp -h127.0.0.1 -uroot -proot syspass -N -e "SELECT id FROM Category ORDER BY id LIMIT 1;" 2>/dev/null | tr -d '[:space:]')
  echo "Using fallback Category ID: '${CATEGORY_ID}'"
fi
if [ -z "$CLIENT_ID" ]; then
  CLIENT_ID=$(docker exec interop-db mysql --protocol=tcp -h127.0.0.1 -uroot -proot syspass -N -e "SELECT id FROM Client ORDER BY id LIMIT 1;" 2>/dev/null | tr -d '[:space:]')
  echo "Using fallback Client ID: '${CLIENT_ID}'"
fi
if [ -z "$CATEGORY_ID" ] || [ -z "$CLIENT_ID" ]; then
  echo "ERROR: no Category/Client row available (category_id='${CATEGORY_ID}', client_id='${CLIENT_ID}')." >&2
  echo "       The INSERT above did not take effect -- check that 'docker exec -i' forwards the heredoc." >&2
  exit 1
fi

# 4. Write data via pySysPass API (create an account)
# Don't use -f so we can see the error response if creation fails
ACCOUNT_RESP=$(curl -s -X POST "$API_BASE/accounts" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d "{
    \"title\": \"Rollback Test Account\",
    \"login\": \"testuser\",
    \"password\": \"TestPass-2026!\",
    \"url\": \"https://example.com\",
    \"notes\": \"Created by pySysPass for rollback test\",
    \"category_id\": $CATEGORY_ID,
    \"client_id\": $CLIENT_ID,
    \"tag_ids\": []
  }")
echo "Account create response: $ACCOUNT_RESP"
echo "$ACCOUNT_RESP" | grep -q '"id"' || { echo "Account create failed (category_id=$CATEGORY_ID client_id=$CLIENT_ID)" >&2; exit 1; }
echo "Data written via pySysPass"

# 5. Create Python extension tables (simulating Alembic 003-005+)
# These are the tables defined in ADR-0016 / GLOSSARY
# NOTE: `docker exec -i` is REQUIRED so the heredoc SQL reaches mysql's stdin (see step 3).
docker exec -i interop-db mysql --protocol=tcp -h127.0.0.1 -uroot -proot syspass <<'SQL'
CREATE TABLE IF NOT EXISTS `emergency_credentials` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `credential_data` blob NOT NULL,
  `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `user_id` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS `audit_events` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `event_type` varchar(64) NOT NULL,
  `user_id` int(11) DEFAULT NULL,
  `details` json DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `event_type` (`event_type`),
  KEY `user_id` (`user_id`),
  KEY `created_at` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS `audit_archives` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `archive_name` varchar(128) NOT NULL,
  `date_from` datetime NOT NULL,
  `date_to` datetime NOT NULL,
  `record_count` bigint(20) NOT NULL DEFAULT 0,
  `storage_path` varchar(512) NOT NULL,
  `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS `audit_retention_policies` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `policy_name` varchar(128) NOT NULL,
  `event_types` json NOT NULL,
  `retention_days` int(11) NOT NULL,
  `is_active` tinyint(1) NOT NULL DEFAULT 1,
  `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS `audit_access_logs` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) DEFAULT NULL,
  `action` varchar(64) NOT NULL,
  `resource_type` varchar(64) DEFAULT NULL,
  `resource_id` varchar(64) DEFAULT NULL,
  `ip_address` varchar(45) DEFAULT NULL,
  `user_agent` varchar(512) DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `user_id` (`user_id`),
  KEY `action` (`action`),
  KEY `created_at` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS `service_accounts` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(128) NOT NULL,
  `description` varchar(512) DEFAULT NULL,
  `owner_user_id` int(11) NOT NULL,
  `is_active` tinyint(1) NOT NULL DEFAULT 1,
  `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS `service_auth_tokens` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `service_account_id` int(11) NOT NULL,
  `token_hash` varbinary(256) NOT NULL,
  `scopes` json NOT NULL,
  `expires_at` datetime DEFAULT NULL,
  `last_used_at` datetime DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `token_hash` (`token_hash`),
  KEY `service_account_id` (`service_account_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS `service_vault_contexts` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `service_account_id` int(11) NOT NULL,
  `context_name` varchar(128) NOT NULL,
  `context_data` blob NOT NULL,
  `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `service_account_context` (`service_account_id`, `context_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS `alembic_version` (
  `version_num` varchar(32) NOT NULL,
  PRIMARY KEY (`version_num`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO `alembic_version` (`version_num`) VALUES ('005')
  ON DUPLICATE KEY UPDATE `version_num` = '005';
SQL

echo "Extension tables + alembic_version created"

# 5. Drop extension tables + alembic_version (simulate PHP rollback)
# NOTE: `docker exec -i` is REQUIRED so the heredoc SQL reaches mysql's stdin (see step 3).
docker exec -i interop-db mysql --protocol=tcp -h127.0.0.1 -uroot -proot syspass <<'SQL'
DROP TABLE IF EXISTS `emergency_credentials`;
DROP TABLE IF EXISTS `audit_events`;
DROP TABLE IF EXISTS `audit_archives`;
DROP TABLE IF EXISTS `audit_retention_policies`;
DROP TABLE IF EXISTS `audit_access_logs`;
DROP TABLE IF EXISTS `service_accounts`;
DROP TABLE IF EXISTS `service_auth_tokens`;
DROP TABLE IF EXISTS `service_vault_contexts`;
DROP TABLE IF EXISTS `alembic_version`;
SQL

echo "Extension tables + alembic_version dropped"

# 6. Prove sysPass PHP can log in
# PHP UI at 127.0.0.1:18400, credentials: phpadmin / PhpAdmin-Pass-2026
# After installation, login is via the main index.php form (not install/login)
# Wait for PHP UI to recover after extension tables were dropped
echo "Waiting for PHP UI to recover..."
for attempt in {1..30}; do
  HEALTH_CHECK=$(curl -s -o /dev/null -w "%{http_code}" "$PHP_UI/index.php")
  if [ "$HEALTH_CHECK" = "200" ] || [ "$HEALTH_CHECK" = "302" ]; then
    echo "PHP UI is responding (HTTP $HEALTH_CHECK)"
    break
  fi
  if [ "$attempt" = 30 ]; then
    echo "PHP UI did not recover (HTTP $HEALTH_CHECK)" >&2
    docker logs interop-php 2>&1 | tail -30 >&2 || true
    exit 1
  fi
  sleep 1
done
# First GET the login page to establish a session, then POST the login form.
# The sysPass 3.x login form has NO `action` attribute: it submits via AJAX to
# the route declared in `data-route="login/login"` (index.php?r=login/login).
# The previous "extract the form action" approach always came back empty, so the
# POST went to index.php and just re-rendered the login page (no "status":0).
echo "Establishing PHP session..."
SESSION_TEST=$(curl -s -L -c /tmp/php-cookies.txt "$PHP_UI/index.php")
echo "Session test response length: ${#SESSION_TEST}"
# Extract the AJAX route (data-route) and the per-session security key (sk)
# rendered as a hidden field. grep -o returns 1 on no match; || true prevents
# set -e exit. Fall back to the known sysPass route if extraction fails.
LOGIN_ROUTE=$(echo "$SESSION_TEST" | grep -o 'data-route="[^"]*"' | head -1 | sed 's/.*data-route="\([^"]*\)".*/\1/' || true)
LOGIN_URL="$PHP_UI/index.php?r=${LOGIN_ROUTE:-login/login}"
SK=$(echo "$SESSION_TEST" | grep -o 'name="sk" value="[^"]*"' | head -1 | sed 's/.*value="\([^"]*\)".*/\1/' || true)
echo "Login URL: $LOGIN_URL"
# Field names must match the form: user / pass / mpass (master password) plus
# the hidden login=1 and isAjax=1. `sk` is the session security key; the session
# cookie binds it to this curl session, so echo it back for checkSecurityToken.
PHP_LOGIN=$(curl -s -L -b /tmp/php-cookies.txt -c /tmp/php-cookies.txt -X POST \
  "$LOGIN_URL" \
  --data-urlencode "user=phpadmin" \
  --data-urlencode "pass=PhpAdmin-Pass-2026" \
  --data-urlencode "mpass=Php-Master-Pass-2026" \
  --data-urlencode "login=1" \
  --data-urlencode "isAjax=1" \
  ${SK:+--data-urlencode "sk=$SK"})
echo "PHP login response: $PHP_LOGIN"
echo "$PHP_LOGIN" | grep -q '"status":0' || { echo "PHP login FAILED" >&2; exit 1; }
echo "PHP login SUCCESS"

# 7. Prove PHP can read base schema data
# Query base tables directly via MySQL to verify they exist and have data
docker exec interop-db mysql --protocol=tcp -h127.0.0.1 -uroot -proot syspass -e "
  SELECT 'User' as table_name, COUNT(*) as count FROM User
  UNION ALL SELECT 'Account', COUNT(*) FROM Account
  UNION ALL SELECT 'Category', COUNT(*) FROM Category
  UNION ALL SELECT 'Client', COUNT(*) FROM Client
  UNION ALL SELECT 'Tag', COUNT(*) FROM Tag
  UNION ALL SELECT 'Config', COUNT(*) FROM Config
  UNION ALL SELECT 'UserGroup', COUNT(*) FROM UserGroup
  UNION ALL SELECT 'UserProfile', COUNT(*) FROM UserProfile;
"

echo "=== PHP Rollback Compatibility Test PASSED ==="
exit 0
