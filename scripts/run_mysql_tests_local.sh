#!/usr/bin/env bash
# Local MySQL test runner for pySysPass
# Runs the MySQL test suite and schema bootstrap against the local test database
# at 192.168.30.10:33306 (database: syspass).
#
# The database URL is read from the file named by PYSYSPASS_MYSQL_TEST_URL_FILE
# (default: ~/.config/pysyspass/mysql-test-url, mode 0600).
# This script refuses to run if the file is missing or not 0600.
# Tests use the existing syspass database (no CREATE DATABASE privilege needed).

set -euo pipefail

# Configuration
URL_FILE="${PYSYSPASS_MYSQL_TEST_URL_FILE:-$HOME/.config/pysyspass/mysql-test-url}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() { echo -e "${GREEN}[INFO]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*"; }

# Validate URL file
if [[ ! -f "$URL_FILE" ]]; then
    log_error "MySQL test URL file not found: $URL_FILE"
    log_error "Set PYSYSPASS_MYSQL_TEST_URL_FILE or create ~/.config/pysyspass/mysql-test-url (mode 0600)"
    exit 1
fi

# Check file permissions (must be 0600)
FILE_MODE=$(stat -c "%a" "$URL_FILE" 2>/dev/null || stat -f "%A" "$URL_FILE" 2>/dev/null)
if [[ "$FILE_MODE" != "600" ]]; then
    log_error "MySQL test URL file has incorrect permissions: $FILE_MODE (expected 600)"
    log_error "Run: chmod 600 $URL_FILE"
    exit 1
fi

# Read the URL (never echo or log it)
MYSQL_URL="$(cat "$URL_FILE")"
if [[ -z "$MYSQL_URL" ]]; then
    log_error "MySQL test URL file is empty"
    exit 1
fi

# Validate URL format
if [[ ! "$MYSQL_URL" =~ ^mysql\+pymysql:// ]]; then
    log_error "Invalid MySQL URL format (expected mysql+pymysql://...)"
    exit 1
fi

log_info "Using MySQL test URL from $URL_FILE"

cd "$PROJECT_ROOT"

# Activate virtual environment if present
if [[ -f ".venv/bin/activate" ]]; then
    source .venv/bin/activate
elif [[ -f "/srv/SCMVM/.venv-ci/bin/activate" ]]; then
    source /srv/SCMVM/.venv-ci/bin/activate
fi

# Set up environment variables for tests
# Use existing database mode (no CREATE DATABASE privilege)
export PYSYSPASS_MYSQL_TEST_URL="$MYSQL_URL"
export PYSYSPASS_MYSQL_USE_EXISTING_DB="1"

log_info "Running schema bootstrap (init_db.py)..."

# Bootstrap schema using init_db.py with DATABASE_URL set and schema guard disabled
SQLALCHEMY_SCHEMA_GUARD=false DATABASE_URL="$MYSQL_URL" /srv/SCMVM/.venv-ci/bin/python init_db.py

log_info "Running MySQL test suite..."

# Run the MySQL-specific tests
PYSYSPASS_MYSQL_TEST_URL="$PYSYSPASS_MYSQL_TEST_URL" \
PYSYSPASS_MYSQL_USE_EXISTING_DB="1" \
/srv/SCMVM/.venv-ci/bin/python -m pytest tests/test_mysql_account_references.py tests/test_mysql_readiness.py -q -rs

TEST_EXIT_CODE=$?

# Clean up test tables (but preserve the admin user if possible)
log_info "Cleaning up test tables..."

/srv/SCMVM/.venv-ci/bin/python - <<'PYEOF'
import os
import sys
sys.path.insert(0, '.')

from sqlalchemy import create_engine, text, inspect
from sqlalchemy.pool import NullPool

url = os.environ['PYSYSPASS_MYSQL_TEST_URL']
engine = create_engine(url, poolclass=NullPool)

with engine.connect() as conn:
    # Get all tables in the database
    inspector = inspect(engine)
    tables = inspector.get_table_names()
    
    # Tables to preserve (the admin user and related tables)
    # We'll drop all tables except those needed for the admin user
    # Actually, per owner: "full freedom on the syspass test database, including the admin user; no need to preserve anything there."
    # So we can drop everything.
    
    if tables:
        # Disable foreign key checks temporarily
        conn.execute(text("SET FOREIGN_KEY_CHECKS = 0"))
        for table in tables:
            conn.execute(text(f"DROP TABLE IF EXISTS `{table}`"))
        conn.execute(text("SET FOREIGN_KEY_CHECKS = 1"))
        conn.commit()
        print(f"Dropped {len(tables)} tables")
    else:
        print("No tables to clean up")
    
    # Also drop views
    views = inspector.get_view_names()
    if views:
        for view in views:
            conn.execute(text(f"DROP VIEW IF EXISTS `{view}`"))
        conn.commit()
        print(f"Dropped {len(views)} views")

print("Cleanup completed")
PYEOF

log_info "Cleanup completed"

exit $TEST_EXIT_CODE
