"""Load SQLAlchemy model modules for registry side effects.

``apply_php_mysql_table_options`` below mutates the mapped tables it can see at
call time, so every model module -- including the Alembic-owned Python extension
tables (ADR-0010 service accounts, ADR-0011 audit) -- must be imported first.
A module imported after this pass would land in ``Base.metadata`` without the
PHP MySQL engine/charset/collate options the compatibility guards require.
"""

from app.models.account import *  # noqa: F401,F403
from app.models.account_sharing import *  # noqa: F401,F403
from app.models.custom_field import *  # noqa: F401,F403
from app.models.audit import *  # noqa: F401,F403
from app.models.keyring_state import *  # noqa: F401,F403
from app.models.service_account import *  # noqa: F401,F403
from app.models.service_vault_grant import *  # noqa: F401,F403

from app.db.base import apply_php_mysql_table_options

apply_php_mysql_table_options()
