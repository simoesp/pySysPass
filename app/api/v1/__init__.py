"""API v1 routers package."""
import app.api.v1.accounts as accounts
import app.api.v1.auth as auth
import app.api.v1.categories as categories
import app.api.v1.clients as clients
import app.api.v1.users as users
import app.api.v1.two_factor as two_factor
import app.api.v1.tags as tags
import app.api.v1.history as history
import app.api.v1.files as files
import app.api.v1.public_links as public_links
import app.api.v1.notifications as notifications
import app.api.v1.user_groups as user_groups
import app.api.v1.user_profiles as user_profiles
import app.api.v1.security as security
import app.api.v1.config_settings as config_settings
import app.api.v1.custom_fields as custom_fields
import app.api.v1.account_sharing as account_sharing
import app.api.v1.import_export as import_export
import app.api.v1.auth_tokens as auth_tokens
import app.api.v1.security_logs as security_logs
import app.api.v1.password_reset as password_reset
import app.api.v1.ldap as ldap
import app.api.v1.item_presets as item_presets
import app.api.v1.backup as backup
import app.api.v1.plugins as plugins
import app.api.v1.service_accounts as service_accounts

__all__ = [
    "accounts",
    "auth",
    "categories",
    "clients",
    "users",
    "two_factor",
    "tags",
    "history",
    "files",
    "public_links",
    "notifications",
    "user_groups",
    "user_profiles",
    "security",
    "config_settings",
    "custom_fields",
    "account_sharing",
    "import_export",
    "auth_tokens",
    "security_logs",
    "password_reset",
    "ldap",
    "item_presets",
    "backup",
    "plugins",
    "service_accounts",
]
