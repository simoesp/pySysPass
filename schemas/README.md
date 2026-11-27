# schemas/

SQL schema artifacts shared with the sysPass PHP application. pySysPass shares a
database with sysPass PHP, so the schema is a compatibility contract (see
[ADR-0002](https://github.com/pysyspass/pySysPass/blob/main/docs/adr/0002.md) and
[ADR-0016](docs/adr/0016-database-schema-ownership-and-migration-governance.md)).

## Canonical source

- **`dbstructure.sql`** — Canonical PHP table definitions (18 tables + 2 views +
  1 Config seed). This is the single bootstrap source loaded by
  `app/db/bootstrap.py` and replayed by Alembic revision `001_initial_syspass_schema`.

## PHP migration increments (reference-only)

The `3*.sql` files are sysPass PHP schema-migration increments shipped for
reference only:

- `30018010101.sql`
- `30018072302.sql`
- `30018072501.sql`
- `30018083001.sql`
- `30018083002.sql`
- `30018091101.sql`
- `30018092401.sql`
- `30018093001.sql`
- `30018111801.sql`
- `30018111901.sql`
- `31019012201.sql`
- `31019042701.sql`

These files are **not referenced by any Python code** and are **not applied** by
pySysPass at startup or by Alembic. pySysPass manages the schema through
`app/db/bootstrap.py` (bootstrap DDL from `dbstructure.sql`) and Alembic
revisions `001`–`005`. Treat the `3*.sql` files as informational snapshots of
the PHP side of the shared schema; do not execute them from the Python
application.

## Removed

- **`python_init.sql`** — Deleted in IMPL-018. It was legacy dead code with zero
  code references; `dbstructure.sql` is the canonical source. See ADR-0016 and
  the implementation register entry for IMPL-018.
