"""Test that the bootstrap fixture does NOT create User id=1 on SQLite.

The User id=1 row is only needed for MySQL FK enforcement (error 1452).
On SQLite, tests that count users or check for existing users should
see a clean user table after bootstrap.
"""
from app.models.account import User


def test_bootstrap_fixture_no_user_id_1_on_sqlite(db_session):
    """On SQLite, _bootstrap_test_fixtures should not create User id=1."""
    user = db_session.query(User).filter(User.id == 1).first()
    assert user is None, (
        "Bootstrap fixture should not create User id=1 on SQLite; "
        "it is only needed for MySQL FK enforcement"
    )
