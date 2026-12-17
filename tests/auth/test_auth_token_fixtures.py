from uuid import uuid4

from app.core.security import decode_token


def test_admin_token_fixture_sets_user_and_admin_role(admin_token):
    user_id = uuid4()

    payload = decode_token(admin_token(user_id))

    assert payload["sub"] == str(user_id)
    assert payload["role"] == "ADMIN"
    assert payload["roles"] == ["ADMIN"]
    assert payload["type"] == "access"


def test_tecnico_token_fixture_sets_user_role_and_client(tecnico_token):
    user_id = uuid4()
    client_id = uuid4()

    payload = decode_token(tecnico_token(user_id, client_id))

    assert payload["sub"] == str(user_id)
    assert payload["role"] == "TECHNICIAN"
    assert payload["roles"] == ["TECHNICIAN"]
    assert payload["client_id"] == str(client_id)
    assert payload["type"] == "access"
