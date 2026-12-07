import pytest
from pydantic import ValidationError

from app.core.config import Settings, settings


@pytest.mark.smoke
def test_required_configuration_is_present():
    """La aplicación cargada tiene nombre y valores no vacíos para campos obligatorios."""
    assert settings.PROJECT_NAME.strip()
    assert settings.SECRET_KEY.strip()
    assert settings.DATABASE_URL.strip()


@pytest.mark.smoke
def test_settings_load_values_from_environment(monkeypatch):
    monkeypatch.setenv("PROJECT_NAME", "Test API")
    monkeypatch.setenv("SECRET_KEY", "test-only-secret")
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+asyncpg://test:test@localhost/test",
    )
    monkeypatch.setenv("ACCESS_TOKEN_EXPIRE_MINUTES", "17")
    monkeypatch.setenv("FIRST_SUPERUSER_PASSWORD", "admin123")

    test_settings = Settings(_env_file=None)

    assert test_settings.PROJECT_NAME == "Test API"
    assert test_settings.ACCESS_TOKEN_EXPIRE_MINUTES == 17


@pytest.mark.smoke
@pytest.mark.parametrize(("value", "expected"), [("50.5", 50.5), ("100", 100.0)])
def test_partial_threshold_loads_from_environment(monkeypatch, value, expected):
    monkeypatch.setenv("PARTIAL_COMPLIANCE_THRESHOLD", value)
    test_settings = Settings(
        _env_file=None,
        SECRET_KEY="test-only-secret",
        DATABASE_URL="postgresql+asyncpg://test:test@localhost/test",
        FIRST_SUPERUSER_PASSWORD="unique-test-password",
    )
    assert test_settings.PARTIAL_COMPLIANCE_THRESHOLD == expected


@pytest.mark.smoke
@pytest.mark.parametrize("value", ["0", "-1", "100.1", "nan", "invalid"])
def test_partial_threshold_rejects_invalid_values(monkeypatch, value):
    monkeypatch.setenv("PARTIAL_COMPLIANCE_THRESHOLD", value)
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            SECRET_KEY="test-only-secret",
            DATABASE_URL="postgresql+asyncpg://test:test@localhost/test",
            FIRST_SUPERUSER_PASSWORD="unique-test-password",
        )


@pytest.mark.smoke
def test_partial_threshold_defaults_to_35(monkeypatch):
    monkeypatch.delenv("PARTIAL_COMPLIANCE_THRESHOLD", raising=False)
    test_settings = Settings(
        _env_file=None,
        SECRET_KEY="test-only-secret",
        DATABASE_URL="postgresql+asyncpg://test:test@localhost/test",
        FIRST_SUPERUSER_PASSWORD="unique-test-password",
    )
    assert test_settings.PARTIAL_COMPLIANCE_THRESHOLD == 35.0


@pytest.mark.smoke
@pytest.mark.parametrize(
    "missing_field",
    ["SECRET_KEY", "DATABASE_URL", "FIRST_SUPERUSER_PASSWORD"],
)
def test_settings_reject_missing_required_values(monkeypatch, missing_field):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("FIRST_SUPERUSER_PASSWORD", raising=False)
    supplied = {
        "SECRET_KEY": "test-only-secret",
        "DATABASE_URL": "postgresql+asyncpg://test:test@localhost/test",
        "FIRST_SUPERUSER_PASSWORD": "unique-test-password",
    }
    supplied.pop(missing_field)

    with pytest.raises(ValidationError):
        Settings(_env_file=None, **supplied)


@pytest.mark.smoke
@pytest.mark.parametrize(
    "password",
    [
        "password123",
        "replace-with-a-unique-password-of-at-least-8-characters",
        "short",
    ],
)
def test_settings_rejects_weak_or_placeholder_superuser_password(password):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            SECRET_KEY="test-only-secret",
            DATABASE_URL="postgresql+asyncpg://test:test@localhost/test",
            FIRST_SUPERUSER_PASSWORD=password,
        )


@pytest.mark.smoke
def test_settings_rejects_default_superuser_password_in_production():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            SECRET_KEY="test-only-secret",
            DATABASE_URL="postgresql+asyncpg://test:test@localhost/test",
            FIRST_SUPERUSER_PASSWORD="admin123",
        )


@pytest.mark.smoke
def test_settings_allows_eight_character_superuser_password_in_development():
    test_settings = Settings(
        _env_file=None,
        ENVIRONMENT="development",
        SECRET_KEY="test-only-secret",
        DATABASE_URL="postgresql+asyncpg://test:test@localhost/test",
        FIRST_SUPERUSER_PASSWORD="admin123",
    )

    assert test_settings.FIRST_SUPERUSER_PASSWORD == "admin123"
