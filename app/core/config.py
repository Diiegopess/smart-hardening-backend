import re
from typing import Literal

from pydantic import Field, ValidationInfo, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Configuración global de la aplicación cargada desde variables de entorno."""

    # --- Proyecto ---
    PROJECT_NAME: str = "Smart Hardening API"
    API_V1_STR: str = "/api/v1"
    ENVIRONMENT: str = "development"
    HARDENING_PRESENTATION_LOCALE: str = "es-CO"

    # Orígenes CORS permitidos (Formato de lista JSON)
    BACKEND_CORS_ORIGINS: list[str] = ["http://localhost:5173", "http://localhost:5174"]

    # Métodos HTTP permitidos para las rutas CRUD y Auth
    CORS_ALLOWED_METHODS: list[str] = [
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "OPTIONS",  # Requerido por el navegador para el preflight de CORS
    ]

    # Cabeceras confirmadas por apiClient.ts
    CORS_ALLOWED_HEADERS: list[str] = [
        "Content-Type",     # Confirmado en la definición de axios.create()
        "Authorization",    # Confirmado en el interceptor con getAuthToken()
        "Accept",
        "X-Requested-With",
    ]

    # --- Seguridad y JWT ---
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    AUTH_REFRESH_COOKIE_NAME: str = "smart_hardening_refresh_token"
    AUTH_REFRESH_COOKIE_SECURE: bool = False
    AUTH_REFRESH_COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"

    # --- Base de Datos Relacional (PostgreSQL) ---
    DATABASE_URL: str

    # --- Base de Datos en Memoria (Redis) ---
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_POOL_SIZE: int = 20

    # --- Integraciones FortiGate ---
    FORTINET_VERIFY_SSL: bool = True
    FORTINET_CA_BUNDLE: str | None = None

    # --- Broker de Eventos ---
    BROKER_TYPE: str = "REDIS"
    AUTH_STREAM_NAME: str = "stream:auth_events"
    SYSTEM_STREAM_NAME: str = "stream:system_events"
    
    # Grupos de Consumidores
    USERS_CONSUMER_GROUP: str = "users_service_group"
    AUDIT_CONSUMER_GROUP: str = "audit_service_group"

    # --- Autenticación Externa ---
    GOOGLE_CLIENT_ID: str = ""
    ALLOWED_EMAIL_DOMAINS: list[str] = ["gammaingenieros.com"]

    # --- Correo de configuración de cuentas ---
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USERNAME: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM_EMAIL: str = ""
    SMTP_USE_SSL: bool = False
    SMTP_USE_STARTTLS: bool = True
    FRONTEND_URL: str = "http://localhost:5173"
    PASSWORD_SETUP_TOKEN_EXPIRE_MINUTES: int = Field(default=60 * 24, gt=0)
    PASSWORD_RESET_TOKEN_EXPIRE_MINUTES: int = Field(default=60, gt=0)
    RECAPTCHA_V2_SECRET_KEY: str = ""

    # --- Superusuario Inicial (Seeding) ---
    FIRST_SUPERUSER_EMAIL: str = "admin@example.com"
    FIRST_SUPERUSER_PASSWORD: str = Field(min_length=8)
    FIRST_SUPERUSER_FULL_NAME: str = "Administrador del Sistema"

    @field_validator("FIRST_SUPERUSER_PASSWORD")
    @classmethod
    def validate_first_superuser_password(
        cls,
        value: str,
        info: ValidationInfo,
    ) -> str:
        password = value.strip()
        environment = info.data.get("ENVIRONMENT", "development").lower()
        if len(password) < 8 or password.lower() in {
            "password123",
            "changeme",
            "change-me",
            "replace-with-a-unique-password-of-at-least-8-characters",
        }:
            raise ValueError(
                "FIRST_SUPERUSER_PASSWORD must be a non-placeholder password of at least 8 characters."
            )
        if password.lower() == "admin123" and environment == "production":
            raise ValueError(
                "The default development superuser password cannot be used in production."
            )
        return password

    @field_validator("FORTINET_VERIFY_SSL")
    @classmethod
    def require_fortinet_tls_in_production(
        cls,
        value: bool,
        info: ValidationInfo,
    ) -> bool:
        environment = str(info.data.get("ENVIRONMENT", "development")).strip().lower()
        if not value and environment in {"prod", "production"}:
            raise ValueError("FORTINET_VERIFY_SSL must be enabled in production.")
        return value

    @field_validator("AUTH_REFRESH_COOKIE_SECURE")
    @classmethod
    def require_secure_refresh_cookie_in_production(
        cls,
        value: bool,
        info: ValidationInfo,
    ) -> bool:
        environment = str(info.data.get("ENVIRONMENT", "development")).strip().lower()
        if not value and environment in {"prod", "production"}:
            raise ValueError("AUTH_REFRESH_COOKIE_SECURE must be enabled in production.")
        return value

    @field_validator("AUTH_REFRESH_COOKIE_SAMESITE")
    @classmethod
    def require_secure_cookie_for_cross_site(
        cls,
        value: Literal["lax", "strict", "none"],
        info: ValidationInfo,
    ) -> Literal["lax", "strict", "none"]:
        if value == "none" and not info.data.get("AUTH_REFRESH_COOKIE_SECURE", False):
            raise ValueError("AUTH_REFRESH_COOKIE_SECURE must be enabled when SameSite is none.")
        return value

    @field_validator("ALLOWED_EMAIL_DOMAINS")
    @classmethod
    def normalize_allowed_email_domains(cls, domains: list[str]) -> list[str]:
        normalized = {
            domain.strip().lower().lstrip("@")
            for domain in domains
            if domain.strip().lstrip("@")
        }
        if not normalized:
            raise ValueError("ALLOWED_EMAIL_DOMAINS debe incluir al menos un dominio.")
        return sorted(normalized)

    @field_validator("HARDENING_PRESENTATION_LOCALE")
    @classmethod
    def validate_hardening_presentation_locale(cls, value: str) -> str:
        normalized = value.strip()
        if not re.fullmatch(r"[a-z]{2}(?:-[A-Z]{2})?", normalized):
            raise ValueError(
                "HARDENING_PRESENTATION_LOCALE debe tener formato xx o xx-YY."
            )
        return normalized

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()