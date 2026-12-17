"""
Módulo de Esquemas Pydantic v2 para el Dominio de Autenticación.
"""

from pydantic import BaseModel, EmailStr, Field


# --- 2. CONTRATO DE ENTRADA: LOGIN LOCAL ---
class LoginRequest(BaseModel):
    email: EmailStr = Field(
        ...,
        description="Correo electrónico registrado del usuario",
        examples=["usuario@ejemplo.com"],
    )
    password: str = Field(
        ...,
        description="Contraseña en texto plano ingresada en el formulario",
    )


# --- 3. CONTRATO DE ENTRADA: GOOGLE OAUTH 2.0 ---
class GoogleAuthRequest(BaseModel):
    id_token: str = Field(
        ...,
        description="ID Token JWT emitido y firmado por Google",
    )


# --- 4. CONTRATO DE SALIDA: RESPUESTA DE AUTENTICACIÓN ---
class TokenResponse(BaseModel):
    access_token: str = Field(
        ...,
        description="Token de acceso firmado en formato JWT",
    )
    token_type: str = Field(
        default="bearer",
        description="Tipo de token emitido según el esquema Bearer Auth",
    )
    requires_password_setup: bool = False


class PasswordResetRequest(BaseModel):
    email: EmailStr
    recaptcha_token: str = Field(..., min_length=1)


class CompletePasswordResetRequest(BaseModel):
    token: str = Field(..., min_length=1)
    password: str = Field(..., min_length=8)


class SetPasswordRequest(BaseModel):
    password: str = Field(..., min_length=8)


class GoogleSetPasswordRequest(BaseModel):
    id_token: str = Field(..., min_length=1)
    password: str = Field(..., min_length=8)
