from uuid import UUID

from pydantic import Field, SecretStr

from app.contracts.enums import Role
from app.core.schemas import RequestModel, ResponseModel


class LoginRequest(RequestModel):
    email: str = Field(min_length=3, max_length=320)
    password: SecretStr = Field(min_length=1, max_length=128)


class CurrentUserOut(ResponseModel):
    id: UUID
    email: str
    role: Role
