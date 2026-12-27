"""Building blocks for request and response schemas.

Response fields never have defaults: a default makes the field optional in the generated
TypeScript. Use `X | None` without a default for a value that can be missing.
"""

from typing import Annotated, Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


def _contains_nul(value: Any) -> bool:
    if isinstance(value, str):
        return "\x00" in value
    if isinstance(value, dict):
        return any(_contains_nul(item) for item in value.values())
    if isinstance(value, list):
        return any(_contains_nul(item) for item in value)
    return False


class RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _reject_nul(cls, data: Any) -> Any:
        """PostgreSQL cannot store U+0000, so without this check it would cause a 500."""
        if _contains_nul(data):
            raise ValueError("text must not contain NUL characters")
        return data


class ResponseModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page[T](ResponseModel):
    """Subclass this per resource so that the schema gets a readable name."""

    items: list[T]
    next_cursor: str | None  # opaque; None on the last page


class UserRef(ResponseModel):
    id: UUID
    email: str


class PageParams(RequestModel):
    """Query parameters of a list. Add filters by subclassing."""

    cursor: str | None = Field(None, max_length=512)
    limit: int = Field(50, ge=1, le=100)


Note = Annotated[str, Field(min_length=1, max_length=4000)]
RiskScoreValue = Annotated[float, Field(ge=0, le=100)]  # one decimal place
