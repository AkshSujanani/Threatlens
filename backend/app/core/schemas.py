"""Building blocks for request and response schemas.

Response fields never have defaults: a default makes the field optional in the generated
TypeScript. Use `X | None` without a default for a value that can be missing.
"""

from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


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
