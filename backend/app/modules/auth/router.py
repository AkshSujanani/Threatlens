from typing import Annotated

from fastapi import APIRouter, Depends

from app.core.errors import NotImplementedYet, error_responses
from app.core.permissions import Permission, require
from app.core.security import CurrentUser
from app.modules.auth.schemas import CurrentUserOut, LoginRequest

router = APIRouter(prefix="/auth", tags=["auth"])

SignedIn = Annotated[CurrentUser, Depends(require(Permission.SESSION_USE))]


@router.post("/login", responses=error_responses(401, 403, 413, 422, 429))
def login(body: LoginRequest) -> CurrentUserOut:
    """Set the session cookie and return the user. The token itself is never returned."""
    raise NotImplementedYet


@router.get("/me", responses=error_responses(401, 429))
def get_me(user: SignedIn) -> CurrentUserOut:
    raise NotImplementedYet


@router.post("/logout", status_code=204, responses=error_responses(401, 403, 429))
def logout(user: SignedIn) -> None:
    """Revoke the session, so the old cookie stops working at once."""
    raise NotImplementedYet
