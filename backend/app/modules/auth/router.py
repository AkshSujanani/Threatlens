from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response

from app.core.audit import request_actor
from app.core.db import DbSession
from app.core.errors import error_responses
from app.core.permissions import Permission, require
from app.core.rate_limit import limit_login
from app.core.security import SESSION_COOKIE, SESSION_LIFETIME, CurrentUser
from app.modules.auth import service
from app.modules.auth.schemas import CurrentUserOut, LoginRequest

router = APIRouter(prefix="/auth", tags=["auth"])

SignedIn = Annotated[CurrentUser, Depends(require(Permission.SESSION_USE))]


@router.post(
    "/login",
    dependencies=[Depends(limit_login)],
    responses=error_responses(401, 403, 413, 422, 429),
)
def login(
    body: LoginRequest, request: Request, response: Response, db: DbSession
) -> CurrentUserOut:
    """Set the session cookie and return the user. The token itself is never returned."""
    actor = request_actor(request, "anonymous")
    result = service.login(db, actor, body.email, body.password.get_secret_value())
    response.set_cookie(
        SESSION_COOKIE,
        result.token,
        max_age=int(SESSION_LIFETIME.total_seconds()),
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )
    return CurrentUserOut.model_validate(result.user)


@router.get("/me", responses=error_responses(401, 429))
def get_me(user: SignedIn) -> CurrentUserOut:
    return CurrentUserOut.model_validate(user)


@router.post("/logout", status_code=204, responses=error_responses(401, 403, 429))
def logout(user: SignedIn, request: Request, response: Response, db: DbSession) -> None:
    """Revoke the session, so the old cookie stops working at once."""
    service.logout(db, request_actor(request, "user", user.id), user)
    # Browsers replace a cookie only when these attributes match the ones it was set with.
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
