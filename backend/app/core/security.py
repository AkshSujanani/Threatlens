"""Who is calling: passwords, session tokens and agent credentials.

User routes accept only the session cookie and agent routes accept only the bearer credential.
"""

import hashlib
import hmac
import secrets
import threading
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Annotated, Any
from uuid import UUID

import jwt
from fastapi import Request, Security
from fastapi.security import APIKeyCookie, HTTPAuthorizationCredentials, HTTPBearer
from pwdlib import PasswordHash
from sqlalchemy import func, select, update

from app.contracts.enums import DeviceKind, DeviceStatus, Role
from app.core import rate_limit
from app.core.config import get_settings
from app.core.db import DbSession
from app.core.errors import ApiError
from app.modules.auth.models import User, UserSession
from app.modules.devices.models import AgentCredential, Device

SESSION_COOKIE = "__Host-Http-tl_session"
SESSION_LIFETIME = timedelta(hours=8)

session_cookie = APIKeyCookie(name=SESSION_COOKIE, scheme_name="SessionCookie", auto_error=False)
agent_bearer = HTTPBearer(scheme_name="AgentCredential", auto_error=False)


@dataclass(frozen=True, slots=True)
class CurrentUser:
    """A signed-in user. `role` is read from the database on every request, never from the JWT."""

    id: UUID
    email: str
    role: Role
    session_id: UUID


@dataclass(frozen=True, slots=True)
class CurrentAgent:
    """The device behind an agent credential."""

    device_id: UUID
    credential_id: UUID
    kind: DeviceKind


# Passwords (NIST SP 800-63B-4: length and a blocklist, no composition rules)

MIN_PASSWORD_LENGTH = 15
MAX_PASSWORD_LENGTH = 128

# Only entries that pass the length check matter. Repeated units such as "passwordpassword" are
# rejected by a rule below, so they are not listed. Compared after removing case and spaces.
COMMON_PASSWORDS = frozenset(
    {
        "0123456789abcdef",
        "1234567890123456",
        "123456789012345",
        "1234567890qwerty",
        "12345678910111213",
        "123456789abcdef",
        "1q2w3e4r5t6y7u8i",
        "1q2w3e4r5t6y7u8i9o",
        "1q2w3e4r5t6y7u8i9o0p",
        "1qaz2wsx3edc4rfv",
        "1qaz2wsx3edc4rfv5tgb",
        "abcdefghijklmno",
        "abcdefghijklmnop",
        "abcdefghijklmnopqrstuvwxyz",
        "administrator123",
        "administrator1234",
        "changemechangeme1",
        "changethispassword",
        "correcthorsebatterystaple",
        "iloveyouforever",
        "letmeinletmein1",
        "mypasswordispassword",
        "password12345678",
        "password123456789",
        "password1234567890",
        "passwordpassword1",
        "qazwsxedcrfvtgb",
        "qazwsxedcrfvtgbyhnujm",
        "qwertyuiop12345",
        "qwertyuiop123456",
        "qwertyuiop1234567890",
        "qwertyuiopasdfg",
        "qwertyuiopasdfgh",
        "qwertyuiopasdfghjkl",
        "qwertyuiopasdfghjklzxcvbnm",
        "thisismypassword",
        "threatlens12345",
        "threatlenspassword",
    }
)

_password_hash = PasswordHash.recommended()  # Argon2id
# Each hash takes 64 MiB, and FastAPI runs up to 40 requests at once.
_hash_slots = threading.Semaphore(4)


def _normalize(password: str) -> str:
    """One user can type the same accented character as different code points."""
    return unicodedata.normalize("NFC", password)


def check_password_policy(password: str, email: str) -> None:
    """Raise ValueError when a new password is not acceptable. Runs before any hashing."""
    password = _normalize(password)
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"the password must have at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"the password must have at most {MAX_PASSWORD_LENGTH} characters")
    simple = "".join(password.casefold().split())
    repeats_a_shorter_unit = simple in (simple + simple)[1:-1]
    if repeats_a_shorter_unit or simple in COMMON_PASSWORDS or simple == email.casefold():
        raise ValueError("the password is too common or too easy to guess")


def hash_password(password: str) -> str:
    with _hash_slots:
        return _password_hash.hash(_normalize(password))


@lru_cache(maxsize=1)
def dummy_password_hash() -> str:
    """Checked for unknown users, so that they take as long as known ones."""
    return hash_password(secrets.token_urlsafe(32))


def verify_password(password: str, stored_hash: str | None) -> tuple[bool, str | None]:
    """Return whether it matches, and a new hash if the stored one uses outdated settings.

    Pass None when the user does not exist.
    """
    target = stored_hash or dummy_password_hash()
    if len(password) > MAX_PASSWORD_LENGTH:
        return False, None
    with _hash_slots:
        matches, new_hash = _password_hash.verify_and_update(_normalize(password), target)
    if stored_hash is None:
        return False, None
    return matches, new_hash


# User sessions

_JWT_ALGORITHM = "HS256"
_JWT_ISSUER = "threatlens"
_JWT_AUDIENCE = "threatlens-web"
_jwt = jwt.PyJWT(options={"enforce_minimum_key_length": True})


def create_session_token(user_id: UUID, session_id: UUID, issued_at: datetime) -> str:
    claims = {
        "iss": _JWT_ISSUER,
        "aud": _JWT_AUDIENCE,
        "sub": str(user_id),
        "sid": str(session_id),
        "iat": issued_at,
        "exp": issued_at + SESSION_LIFETIME,
    }
    return _jwt.encode(claims, get_settings().jwt_secret.get_secret_value(), _JWT_ALGORITHM)


def _read_session_token(token: str) -> tuple[UUID, UUID] | None:
    """Return the user ID and session ID of a valid token."""
    try:
        claims: dict[str, Any] = _jwt.decode(
            token,
            get_settings().jwt_secret.get_secret_value(),
            algorithms=[_JWT_ALGORITHM],
            issuer=_JWT_ISSUER,
            audience=_JWT_AUDIENCE,
            options={"require": ["iss", "aud", "sub", "sid", "iat", "exp"]},
        )
        return UUID(claims["sub"]), UUID(claims["sid"])
    except jwt.InvalidTokenError, ValueError, TypeError, AttributeError:
        return None


def _not_signed_in() -> ApiError:
    return ApiError(401, "not_authenticated", "Sign in to continue")


def current_user(
    request: Request, db: DbSession, token: Annotated[str | None, Security(session_cookie)]
) -> CurrentUser:
    """Return the user behind a live session, or raise 401."""
    ids = _read_session_token(token) if token else None
    if ids is None:
        raise _not_signed_in()
    user_id, session_id = ids
    row = db.execute(
        select(User.email, User.role)
        .join(UserSession, UserSession.user_id == User.id)
        .where(
            User.id == user_id,
            User.is_active,
            UserSession.id == session_id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > func.now(),
        )
    ).one_or_none()
    # End the transaction that the query began, so that handlers may call `db.begin()`.
    db.commit()
    if row is None:
        raise _not_signed_in()
    request.state.user_id = user_id  # read when a denied request is audited
    rate_limit.DASHBOARD.hit(str(user_id))
    return CurrentUser(id=user_id, email=row.email, role=row.role, session_id=session_id)


# One-time and long-lived random secrets. They have 256 bits, so a fast hash is enough.

ENROLMENT_TOKEN_PREFIX = "tle"  # noqa: S105 - not a secret
CREDENTIAL_PREFIX = "tld"


def hash_token(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def new_enrolment_token() -> str:
    return f"{ENROLMENT_TOKEN_PREFIX}_{secrets.token_urlsafe(32)}"


def new_credential_secret() -> str:
    return secrets.token_urlsafe(32)


def format_credential(credential_id: UUID, secret: str) -> str:
    return f"{CREDENTIAL_PREFIX}_{credential_id}_{secret}"


def parse_credential(credential: str) -> tuple[UUID, str] | None:
    """Split `tld_<credential_id>_<secret>`. About half of all secrets contain `_` (R43)."""
    parts = credential.split("_", 2)
    if len(parts) != 3 or parts[0] != CREDENTIAL_PREFIX or not parts[2]:
        return None
    try:
        return UUID(parts[1]), parts[2]
    except ValueError:
        return None


# Writing on every request would add a row version per event batch for no benefit.
_LAST_USED_PRECISION = timedelta(minutes=1)


def current_agent(
    request: Request,
    db: DbSession,
    credential: Annotated[HTTPAuthorizationCredentials | None, Security(agent_bearer)],
) -> CurrentAgent:
    """Return the device behind an unrevoked `tld_` credential, or raise 401."""
    denied = ApiError(
        401,
        "invalid_credential",
        "The agent credential is not valid",
        headers={"WWW-Authenticate": "Bearer"},
    )
    parsed = parse_credential(credential.credentials) if credential else None
    if parsed is None:
        raise denied
    credential_id, secret = parsed
    row = db.execute(
        select(
            AgentCredential.secret_hash,
            AgentCredential.revoked_at,
            AgentCredential.last_used_at,
            Device.id,
            Device.kind,
            Device.status,
        )
        .join(Device, Device.id == AgentCredential.device_id)
        .where(AgentCredential.id == credential_id)
    ).one_or_none()
    if (
        row is None
        or not hmac.compare_digest(hash_token(secret), row.secret_hash)
        or row.revoked_at is not None
        or row.status is not DeviceStatus.ACTIVE
    ):
        db.rollback()
        raise denied
    rate_limit.AGENT.hit(f"{credential_id}:{request.url.path}")
    if row.last_used_at is None or datetime.now(UTC) - row.last_used_at > _LAST_USED_PRECISION:
        db.execute(
            update(AgentCredential)
            .where(AgentCredential.id == credential_id)
            .values(last_used_at=func.now())
        )
    # End the transaction, so that handlers may call `db.begin()`.
    db.commit()
    return CurrentAgent(device_id=row.id, credential_id=credential_id, kind=row.kind)
