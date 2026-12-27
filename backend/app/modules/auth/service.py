"""Sign-in, sign-out and account changes. There is no `/users` API: accounts are managed with
`python -m app.cli` (R37)."""

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.contracts.enums import Role
from app.contracts.pipeline import AuditActor, AuditTarget
from app.core.audit import FAILURE, SUCCESS, write_audit
from app.core.errors import ApiError
from app.core.security import (
    SESSION_LIFETIME,
    CurrentUser,
    check_password_policy,
    create_session_token,
    hash_password,
    verify_password,
)
from app.modules.auth.models import User, UserSession

MAX_FAILED_LOGINS = 10
LOCKOUT = timedelta(minutes=15)


@dataclass(frozen=True, slots=True)
class Login:
    user: User
    token: str


def _find_user(db: Session, email: str) -> User | None:
    return db.scalars(select(User).where(func.lower(User.email) == email.strip().lower())).first()


def login(db: Session, actor: AuditActor, email: str, password: str) -> Login:
    """Open a new session, or raise the same 401 for every kind of failure. Commits either way."""
    found = _find_user(db, email)
    db.commit()  # give the connection back while the slow hash runs
    matches, new_hash = verify_password(password, found.password_hash if found else None)

    # Decide under a row lock, so that parallel guesses cannot slip past the lockout.
    user = (
        db.get(User, found.id, with_for_update=True, populate_existing=True)
        if found is not None
        else None
    )
    now = db.scalars(select(func.now())).one()
    reason = _refusal(user, matches, now)
    if user is None or reason is not None:
        # The failure is this transaction's only content, so it survives the 401.
        target = AuditTarget(type="user", id=str(user.id) if user else None)
        write_audit(db, actor, "auth.login", target, FAILURE, {"reason": reason})
        db.commit()
        raise ApiError(401, "invalid_login", "The email address or password is not correct")

    user.failed_logins = 0
    user.locked_until = None
    if new_hash is not None:
        user.password_hash = new_hash
    session = UserSession(user_id=user.id, expires_at=now + SESSION_LIFETIME)
    db.add(session)
    db.flush()
    write_audit(
        db,
        actor.model_copy(update={"type": "user", "id": str(user.id)}),
        "auth.login",
        AuditTarget(type="session", id=str(session.id)),
        SUCCESS,
        {},
    )
    db.commit()
    return Login(user, create_session_token(user.id, session.id, now))


def _refusal(user: User | None, matches: bool, now: datetime) -> str | None:
    """Return why the login fails, for the audit log only. Counts a wrong password."""
    if user is None:
        return "unknown_user"
    if not user.is_active:
        return "inactive"
    if user.locked_until is not None and user.locked_until > now:
        return "locked"  # does not extend the lock, or an attacker could hold it for ever
    if matches:
        return None
    user.failed_logins += 1
    if user.failed_logins < MAX_FAILED_LOGINS:
        return "wrong_password"
    user.failed_logins = 0
    user.locked_until = now + LOCKOUT
    return "wrong_password_now_locked"


def logout(db: Session, actor: AuditActor, user: CurrentUser) -> None:
    db.execute(
        update(UserSession)
        .where(UserSession.id == user.session_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=func.now())
    )
    target = AuditTarget(type="session", id=str(user.session_id))
    write_audit(db, actor, "auth.logout", target, SUCCESS, {})
    db.commit()


# Account changes, called by the command line. The caller commits. All raise ValueError.


def create_user(db: Session, actor: AuditActor, email: str, password: str, role: Role) -> User:
    email = email.strip()
    if not 3 <= len(email) <= 320 or email.count("@") != 1 or any(c.isspace() for c in email):
        raise ValueError("the email address is not valid")
    if _find_user(db, email) is not None:
        raise ValueError("a user with this email address already exists")
    check_password_policy(password, email)
    user = User(email=email, password_hash=hash_password(password), role=role)
    db.add(user)
    db.flush()
    write_audit(db, actor, "user.create", _user_target(user), SUCCESS, {"role": role.value})
    return user


def set_role(db: Session, actor: AuditActor, email: str, role: Role) -> User:
    """Takes effect on the user's next request, because the role is never in the token."""
    user = _lock_user(db, email)
    if user.role is role:
        return user
    if role is not Role.ADMINISTRATOR:
        _keep_an_administrator(db, user)
    detail = {"from": user.role.value, "to": role.value}
    user.role = role
    write_audit(db, actor, "user.set_role", _user_target(user), SUCCESS, detail)
    return user


def set_active(db: Session, actor: AuditActor, email: str, active: bool) -> User:
    user = _lock_user(db, email)
    if user.is_active is active:
        return user
    if not active:
        _keep_an_administrator(db, user)
        db.execute(
            update(UserSession)
            .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
            .values(revoked_at=func.now())
        )
    user.is_active = active
    action = "user.enable" if active else "user.disable"
    write_audit(db, actor, action, _user_target(user), SUCCESS, {})
    return user


def _user_target(user: User) -> AuditTarget:
    return AuditTarget(type="user", id=str(user.id))


def _lock_user(db: Session, email: str) -> User:
    # Lock every administrator too, always in the same order: two parallel demotions must not
    # each see the other administrator as the one that stays.
    db.execute(
        select(User.id).where(User.role == Role.ADMINISTRATOR).order_by(User.id).with_for_update()
    )
    found = _find_user(db, email)
    if found is None:
        raise ValueError("no user has this email address")
    db.refresh(found, with_for_update=True)
    return found


def _keep_an_administrator(db: Session, user: User) -> None:
    if user.role is not Role.ADMINISTRATOR or not user.is_active:
        return
    others = db.scalar(
        select(func.count())
        .select_from(User)
        .where(User.role == Role.ADMINISTRATOR, User.is_active, User.id != user.id)
    )
    if not others:
        raise ValueError("this is the last active administrator")
