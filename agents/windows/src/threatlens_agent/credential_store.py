"""Credential storage for the ThreatLens agent.

Named `credential_store.py` (never `secrets.py`) to avoid shadowing the stdlib `secrets` module.

On Windows, secrets are encrypted with machine-scope DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`) so an
administrator can enrol interactively while the agent later runs as SYSTEM. Because machine-scope
DPAPI can be decrypted by any local user on the machine, the restrictive file ACL limiting access
to `SYSTEM` and `Administrators` is the real access-control boundary.

On Linux (used by CI and the deterministic simulator), a `0600` file backend is provided alongside
an in-memory backend for unit tests.
"""

import json
import os
import secrets
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from uuid import UUID

CRYPTPROTECT_LOCAL_MACHINE = 0x04
CRYPTPROTECT_UI_FORBIDDEN = 0x01


@dataclass(frozen=True)
class StoredCredential:
    device_id: UUID
    kind: str
    credential: str
    server_url: str
    consent_version: str
    consented_at: str


class CredentialStore(Protocol):
    def save(self, cred: StoredCredential) -> None: ...
    def load(self) -> StoredCredential | None: ...
    def delete(self) -> None: ...
    def load_or_create_hash_key(self) -> bytes: ...


def _serialize_credential(cred: StoredCredential) -> bytes:
    payload = {
        "device_id": str(cred.device_id),
        "kind": cred.kind,
        "credential": cred.credential,
        "server_url": cred.server_url,
        "consent_version": cred.consent_version,
        "consented_at": cred.consented_at,
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def _deserialize_credential(raw: bytes) -> StoredCredential:
    data = json.loads(raw.decode("utf-8"))
    return StoredCredential(
        device_id=UUID(str(data["device_id"])),
        kind=str(data["kind"]),
        credential=str(data["credential"]),
        server_url=str(data["server_url"]),
        consent_version=str(data["consent_version"]),
        consented_at=str(data["consented_at"]),
    )


def _write_private_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(tmp_path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    os.replace(tmp_path, path)
    if sys.platform != "win32":
        os.chmod(path, 0o600)


class FileCredentialStore:
    """POSIX 0600 file-backed credential store for Linux development and simulator runs."""

    def __init__(self, credential_path: Path, hash_key_path: Path) -> None:
        self._credential_path = credential_path
        self._hash_key_path = hash_key_path

    def save(self, cred: StoredCredential) -> None:
        _write_private_file(self._credential_path, _serialize_credential(cred))

    def load(self) -> StoredCredential | None:
        if not self._credential_path.exists():
            return None
        return _deserialize_credential(self._credential_path.read_bytes())

    def delete(self) -> None:
        self._credential_path.unlink(missing_ok=True)

    def load_or_create_hash_key(self) -> bytes:
        if self._hash_key_path.exists():
            key = self._hash_key_path.read_bytes()
            if len(key) >= 32:
                return key
        key = secrets.token_bytes(32)
        _write_private_file(self._hash_key_path, key)
        return key


class InMemoryCredentialStore:
    """Mockable in-memory credential store for tests."""

    def __init__(
        self,
        initial: StoredCredential | None = None,
        hash_key: bytes | None = None,
    ) -> None:
        self._cred = initial
        self._hash_key = hash_key

    def save(self, cred: StoredCredential) -> None:
        self._cred = cred

    def load(self) -> StoredCredential | None:
        return self._cred

    def delete(self) -> None:
        self._cred = None

    def load_or_create_hash_key(self) -> bytes:
        if self._hash_key is None:
            self._hash_key = secrets.token_bytes(32)
        return self._hash_key


if sys.platform == "win32":
    import win32crypt

    def _dpapi_protect(data: bytes) -> bytes:
        # Machine-scope DPAPI MUST be paired with a SYSTEM + Administrators ACL on the file.
        # Operators should restrict %ProgramData%\ThreatLens with:
        #   icacls "%ProgramData%\ThreatLens" /inheritance:r
        #     /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
        flags = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN
        return bytes(win32crypt.CryptProtectData(data, "ThreatLensAgent", None, None, None, flags))

    def _dpapi_unprotect(blob: bytes) -> bytes:
        _desc, data = win32crypt.CryptUnprotectData(
            blob, None, None, None, CRYPTPROTECT_UI_FORBIDDEN
        )
        return bytes(data)

    class WindowsDpapiCredentialStore:
        """Machine-scope DPAPI credential store for Windows endpoints.

        NOTE: Ensure the parent directory ACL grants access only to SYSTEM and Administrators;
        DPAPI local-machine scope alone does not isolate other local accounts.
        """

        def __init__(self, credential_path: Path, hash_key_path: Path) -> None:
            self._credential_path = credential_path
            self._hash_key_path = hash_key_path

        def save(self, cred: StoredCredential) -> None:
            protected = _dpapi_protect(_serialize_credential(cred))
            _write_private_file(self._credential_path, protected)

        def load(self) -> StoredCredential | None:
            if not self._credential_path.exists():
                return None
            raw = _dpapi_unprotect(self._credential_path.read_bytes())
            return _deserialize_credential(raw)

        def delete(self) -> None:
            self._credential_path.unlink(missing_ok=True)

        def load_or_create_hash_key(self) -> bytes:
            if self._hash_key_path.exists():
                key = _dpapi_unprotect(self._hash_key_path.read_bytes())
                if len(key) >= 32:
                    return key
            key = secrets.token_bytes(32)
            _write_private_file(self._hash_key_path, _dpapi_protect(key))
            return key


def open_default_credential_store(credential_path: Path, hash_key_path: Path) -> CredentialStore:
    if sys.platform == "win32":
        return WindowsDpapiCredentialStore(credential_path, hash_key_path)
    return FileCredentialStore(credential_path, hash_key_path)  # type: ignore[unreachable]
