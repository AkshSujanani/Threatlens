import threading
import time
from typing import Any

import pytest

from app.core import security
from app.core.security import check_password_policy, hash_password, verify_password

EMAIL = "someone.long@example.com"


@pytest.mark.parametrize(
    "password",
    [
        "x7!Kq9#mZ2$wLp",  # 14 characters: length matters, not composition
        "k3" + "j" * 127,
        "administrator1234",
        "QwertyUIOPasdfgh",  # listed, whatever the case
        "correct horse battery staple",  # listed without spaces
        "passwordpassword",
        "aaaaaaaaaaaaaaaaaaaa",
        "abc123abc123abc123",
        EMAIL,
    ],
)
def test_weak_password_is_rejected(password: str) -> None:
    with pytest.raises(ValueError, match="password"):
        check_password_policy(password, EMAIL)


@pytest.mark.parametrize("password", ["quiet river 42!", "z" + "ab" * 63 + "q", "długie hasło ąęć"])
def test_length_bounds_are_inclusive_and_need_no_composition(password: str) -> None:
    assert len(password) in {15, 16, 128}
    check_password_policy(password, EMAIL)


def test_hash_is_argon2id_and_normalizes_unicode() -> None:
    stored = hash_password("pássword phrase 1")
    assert stored.startswith("$argon2id$")
    assert verify_password("pa\u0301ssword phrase 1", stored) == (True, None)
    assert verify_password("password phrase 1", stored) == (False, None)


def test_unknown_user_costs_one_verification(monkeypatch: pytest.MonkeyPatch) -> None:
    dummy = security.dummy_password_hash()
    checked = []

    class Recorder:
        def verify_and_update(self, _password: str, stored: str) -> tuple[bool, None]:
            checked.append(stored)
            return True, None

    monkeypatch.setattr(security, "_password_hash", Recorder())
    # Even a match never signs in a user who does not exist.
    assert verify_password("anything at all", None) == (False, None)
    assert checked == [dummy]
    # An oversized password never reaches the hash.
    assert verify_password("x" * 129, "stored") == (False, None)
    assert checked == [dummy]


def test_at_most_four_hashes_run_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    running, peak, lock = 0, 0, threading.Lock()

    class Slow:
        def hash(self, _password: str) -> str:
            nonlocal running, peak
            with lock:
                running += 1
                peak = max(peak, running)
            time.sleep(0.02)
            with lock:
                running -= 1
            return "hash"

    monkeypatch.setattr(security, "_password_hash", Slow())
    threads: list[Any] = [threading.Thread(target=hash_password, args=("p",)) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert peak == 4
