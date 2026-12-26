"""Shared fixtures for ThreatLens Windows agent tests."""

from uuid import UUID

import pytest

TEST_DEVICE_ID = UUID("0198f3a0-0000-7000-8000-000000000001")
TEST_HASH_KEY = b"unit-test-per-device-secret-0123456789abcdef"


@pytest.fixture
def device_id() -> UUID:
    return TEST_DEVICE_ID


@pytest.fixture
def hash_key() -> bytes:
    return TEST_HASH_KEY
