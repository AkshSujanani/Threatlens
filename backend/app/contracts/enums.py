"""Shared vocabularies. Stored as text with CHECK constraints built from these enums."""

from enum import StrEnum


class Role(StrEnum):
    ADMINISTRATOR = "administrator"
    ANALYST = "analyst"
    USER = "user"


class Severity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IncidentState(StrEnum):
    NEW = "new"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class AlertStatus(StrEnum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    CLOSED = "closed"


class Verdict(StrEnum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    BENIGN_EXPECTED = "benign_expected"


class Platform(StrEnum):
    WINDOWS = "windows"


class DeviceKind(StrEnum):
    ENDPOINT = "endpoint"
    SIMULATOR = "simulator"


class DeviceStatus(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"


class Criticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Exposure(StrEnum):
    ISOLATED = "isolated"
    INTERNAL = "internal"
    INTERNET = "internet"


class ConfirmedControl(StrEnum):
    """Mitigations an analyst can confirm. They reduce TL-AUTH-* risk only (R30)."""

    LOCKOUT_POLICY = "lockout_policy"
    MFA = "mfa"


class ModelState(StrEnum):
    UNAVAILABLE = "unavailable"
    PROVISIONAL = "provisional"
    READY = "ready"


class MlStatus(StrEnum):
    """ML state of one alert: `pending` until its 15-minute window closes (R24)."""

    PENDING = "pending"
    UNAVAILABLE = "unavailable"
    PROVISIONAL = "provisional"
    READY = "ready"


class CollectorHealth(StrEnum):
    OK = "ok"
    ACCESS_DENIED = "access_denied"
    AUDIT_DISABLED = "audit_disabled"
    GAP = "gap"
    ERROR = "error"


class CommandLineMode(StrEnum):
    NONE = "none"
    REDACTED = "redacted"


class RuleState(StrEnum):
    ACTIVE = "active"
    BLIND = "blind"


class RejectionCode(StrEnum):
    INVALID_EVENT = "invalid_event"
    EVENT_TOO_LARGE = "event_too_large"
    SYNTHETIC_MISMATCH = "synthetic_mismatch"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class BatchStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    DEAD = "dead"


class FindingSource(StrEnum):
    RULE = "rule"
    ML = "ml"


class RelationshipType(StrEnum):
    VERIFIED = "verified"
    INFERRED = "inferred"


class RiskSubject(StrEnum):
    ALERT = "alert"
    DEVICE = "device"
    INCIDENT = "incident"
