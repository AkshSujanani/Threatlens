"""Pure data-minimisation, redaction, and keyed-hash helpers."""

import hashlib
import hmac
import re

MAX_REDACTED_LEN = 1024
REDACTED = "[REDACTED]"

# Matches PowerShell encoded command flags (-enc, -e, -encodedcommand, /enc, etc.).
_ENCODED_CMD_RE = re.compile(
    r"(?:^|\s)[-/](?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|"
    r"encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+\S+",
    re.IGNORECASE,
)

# Aggressive ordered secret-scrubbing patterns for opt-in `command_line_mode="redacted"`.
# Runs before anything touches SQLite or the network.
_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # URL embedded credentials: scheme://user:pass@host
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)[^@\s]+(@)"), r"\1" + REDACTED + r"\2"),
    # Authorization: Bearer <token> or Bearer <token>
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE), r"\1" + REDACTED),
    # PowerShell encoded command payload (drop the base64 blob completely)
    (
        re.compile(
            r"((?:^|\s)[-/](?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|"
            r"encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+)\S+",
            re.IGNORECASE,
        ),
        r"\1" + REDACTED,
    ),
    # mysql / mariadb compact -p<password> (must not match lone `-p` before space, e.g. ssh -p 22)
    (
        re.compile(
            r"((?:^|\s)mysql(?:\.exe)?\b[^\r\n]*?\s-p)([^\s\"']+|\"[^\"]*\"|'[^']*')", re.IGNORECASE
        ),
        r"\1" + REDACTED,
    ),
    (re.compile(r"((?:^|\s)-p)([A-Za-z0-9!@#$%^&*_+=~:/.-]{4,})(?=\s|$)"), r"\1" + REDACTED),
    # Common API key / token prefixes (AWS, GitHub, Slack, Stripe, OpenAI/Anthropic, ThreatLens)
    (
        re.compile(
            r"\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|"
            r"github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
            r"sk-[A-Za-z0-9_-]{16,}|tl[ed]_[A-Za-z0-9_-]{16,})\b"
        ),
        REDACTED,
    ),
    # schtasks /rp <password> and net user <name> <password> /add
    (
        re.compile(r"((?:^|\s)/rp(?:\s+|:))(\"[^\"]*\"|'[^']*'|\S+)", re.IGNORECASE),
        r"\1" + REDACTED,
    ),
    (
        re.compile(
            r"(\bnet(?:\.exe)?\s+user\s+\S+\s+)(?!\*(?:\s|$)|/add\b|/delete\b|\"?\s*$)"
            r"(\"[^\"]*\"|'[^']*'|\S+)",
            re.IGNORECASE,
        ),
        r"\1" + REDACTED,
    ),
    # Named flags / key=value secrets: --password=, -Password ..., /pass:..., api_key=..., token=...
    (
        re.compile(
            r"((?:^|[\s;,&|])[-/]{0,2}(?:password|passwd|pwd|pass|secret|api[-_]?key|"
            r"access[-_]?token|auth[-_]?token|client[-_]?secret|token|connectionstring|"
            r"private[-_]?key|credential|cred)"
            r"(?:\s*[:=]\s*|\s+))"
            r"(\"[^\"]*\"|'[^']*'|[^\s;,&|]+)",
            re.IGNORECASE,
        ),
        r"\1" + REDACTED,
    ),
    # Generic JWT-like three-segment token
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), REDACTED),
)

_QUOTED_EXE_RE = re.compile(r'^\s*"([^"]+)"')
_UNQUOTED_EXE_RE = re.compile(r"^\s*(.+?\.exe)(?=\s|$)", re.IGNORECASE)


def detect_encoded_command(command_line: str | None) -> bool | None:
    """Return True if encoded PowerShell flag is present, False if absent, None if unavailable."""
    if command_line is None:
        return None
    text = command_line.strip()
    if not text:
        return None
    return bool(_ENCODED_CMD_RE.search(text))


def redact_command_line(command_line: str | None) -> str | None:
    """Aggressively scrub secrets from a command line and truncate to 1,024 chars."""
    if command_line is None:
        return None
    text = command_line.strip()
    if not text:
        return None
    for pattern, replacement in _REDACTION_PATTERNS:
        text = pattern.sub(replacement, text)
    if len(text) > MAX_REDACTED_LEN:
        text = text[:MAX_REDACTED_LEN]
    return text


def extract_executable(raw_command: str | None) -> str | None:
    """Keep only the executable path from a scheduled task or service command (R18)."""
    if raw_command is None:
        return None
    text = raw_command.strip()
    if not text:
        return None
    quoted = _QUOTED_EXE_RE.match(text)
    if quoted:
        return quoted.group(1)[:MAX_REDACTED_LEN]
    unquoted_exe = _UNQUOTED_EXE_RE.match(text)
    if unquoted_exe:
        return unquoted_exe.group(1).strip()[:MAX_REDACTED_LEN]
    return text.split(None, 1)[0][:MAX_REDACTED_LEN]


def redact_service_path(image_path: str | None) -> str | None:
    """Redact credentials/arguments in a service ImagePath while keeping the binary path (R18)."""
    if image_path is None:
        return None
    text = image_path.strip()
    if not text:
        return None
    return extract_executable(text)


def hash_unknown_username(username: str, key: bytes) -> str:
    """Return `hash:<20-hex>` keyed by the per-device secret for 4625 0xC0000064 (R17)."""
    normalized = username.strip().casefold().encode("utf-8", errors="replace")
    digest = hmac.new(key, normalized, hashlib.sha256).hexdigest()[:20]
    return f"hash:{digest}"
