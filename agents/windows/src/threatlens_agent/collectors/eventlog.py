"""Windows Event Log collector (`EvtSubscribe` strict bookmarks + `wevtutil` fallback).

Channels & Event IDs (R19):
- Security: 4624, 4625, 4672, 4688, 4697, 4698, 4719, 4720, 4732, 1102
- System: 7045, 104
- Microsoft-Windows-Windows Defender/Operational: 1116, 5001, 5007, 5010, 5012
"""

import logging
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid7

from threatlens_agent.collectors.base import EmitFn
from threatlens_agent.models import Category, CollectorHealth, CommandLineMode, Event, Source
from threatlens_agent.normalize import normalize_xml

logger = logging.getLogger(__name__)

ERROR_ACCESS_DENIED = 5
ERROR_NOT_FOUND = 1168
ERROR_TIMEOUT = 1460
ERROR_EVT_CHANNEL_NOT_FOUND = 15007

_EVENT_BLOCK_RE = re.compile(r"<Event\b.*?</Event>", re.DOTALL)


@dataclass(frozen=True)
class ChannelSpec:
    name: str
    channel: str
    event_ids: tuple[int, ...]

    @property
    def xpath(self) -> str:
        clauses = " or ".join(f"EventID={eid}" for eid in self.event_ids)
        return f"*[System[({clauses})]]"


DEFAULT_CHANNELS: tuple[ChannelSpec, ...] = (
    ChannelSpec(
        name="security",
        channel="Security",
        event_ids=(4624, 4625, 4672, 4688, 4697, 4698, 4719, 4720, 4732, 1102),
    ),
    ChannelSpec(
        name="system",
        channel="System",
        event_ids=(7045, 104),
    ),
    ChannelSpec(
        name="defender",
        channel="Microsoft-Windows-Windows Defender/Operational",
        event_ids=(1116, 5001, 5007, 5010, 5012),
    ),
)


def make_collection_gap_event(channel: str, *, synthetic: bool = False) -> Event:
    return Event(
        event_id=uuid7(),
        occurred_at=datetime.now(UTC),
        category=Category.AGENT,
        action="collection_gap",
        outcome="unknown",
        synthetic=synthetic,
        source=Source(collector="agent", channel=channel),
    )


def parse_wevtutil_events(output: str) -> list[str]:
    return [m.group(0) for m in _EVENT_BLOCK_RE.finditer(output)]


def classify_winerror(winerror: int) -> CollectorHealth:
    if winerror == ERROR_ACCESS_DENIED:
        return CollectorHealth.ACCESS_DENIED
    if winerror == ERROR_EVT_CHANNEL_NOT_FOUND:
        return CollectorHealth.AUDIT_DISABLED
    if winerror == ERROR_NOT_FOUND:
        return CollectorHealth.GAP
    return CollectorHealth.ERROR


class WevtutilFallbackCollector:
    """Fallback collector invoking `wevtutil qe /bm /sbm /f:xml` when pywin32 is unavailable."""

    def __init__(
        self,
        spec: ChannelSpec,
        *,
        device_id: UUID,
        hash_secret: bytes,
        bookmark_dir: Path,
        command_line_mode: CommandLineMode = CommandLineMode.NONE,
        poll_interval_seconds: float = 5.0,
    ) -> None:
        self.name = f"eventlog:{spec.name}"
        self._spec = spec
        self._device_id = device_id
        self._hash_secret = hash_secret
        self._bookmark_file = bookmark_dir / f"{spec.name}.bm.xml"
        self._command_line_mode = command_line_mode
        self._poll_interval = poll_interval_seconds
        self._health = CollectorHealth.OK

    def health(self) -> CollectorHealth:
        return self._health

    def poll_once(self, emit: EmitFn) -> None:
        self._bookmark_file.parent.mkdir(parents=True, exist_ok=True)
        cmd = [
            "wevtutil",
            "qe",
            self._spec.channel,
            f"/q:{self._spec.xpath}",
            "/f:xml",
            "/c:256",
            f"/sbm:{self._bookmark_file}",
        ]
        if self._bookmark_file.exists():
            cmd.append(f"/bm:{self._bookmark_file}")

        try:
            proc = subprocess.run(  # noqa: S603
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
        except FileNotFoundError:
            self._health = CollectorHealth.ERROR
            logger.error("wevtutil binary not found for channel %s", self._spec.channel)
            return
        except subprocess.TimeoutExpired:
            self._health = CollectorHealth.ERROR
            return

        if proc.returncode != 0:
            stderr_lower = proc.stderr.lower()
            if "access is denied" in stderr_lower:
                self._health = CollectorHealth.ACCESS_DENIED
            elif "not found" in stderr_lower or "does not exist" in stderr_lower:
                self._health = CollectorHealth.AUDIT_DISABLED
            else:
                self._health = CollectorHealth.ERROR
            return

        self._health = CollectorHealth.OK
        xml_blocks = parse_wevtutil_events(proc.stdout)
        normalized: list[Event] = []
        for xml in xml_blocks:
            try:
                ev = normalize_xml(
                    xml,
                    device_id=self._device_id,
                    channel=self._spec.channel,
                    hash_secret=self._hash_secret,
                    command_line_mode=self._command_line_mode,
                )
            except ValueError:
                logger.warning("Skipping malformed event XML from %s", self._spec.channel)
                continue
            if ev is not None:
                normalized.append(ev)

        bm_xml = (
            self._bookmark_file.read_text(encoding="utf-8")
            if self._bookmark_file.exists()
            else None
        )
        if normalized or bm_xml:
            emit(normalized, self._spec.channel, bm_xml)

    def run(self, emit: EmitFn, stop: threading.Event) -> None:
        while not stop.is_set():
            self.poll_once(emit)
            stop.wait(self._poll_interval)


if sys.platform == "win32":
    import pywintypes
    import win32event
    import win32evtlog

    class WinEventLogCollector:
        """Primary Windows Event Log collector using pull-mode `EvtSubscribe` + strict bookmark."""

        def __init__(
            self,
            spec: ChannelSpec,
            *,
            device_id: UUID,
            hash_secret: bytes,
            get_bookmark: object,
            command_line_mode: CommandLineMode = CommandLineMode.NONE,
        ) -> None:
            self.name = f"eventlog:{spec.name}"
            self._spec = spec
            self._device_id = device_id
            self._hash_secret = hash_secret
            self._get_bookmark = get_bookmark
            self._command_line_mode = command_line_mode
            self._health = CollectorHealth.OK

        def health(self) -> CollectorHealth:
            return self._health

        def _evt_next(self, sub: object, count: int = 64) -> tuple[object, ...]:
            try:
                return tuple(win32evtlog.EvtNext(sub, count, 1000))  # type: ignore[arg-type]
            except pywintypes.error as exc:
                if exc.winerror == ERROR_TIMEOUT:
                    return ()
                raise

        def run(self, emit: EmitFn, stop: threading.Event) -> None:
            saved_bm: str | None = None
            if callable(self._get_bookmark):
                raw_bm = self._get_bookmark(self._spec.channel)
                if isinstance(raw_bm, str) and raw_bm:
                    saved_bm = raw_bm

            signal = win32event.CreateEvent(None, True, True, None)
            stop_event = win32event.CreateEvent(None, True, False, None)
            bm = win32evtlog.EvtCreateBookmark(saved_bm)

            try:
                if saved_bm is None:
                    # First run: start at future events so historical logs do not flood baseline.
                    sub = win32evtlog.EvtSubscribe(
                        self._spec.channel,
                        win32evtlog.EvtSubscribeToFutureEvents,
                        SignalEvent=signal,
                        Query=self._spec.xpath,
                    )
                else:
                    flags = win32evtlog.EvtSubscribeStartAfterBookmark
                    try:
                        sub = win32evtlog.EvtSubscribe(
                            self._spec.channel,
                            flags | win32evtlog.EvtSubscribeStrict,
                            SignalEvent=signal,
                            Query=self._spec.xpath,
                            Bookmark=bm,
                        )
                    except pywintypes.error as exc:
                        if exc.winerror != ERROR_NOT_FOUND:
                            self._health = classify_winerror(int(exc.winerror or 0))
                            logger.error(
                                "EvtSubscribe failed on %s with winerror %s",
                                self._spec.channel,
                                exc.winerror,
                            )
                            return
                        # Strict bookmark missing -> log cleared or rolled over.
                        self._health = CollectorHealth.GAP
                        emit([make_collection_gap_event(self._spec.channel)], None, None)
                        sub = win32evtlog.EvtSubscribe(
                            self._spec.channel,
                            flags,
                            SignalEvent=signal,
                            Query=self._spec.xpath,
                            Bookmark=bm,
                        )
            except pywintypes.error as exc:
                self._health = classify_winerror(int(exc.winerror or 0))
                logger.error(
                    "EvtSubscribe failed on %s with winerror %s",
                    self._spec.channel,
                    exc.winerror,
                )
                return

            self._health = CollectorHealth.OK
            while not stop.is_set():
                rc = win32event.WaitForMultipleObjects([stop_event, signal], False, 1_000)
                if rc == win32event.WAIT_OBJECT_0 or stop.is_set():
                    break
                if rc == win32event.WAIT_TIMEOUT:
                    continue
                win32event.ResetEvent(signal)
                while not stop.is_set():
                    handles = self._evt_next(sub)
                    if not handles:
                        break
                    normalized: list[Event] = []
                    for handle in handles:
                        xml = str(
                            win32evtlog.EvtRender(handle, win32evtlog.EvtRenderEventXml)  # type: ignore[arg-type]
                        )
                        try:
                            ev = normalize_xml(
                                xml,
                                device_id=self._device_id,
                                channel=self._spec.channel,
                                hash_secret=self._hash_secret,
                                command_line_mode=self._command_line_mode,
                            )
                        except ValueError:
                            logger.warning("Skipping invalid XML on %s", self._spec.channel)
                            continue
                        if ev is not None:
                            normalized.append(ev)
                    win32evtlog.EvtUpdateBookmark(bm, handles[-1])  # type: ignore[arg-type]
                    new_bm = str(win32evtlog.EvtRender(bm, win32evtlog.EvtRenderBookmark))
                    emit(normalized, self._spec.channel, new_bm)
                    self._health = CollectorHealth.OK


def build_eventlog_collectors(
    *,
    device_id: UUID,
    hash_secret: bytes,
    bookmark_dir: Path,
    get_bookmark: object,
    command_line_mode: CommandLineMode = CommandLineMode.NONE,
    backend: str = "auto",
) -> list[object]:
    """Instantiate platform-appropriate event log collectors."""
    collectors: list[object] = []
    use_native = backend == "eventlog" or (backend == "auto" and sys.platform == "win32")
    for spec in DEFAULT_CHANNELS:
        if use_native and sys.platform == "win32":
            collectors.append(
                WinEventLogCollector(
                    spec,
                    device_id=device_id,
                    hash_secret=hash_secret,
                    get_bookmark=get_bookmark,
                    command_line_mode=command_line_mode,
                )
            )
        else:
            collectors.append(
                WevtutilFallbackCollector(
                    spec,
                    device_id=device_id,
                    hash_secret=hash_secret,
                    bookmark_dir=bookmark_dir,
                    command_line_mode=command_line_mode,
                )
            )
    # Touch time so unused import is avoided cleanly if extended later
    _ = time.monotonic
    return collectors
