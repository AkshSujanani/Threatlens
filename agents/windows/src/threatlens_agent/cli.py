"""ThreatLens agent CLI: enrol | run | status | replay | unenrol.

Security notes:
- Enrolment token (`tle_...`) is NEVER accepted as a CLI argument (avoids 4688 exposure).
  It is read interactively from a hidden `getpass.getpass` prompt.
- Consent notice is printed and the operator must type `I AGREE`.
- No `--insecure` flag exists anywhere in the CLI.
- No inbound listening port and no remote command execution.
"""

import argparse
import getpass
import json
import logging
import platform
import socket
import sys
import threading
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid7

from threatlens_agent import AGENT_VERSION, CONSENT_VERSION
from threatlens_agent.collectors.eventlog import build_eventlog_collectors
from threatlens_agent.collectors.psutil_net import PsutilNetCollector
from threatlens_agent.collectors.replay import load_replay_events
from threatlens_agent.config import AgentConfig
from threatlens_agent.credential_store import (
    CredentialStore,
    StoredCredential,
    open_default_credential_store,
)
from threatlens_agent.heartbeat import build_heartbeat
from threatlens_agent.models import (
    CollectorHealth,
    CollectorStatus,
    CommandLineMode,
    EnrolRequest,
    Event,
)
from threatlens_agent.outbox import Outbox
from threatlens_agent.sender import AgentSender

logger = logging.getLogger("threatlens_agent")


def consent_notice(server_url: str) -> str:
    return (
        f"ThreatLens Agent Consent Notice (version {CONSENT_VERSION})\n"
        "------------------------------------------------------------\n"
        f"This agent sends security events (logons, process names, service,\n"
        f"scheduled task and account changes, Defender alerts, and network\n"
        f"connection metadata) from this computer to {server_url}.\n"
        "Command lines are OFF by default (only encoded-command detection runs\n"
        "in memory). File contents, browser history, keystrokes, screenshots,\n"
        "clipboard data, and environment variables are NEVER collected.\n"
        "Install this agent only on a device you own or are authorised to monitor.\n"
        "It is visible, can be stopped, and can be uninstalled at any time.\n"
    )


def perform_enrol(
    *,
    server_url: str,
    ca_file: Path | None,
    allow_loopback_http: bool,
    store: CredentialStore,
    input_fn: Callable[[str], str] = input,
    getpass_fn: Callable[[str], str] = getpass.getpass,
    output_fn: Callable[[str], None] = print,
    sender_factory: Callable[..., AgentSender] = AgentSender,
) -> StoredCredential:
    output_fn(consent_notice(server_url))
    answer = input_fn("Type I AGREE to consent and continue: ").strip()
    if answer != "I AGREE":
        raise SystemExit("Consent was not accepted. Enrolment cancelled.")

    token = getpass_fn("Enter one-time enrolment token (tle_...): ").strip()
    if not token.startswith("tle_"):
        raise SystemExit("Invalid enrolment token format (expected tle_ prefix).")

    req = EnrolRequest(
        token=token,
        hostname=socket.gethostname() or "unknown-host",
        os_version=platform.platform(),
        agent_version=AGENT_VERSION,
        consent_version=CONSENT_VERSION,
    )
    with sender_factory(
        server_url,
        ca_file=ca_file,
        allow_loopback_http=allow_loopback_http,
    ) as sender:
        resp = sender.enrol(req)

    stored = StoredCredential(
        device_id=resp.device_id,
        kind=resp.kind,
        credential=resp.credential,
        server_url=server_url.rstrip("/"),
        consent_version=CONSENT_VERSION,
        consented_at=datetime.now(UTC).isoformat(),
    )
    store.save(stored)
    store.load_or_create_hash_key()
    output_fn(f"Enrolled device {stored.device_id} ({stored.kind}).")
    return stored


def _configure_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format='{"time":"%(asctime)s","level":"%(levelname)s","name":"%(name)s","msg":"%(message)s"}',
    )


def _load_config(args: argparse.Namespace) -> AgentConfig:
    overrides: dict[str, object] = {}
    if getattr(args, "server", None):
        overrides["server_url"] = args.server
    if getattr(args, "ca_file", None):
        overrides["ca_file"] = args.ca_file
    if getattr(args, "allow_loopback_http", False):
        overrides["allow_loopback_http"] = True
    if getattr(args, "data_dir", None):
        overrides["data_dir"] = args.data_dir
    if getattr(args, "command_line_mode", None):
        overrides["command_line_mode"] = CommandLineMode(args.command_line_mode)
    if getattr(args, "collector_backend", None):
        overrides["collector_backend"] = args.collector_backend

    config_path = getattr(args, "config", None)
    if config_path is not None:
        return AgentConfig.from_toml(Path(config_path), **overrides)
    return AgentConfig(**overrides)  # type: ignore[arg-type]


def _cmd_enrol(args: argparse.Namespace) -> int:
    cfg = _load_config(args)
    store = open_default_credential_store(cfg.credential_path, cfg.hash_key_path)
    perform_enrol(
        server_url=cfg.server_url,
        ca_file=cfg.ca_file,
        allow_loopback_http=cfg.allow_loopback_http,
        store=store,
    )
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    cfg = _load_config(args)
    store = open_default_credential_store(cfg.credential_path, cfg.hash_key_path)
    cred = store.load()
    with Outbox(
        cfg.outbox_path, max_rows=cfg.outbox_max_rows, max_bytes=cfg.outbox_max_bytes
    ) as outbox:
        stats = outbox.stats()
    payload = {
        "agent_version": AGENT_VERSION,
        "enrolled": cred is not None,
        "device_id": str(cred.device_id) if cred else None,
        "kind": cred.kind if cred else None,
        "server_url": cred.server_url if cred else cfg.server_url,
        "command_line_mode": str(cfg.command_line_mode),
        "queue_depth": stats.queue_depth,
        "oldest_queued_seconds": stats.oldest_queued_seconds,
        "dropped_count": stats.dropped_count,
        "rejected_count": stats.rejected_count,
        "quarantined_count": stats.quarantined_count,
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_unenrol(args: argparse.Namespace) -> int:
    cfg = _load_config(args)
    store = open_default_credential_store(cfg.credential_path, cfg.hash_key_path)
    store.delete()
    print("Local device credential removed.")
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    cfg = _load_config(args)
    store = open_default_credential_store(cfg.credential_path, cfg.hash_key_path)
    cred = store.load()
    if cred is None:
        print("Agent is not enrolled. Run `threatlens-agent enrol` first.", file=sys.stderr)
        return 1
    device_id: UUID = cred.device_id
    run_id = f"run-{uuid7()}" if args.new_run else None
    events = load_replay_events(
        Path(args.file),
        device_id=device_id,
        run_id=run_id,
        shift_to_now=bool(args.shift_to_now),
    )
    with (
        Outbox(
            cfg.outbox_path, max_rows=cfg.outbox_max_rows, max_bytes=cfg.outbox_max_bytes
        ) as outbox,
        AgentSender(
            cred.server_url,
            ca_file=cfg.ca_file,
            allow_loopback_http=cfg.allow_loopback_http,
            credential=cred.credential,
            batch_max_events=cfg.batch_max_events,
            batch_max_bytes=cfg.batch_max_bytes,
        ) as sender,
    ):
        inserted, dropped = outbox.enqueue_with_bookmark(events)
        print(f"Queued {inserted} synthetic events ({dropped} dropped due to outbox cap).")
        while True:
            result = sender.send_next_batch(outbox)
            if result.outcome == "empty":
                break
            if result.outcome in ("revoked", "tls_error"):
                print(f"Stopped replay: {result.outcome} ({result.message})", file=sys.stderr)
                return 1
            if result.outcome == "retry":
                wait = result.wait_seconds if args.speed == 0 else min(result.wait_seconds, 5.0)
                time.sleep(wait)
        hb = build_heartbeat(
            outbox,
            command_line_mode=cfg.command_line_mode,
            collectors=[CollectorStatus(name="replay", health=CollectorHealth.OK)],
        )
        sender.send_heartbeat(hb)
    print("Replay complete.")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    _configure_logging()
    cfg = _load_config(args)
    store = open_default_credential_store(cfg.credential_path, cfg.hash_key_path)
    cred = store.load()
    if cred is None:
        print("Agent is not enrolled. Run `threatlens-agent enrol` first.", file=sys.stderr)
        return 1

    hash_key = store.load_or_create_hash_key()
    stop = threading.Event()
    bookmark_dir = cfg.data_dir / "bookmarks"

    with (
        Outbox(
            cfg.outbox_path, max_rows=cfg.outbox_max_rows, max_bytes=cfg.outbox_max_bytes
        ) as outbox,
        AgentSender(
            cred.server_url,
            ca_file=cfg.ca_file,
            allow_loopback_http=cfg.allow_loopback_http,
            credential=cred.credential,
            batch_max_events=cfg.batch_max_events,
            batch_max_bytes=cfg.batch_max_bytes,
        ) as sender,
    ):

        def emit(events: Sequence[Event], channel: str | None, bookmark_xml: str | None) -> None:
            outbox.enqueue_with_bookmark(events, channel=channel, bookmark_xml=bookmark_xml)

        collectors = build_eventlog_collectors(
            device_id=cred.device_id,
            hash_secret=hash_key,
            bookmark_dir=bookmark_dir,
            get_bookmark=outbox.get_bookmark,
            command_line_mode=cfg.command_line_mode,
            backend=cfg.collector_backend,
        )
        net_collector = PsutilNetCollector(poll_interval_seconds=cfg.net_poll_interval_seconds)
        collectors.append(net_collector)

        threads: list[threading.Thread] = []
        for col in collectors:
            name = str(getattr(col, "name", "collector"))
            run_fn = getattr(col, "run")  # noqa: B009
            t = threading.Thread(target=run_fn, args=(emit, stop), name=name, daemon=True)
            t.start()
            threads.append(t)

        last_heartbeat = 0.0
        next_send_at = 0.0
        try:
            while not stop.is_set():
                now = time.monotonic()
                if now - last_heartbeat >= cfg.heartbeat_interval_seconds:
                    statuses = [
                        CollectorStatus(
                            name=str(getattr(c, "name", "collector")),
                            health=c.health(),  # type: ignore[attr-defined]
                        )
                        for c in collectors
                    ]
                    hb = build_heartbeat(
                        outbox,
                        command_line_mode=cfg.command_line_mode,
                        collectors=statuses,
                    )
                    try:
                        sender.send_heartbeat(hb)
                    except Exception:
                        logger.exception("Heartbeat send failed")
                    last_heartbeat = now

                if now >= next_send_at:
                    result = sender.send_next_batch(outbox)
                    if result.outcome in ("retry", "revoked", "tls_error"):
                        next_send_at = now + result.wait_seconds
                    elif result.outcome == "empty":
                        stop.wait(cfg.batch_max_wait_seconds)
                    else:
                        next_send_at = 0.0
                else:
                    stop.wait(min(1.0, next_send_at - now))
        except KeyboardInterrupt:
            logger.info("Shutdown requested")
        finally:
            stop.set()
            for t in threads:
                t.join(timeout=5.0)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threatlens-agent",
        description="ThreatLens v0.1 endpoint agent and synthetic replay tool.",
    )
    parser.add_argument("--config", type=Path, help="Optional TOML configuration file.")
    parser.add_argument("--server", help="ThreatLens server URL (https:// required).")
    parser.add_argument("--ca-file", type=Path, help="Path to PEM CA certificate bundle.")
    parser.add_argument(
        "--allow-loopback-http",
        action="store_true",
        help="Dev only: permit plain http:// when host is loopback.",
    )
    parser.add_argument("--data-dir", type=Path, help="State/outbox directory override.")
    parser.add_argument(
        "--command-line-mode",
        choices=["none", "redacted"],
        help="Command-line collection mode (default: none).",
    )
    parser.add_argument(
        "--collector-backend",
        choices=["auto", "eventlog", "wevtutil"],
        help="Windows Event Log backend override.",
    )

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("enrol", help="Enrol this device using a one-time token (hidden prompt).")
    sub.add_parser("run", help="Run event collectors, outbox sender, and 60 s heartbeat.")
    sub.add_parser("status", help="Show local enrolment and outbox queue status.")
    sub.add_parser("unenrol", help="Remove the stored local device credential.")

    replay_p = sub.add_parser("replay", help="Replay a synthetic JSONL file via outbox + sender.")
    replay_p.add_argument("file", help="Path to JSONL event file (never a *.labels.jsonl file).")
    replay_p.add_argument(
        "--speed", type=float, default=0.0, help="Replay speed multiplier (0=fast)."
    )
    replay_p.add_argument(
        "--shift-to-now", action="store_true", help="Shift timestamps to end now."
    )
    replay_p.add_argument("--new-run", action="store_true", help="Generate fresh replay event IDs.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "enrol": _cmd_enrol,
        "run": _cmd_run,
        "status": _cmd_status,
        "unenrol": _cmd_unenrol,
        "replay": _cmd_replay,
    }
    return handlers[args.command](args)
