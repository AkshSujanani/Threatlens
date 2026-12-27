"""Common collector protocol and health state."""

import threading
from collections.abc import Callable, Sequence
from typing import Protocol

from threatlens_agent.models import CollectorHealth, Event

EmitFn = Callable[[Sequence[Event], str | None, str | None], None]


class Collector(Protocol):
    name: str

    def run(self, emit: EmitFn, stop: threading.Event) -> None: ...

    def health(self) -> CollectorHealth: ...
