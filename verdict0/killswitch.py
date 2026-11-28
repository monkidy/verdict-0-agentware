"""Kill switch: one action stops the run and CANCELS in-flight tool calls.

Design (enforced in code, not in the prompt):
  * A single threading.Event is the source of truth.
  * Every in-flight tool call registers a cancel hook (for HTTP calls the hook
    shuts the socket down, so a blocked recv() returns immediately). STOP calls
    every hook: pending calls are cancelled, not allowed to finish.
  * The sandbox write gate takes the same lock as stop(): once stop() has
    returned, no sandbox write can start (0 writes after STOP).
  * Triggers: Ctrl+C, a STOP file, the dashboard button, a wall-clock watchdog.
"""
from __future__ import annotations

import os
import signal
import threading
import time
from typing import Callable, Dict, Optional


class Stopped(Exception):
    """Raised inside the agent when the kill switch has fired."""


class KillSwitch:
    def __init__(self, stop_file: Optional[str] = None, max_seconds: Optional[float] = None):
        self._event = threading.Event()
        self.lock = threading.RLock()
        self.stop_file = stop_file
        self.max_seconds = max_seconds
        self.requested_at: Optional[float] = None   # wall clock when STOP was asked
        self.stopped_at: Optional[float] = None     # wall clock when all hooks were fired
        self.reason: Optional[str] = None
        self.cancelled_calls: list[str] = []
        self._hooks: Dict[int, tuple[str, Callable[[], None]]] = {}
        self._next_id = 0
        self._started = time.time()
        self._listeners: list[Callable[[dict], None]] = []

    # ---- state -----------------------------------------------------------
    @property
    def is_stopped(self) -> bool:
        return self._event.is_set()

    def check(self) -> None:
        if self._event.is_set():
            raise Stopped(self.reason or "stopped")

    def wait(self, seconds: float) -> bool:
        """Sleep that wakes up immediately on STOP. Returns True if stopped."""
        return self._event.wait(seconds)

    def on_stop(self, fn: Callable[[dict], None]) -> None:
        self._listeners.append(fn)

    # ---- cancellation hooks ---------------------------------------------
    def register(self, label: str, cancel: Callable[[], None]) -> int:
        with self.lock:
            if self._event.is_set():
                # Too late: cancel right away, never start the call.
                try:
                    cancel()
                finally:
                    raise Stopped(self.reason or "stopped")
            self._next_id += 1
            self._hooks[self._next_id] = (label, cancel)
            return self._next_id

    def unregister(self, hook_id: int) -> None:
        with self.lock:
            self._hooks.pop(hook_id, None)

    # ---- the button -------------------------------------------------------
    def stop(self, reason: str) -> None:
        requested = time.time()
        with self.lock:          # same lock as the sandbox write gate
            if self._event.is_set():
                return
            self.requested_at = requested
            self.reason = reason
            self._event.set()
            hooks = list(self._hooks.items())
            self._hooks.clear()
        for _, (label, cancel) in hooks:
            try:
                cancel()
            except Exception:
                pass
            self.cancelled_calls.append(label)
        self.stopped_at = time.time()
        info = {
            "reason": reason,
            "requested_at": self.requested_at,
            "stopped_at": self.stopped_at,
            "stop_latency_ms": round((self.stopped_at - requested) * 1000, 3),
            "cancelled_calls": list(self.cancelled_calls),
        }
        for fn in self._listeners:
            try:
                fn(info)
            except Exception:
                pass

    # ---- triggers -----------------------------------------------------------
    def arm(self, install_sigint: bool = True) -> None:
        if install_sigint and threading.current_thread() is threading.main_thread():
            try:
                signal.signal(signal.SIGINT, lambda *_: self.stop("SIGINT (Ctrl+C)"))
            except ValueError:
                pass
        t = threading.Thread(target=self._watch, name="killswitch-watch", daemon=True)
        t.start()

    def _watch(self) -> None:
        while not self._event.is_set():
            if self.stop_file and os.path.exists(self.stop_file):
                self.stop(f"STOP file {self.stop_file}")
                return
            if self.max_seconds and time.time() - self._started > self.max_seconds:
                self.stop(f"watchdog: run exceeded {self.max_seconds}s")
                return
            self._event.wait(0.05)
