"""Optional per-request control copied into the worker coordinator thread."""

from contextvars import ContextVar
from threading import Event, Lock


class Cancelled(ValueError):
    pass


class Control:
    def __init__(self, token):
        self.token = token
        self.stage = "Reading upload"
        self.stop = Event()
        self.lock = Lock()
        self.committing = False

    def cancel(self):
        with self.lock:
            if self.committing:
                return False
            self.stop.set()
            return True

    def checkpoint(self, stage=None, *, commit=False):
        with self.lock:
            if self.stop.is_set():
                raise Cancelled("Cancelled. No new result was saved.")
            if stage:
                self.stage = stage
            if commit:
                self.committing = True


current = ContextVar("analysis_control", default=None)


def checkpoint(stage=None, *, commit=False):
    control = current.get()
    if control is not None:
        control.checkpoint(stage, commit=commit)
