"""Exsoftware: deterministic static analysis that explains software."""

from .limits import RecursionLimits
from .models import Report

def __getattr__(name):
    # Parser children do not need the parent scheduler or composition pipeline.
    if name in ("analyze_bytes", "analyze_path"):
        from . import pipeline
        return getattr(pipeline, name)
    raise AttributeError(name)

__all__ = ["Report", "analyze_bytes", "analyze_path", "RecursionLimits"]
__version__ = "0.6.0"
