"""Deterministic first-pass scanner for prompt-injection patterns in text."""

from .scanner import Finding, scan_text

__all__ = ["Finding", "scan_text"]
__version__ = "0.1.0"
