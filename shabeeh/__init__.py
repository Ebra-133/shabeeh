"""Shabeeh (شبيه) - lookalike domain detector with Arabic homoglyph support."""

from .detector import analyze, load_protected, skeleton, to_unicode, Result, Finding

__all__ = ["analyze", "load_protected", "skeleton", "to_unicode", "Result", "Finding"]
__version__ = "0.5.0"
