"""Reports built from a ScanResult: HTML for people, JSON and SARIF for tools."""

from .compare import Comparison, compare
from .render import FORMATS, render, render_comparison

__all__ = ["FORMATS", "Comparison", "compare", "render", "render_comparison"]
