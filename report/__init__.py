"""Reports built from a ScanResult: HTML for people, JSON and SARIF for tools."""

from .compare import Comparison, compare, only_new
from .render import FORMATS, render, render_comparison

__all__ = ["FORMATS", "Comparison", "compare", "only_new", "render", "render_comparison"]
