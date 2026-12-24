"""Loads and validates the rule files.

Rules are data. Every file in ``rules/`` is checked against the ``Rule`` model
on start-up, so a broken rule stops the tool with a clear message instead of
silently missing bugs.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .models import Guard, Language, Rule, Sink
from .names import NamePattern, pattern

_PACKAGED = Path(__file__).resolve().parent / "_rules"
_REPOSITORY = Path(__file__).resolve().parent.parent / "rules"
SOURCES_FILE = "_sources.yaml"


class RuleError(Exception):
    """A rule file is missing, malformed or inconsistent."""


class PythonSources(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attributes: list[str]
    calls: list[str]
    local: list[str] = Field(default_factory=list)
    safe_attributes: list[str] = Field(default_factory=list)
    request_objects: list[str] = Field(default_factory=list)
    route_decorators: list[str]
    view_classes: list[str]
    server_classes: list[str] = Field(default_factory=list)
    server_attributes: list[str] = Field(default_factory=list)
    json_frameworks: list[str] = Field(default_factory=list)
    injected_types: list[str] = Field(default_factory=list)
    upload_types: list[str] = Field(default_factory=list)
    tool_decorators: list[str] = Field(default_factory=list)
    tool_classes: list[str] = Field(default_factory=list)
    archive_names: list[str] = Field(default_factory=list)
    archives: list[str] = Field(default_factory=list)


class COutSource(BaseModel):
    """A C function that fills one of its arguments with outside data."""

    model_config = ConfigDict(extra="forbid")

    call: str
    arg: int
    rest: bool = False


class CSources(BaseModel):
    model_config = ConfigDict(extra="forbid")

    returns: list[str]
    fills: list[COutSource]
    main_params: list[str]


class JavaScriptCallback(BaseModel):
    """A function that hands outside data to its callback, such as ``req.on("data", chunk => ...)``."""

    model_config = ConfigDict(extra="forbid")

    call: str
    event: str | None = None  # the first argument, when it matters
    attribute: str = ""  # the data is in this property of the parameter
    shown: str


class JavaScriptSources(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attributes: list[str]
    calls: list[str]
    local: list[str] = Field(default_factory=list)
    parameters: dict[str, str]
    callbacks: list[JavaScriptCallback]


class Sources(BaseModel):
    model_config = ConfigDict(extra="forbid")

    python: PythonSources
    c: CSources
    javascript: JavaScriptSources


@dataclass(frozen=True)
class IndexedSink:
    rule: Rule
    sink: Sink
    pattern: NamePattern | None = None


@dataclass
class RuleSet:
    """All rules plus lookup tables, so matching a call costs one dict access."""

    rules: list[Rule]
    sources: Sources
    by_id: dict[str, Rule] = field(default_factory=dict)
    _calls: dict[Language, dict[str, list[IndexedSink]]] = field(default_factory=dict)
    _syntax: dict[str, list[IndexedSink]] = field(default_factory=dict)
    _sanitizers: dict[str, list[tuple[NamePattern, str]]] = field(default_factory=dict)
    _wild_sanitizers: list[tuple[NamePattern, str]] = field(default_factory=list)
    _guards: dict[str, frozenset[str]] = field(default_factory=dict)
    danger: dict[str, frozenset[str]] = field(default_factory=dict)
    parameterized: frozenset[str] = frozenset()
    escapers: dict[str, frozenset[str]] = field(default_factory=dict)
    _javascript_only: frozenset[str] = frozenset()
    _assigned: dict[str, list[IndexedSink]] = field(default_factory=dict)
    _js_attributes: dict[str, list[NamePattern]] = field(default_factory=dict)
    _js_calls: dict[str, list[NamePattern]] = field(default_factory=dict)
    _source_attributes: dict[str, list[NamePattern]] = field(default_factory=dict)
    _source_calls: dict[str, list[NamePattern]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.by_id = {rule.id: rule for rule in self.rules}
        self._javascript_only = frozenset(rule.id for rule in self.rules if rule.language == [Language.JAVASCRIPT])
        calls: dict[Language, dict[str, list[IndexedSink]]] = {
            language: defaultdict(list) for language in Language
        }
        guards: dict[str, set[str]] = defaultdict(set)
        parameterized: set[str] = set()
        for rule in self.rules:
            for sink in rule.sinks:
                if sink.syntax:
                    self._syntax.setdefault(sink.syntax, []).append(IndexedSink(rule, sink))
                for name in sink.assign:
                    compiled = pattern(name)
                    self._assigned.setdefault(compiled.tail, []).append(IndexedSink(rule, sink, compiled))
                for name in sink.call:
                    compiled = pattern(name)
                    for language in [sink.language] if sink.language else rule.language:
                        calls[language][compiled.tail].append(IndexedSink(rule, sink, compiled))
            for sanitizer in rule.sanitizers:
                for name in sanitizer.call:
                    compiled = pattern(name)
                    if compiled.tail == "*":
                        self._wild_sanitizers.append((compiled, rule.id))
                    else:
                        self._sanitizers.setdefault(compiled.tail, []).append((compiled, rule.id))
                if sanitizer.guard:
                    guards[sanitizer.guard].add(rule.id)
                if sanitizer.danger:
                    self.danger[rule.id] = frozenset(sanitizer.danger)
                if sanitizer.parameterized:
                    parameterized.add(rule.id)
                if sanitizer.escapes_html:
                    self.escapers[rule.id] = self.escapers.get(rule.id, frozenset()) | {*sanitizer.call}
        self._calls = {language: dict(table) for language, table in calls.items()}
        self._guards = {name: frozenset(ids) for name, ids in guards.items()}
        self.parameterized = frozenset(parameterized)
        for table, names in (
            (self._source_attributes, self.sources.python.attributes),
            (self._source_calls, self.sources.python.calls),
            (self._js_attributes, self.sources.javascript.attributes),
            (self._js_calls, self.sources.javascript.calls),
        ):
            for name in names:
                compiled = pattern(name)
                table.setdefault(compiled.tail, []).append(compiled)

    def source_attribute(self, name: str) -> str | None:
        """The rule-file name of a source attribute, or None."""
        return _find(self._source_attributes, name)

    def source_call(self, name: str) -> str | None:
        return _find(self._source_calls, name)

    def js_source_attribute(self, name: str) -> str | None:
        return _find(self._js_attributes, name)

    def js_source_call(self, name: str) -> str | None:
        return _find(self._js_calls, name)

    def assign_sinks(self, name: str) -> list[IndexedSink]:
        """Sinks that are written to, such as ``element.innerHTML = text``."""
        found = self._assigned.get(name.rsplit(".", 1)[-1], ())
        return [entry for entry in found if entry.pattern is not None and entry.pattern.matches(name)]

    def call_sinks(self, language: Language, name: str) -> list[IndexedSink]:
        tail = name.rsplit(".", 1)[-1]
        found = self._calls[language].get(tail, ())
        return [
            entry
            for entry in found
            if entry.pattern is not None and entry.pattern.matches(name) and name not in entry.sink.except_call
        ]

    def syntax_sinks(self, syntax: str) -> list[IndexedSink]:
        return self._syntax.get(syntax, [])

    @property
    def javascript_rules(self) -> frozenset[str]:
        return self._javascript_only

    def _spoken_in(self, ids: Iterable[str], javascript: bool) -> frozenset[str]:
        """JavaScript has its own functions of the same name, so its rules and the others never mix."""
        return frozenset(rule for rule in ids if (rule in self._javascript_only) is javascript)

    def sanitized_by_call(self, name: str, javascript: bool = False) -> frozenset[str]:
        """Rule ids for which the result of calling ``name`` is safe."""
        tail = name.rsplit(".", 1)[-1]
        hits = {rule for compiled, rule in self._sanitizers.get(tail, ()) if compiled.matches(name)}
        hits.update(rule for compiled, rule in self._wild_sanitizers if compiled.matches(name))
        return self._spoken_in(hits, javascript)

    def guarded(self, guard: Guard, javascript: bool = False) -> frozenset[str]:
        """Rule ids that accept this kind of check as protection."""
        return self._spoken_in(self._guards.get(guard, frozenset()), javascript)

    def for_language(self, language: Language) -> list[Rule]:
        return [rule for rule in self.rules if language in rule.language]


def _find(table: dict[str, list[NamePattern]], name: str) -> str | None:
    for compiled in table.get(name.rsplit(".", 1)[-1], ()):
        if compiled.matches(name):
            return compiled.text
    return None


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate keys, which YAML would silently drop."""


def _unique_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    seen: set[object] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                "while reading a mapping", node.start_mark, f"duplicate key {key!r}", key_node.start_mark
            )
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


def _read(path: Path) -> object:
    try:
        # _UniqueKeyLoader extends SafeLoader, so no object can be constructed.
        return yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)  # noqa: S506
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise RuleError(f"{path.name}: cannot be read: {exc}") from exc


def _explain(path: Path, exc: ValidationError) -> str:
    problems = "; ".join(
        f"{'.'.join(str(part) for part in err['loc']) or 'file'}: {err['msg']}" for err in exc.errors()
    )
    return f"{path.name}: {problems}"


def rules_directory() -> Path:
    return _PACKAGED if _PACKAGED.is_dir() else _REPOSITORY


def load_rules(directory: Path | str | None = None) -> RuleSet:
    """Read every ``*.yaml`` rule in ``directory``. Raises RuleError on any problem."""
    folder = Path(directory) if directory is not None else rules_directory()
    if not folder.is_dir():
        raise RuleError(f"rules folder not found: {folder}")

    sources_path = folder / SOURCES_FILE
    try:
        sources = Sources.model_validate(_read(sources_path))
    except ValidationError as exc:
        raise RuleError(_explain(sources_path, exc)) from exc

    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for path in sorted(folder.glob("*.yaml")):
        if path.name.startswith("_"):
            continue
        try:
            rule = Rule.model_validate(_read(path))
        except ValidationError as exc:
            raise RuleError(_explain(path, exc)) from exc
        if rule.id in seen:
            raise RuleError(f"{path.name}: rule id {rule.id} is already used in {seen[rule.id]}")
        if path.stem != rule.id.rsplit("-", 1)[0].lower():
            raise RuleError(f"{path.name}: file name does not match rule id {rule.id}")
        seen[rule.id] = path.name
        rules.append(rule)
    if not rules:
        raise RuleError(f"no rule files found in {folder}")
    rules.sort(key=lambda rule: (rule.hardening, rule.severity.rank, rule.id))
    return RuleSet(rules=rules, sources=sources)


@lru_cache(maxsize=1)
def default_rules() -> RuleSet:
    return load_rules()
