"""The two contracts that hold the project together: Finding and Rule.

Every client (web app, VS Code extension, CLI) reads ``Finding`` and
``ScanResult``; the engine reads ``Rule``. Positions follow Python's own
convention: lines start at 1, columns start at 0 and count characters.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from .links import owasp_label
from .version import VERSION


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"

    @property
    def rank(self) -> int:
        """0 is the worst, so sorting ascending puts Critical first."""
        return _SEVERITY_ORDER.index(self)


_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]


class Confidence(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"

    @property
    def rank(self) -> int:
        return _CONFIDENCE_ORDER.index(self)


_CONFIDENCE_ORDER = [Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW]


class Language(str, Enum):
    PYTHON = "python"
    C = "c"
    JAVASCRIPT = "javascript"


LanguageChoice = Literal["auto", "python", "c", "javascript"]

# --------------------------------------------------------------------------
# Finding and ScanResult: what every client reads
# --------------------------------------------------------------------------


class PathStep(BaseModel):
    """One step of the attack path, from where data enters to where it hurts."""

    line: int
    label: Literal["source", "flows", "sink"]
    code: str
    note: str = ""


class TextEdit(BaseModel):
    """Replace the text between two positions. An empty range is an insertion."""

    line: int
    column: int = 0
    end_line: int
    end_column: int
    replacement: str


class Autofix(BaseModel):
    available: bool = False
    strategy: str | None = None
    edits: list[TextEdit] = Field(default_factory=list)
    private: bool = Field(default=False, description="The edits repeat a secret, so reports leave them out")
    before: str = ""
    after: str = ""
    note: str = ""
    warning: str = Field(
        default="", description="What changes for normal input. A fix with a warning is never part of 'fix all'"
    )


class Finding(BaseModel):
    id: str
    rule_id: str
    name: str
    cwe: str
    owasp: str
    owasp_note: str = ""
    severity: Severity
    severity_reason: str = ""
    confidence: Confidence
    confidence_reason: str = ""
    file: str
    line: int
    column: int
    end_line: int
    end_column: int = 0
    snippet: str
    context: str = Field(default="", description="The finding with two lines around it")
    context_line: int = Field(default=1, description="Line number of the first context line")
    message: str = ""
    path: list[PathStep] = Field(default_factory=list)
    explanation: str
    exploit: str = ""
    impact: str
    fix: str
    vulnerable_example: str = ""
    fixed_example: str = ""
    autofix: Autofix = Field(default_factory=Autofix)
    references: list[str] = Field(default_factory=list)
    hardening: bool = False
    suppressed: bool = False
    suppress_reason: str = ""


class FileIssue(BaseModel):
    """A file that was skipped or only partly analysed. Nothing is hidden silently."""

    file: str
    kind: Literal["syntax", "unsupported", "encoding", "too_large", "timeout", "limit", "internal"]
    message: str
    line: int | None = None


class Summary(BaseModel):
    Critical: int = 0
    High: int = 0
    Medium: int = 0
    Low: int = 0
    total: int = 0
    suppressed: int = 0


class FileStat(BaseModel):
    file: str
    language: Language
    lines: int
    findings: int = 0
    worst: Severity | None = None
    score: int = 100
    grade: Literal["A", "B", "C", "D", "F"] = "A"
    duration_ms: float = 0.0


class ScanResult(BaseModel):
    scan_id: str = ""
    project: str = ""
    tool_version: str = VERSION
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    language: str = "auto"
    languages: list[Language] = Field(default_factory=list)
    files_scanned: int = 0
    files: list[FileStat] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    summary: Summary = Field(default_factory=Summary)
    score: int = 100
    grade: Literal["A", "B", "C", "D", "F"] = "A"
    known: int = Field(default=0, description="Findings left out, because an earlier report already lists them")
    errors: list[FileIssue] = Field(default_factory=list)
    rules_run: list[str] = Field(default_factory=list)
    duration_ms: float = 0.0

    @property
    def open_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.suppressed]


# --------------------------------------------------------------------------
# Rule: what the engine loads from rules/*.yaml
# --------------------------------------------------------------------------

STRATEGIES = {
    "parameterize_query",
    "escape_output",
    "argv_no_shell",
    "bounded_copy",
    "replace_gets",
    "literal_format",
    "env_secret",
    "safe_path",
    "safe_loader",
    "literal_eval",
    "strong_hash",
    "set_argument",
    "secure_random",
    "check_range",
    "null_after_free",
}

NonEmpty = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
CweId = Annotated[str, StringConstraints(pattern=r"^CWE-\d+$")]
Policy = Literal["any", "built", "never"]
Guard = Literal["allow_list", "charset", "contained_path", "range_check", "web_host", "shell_quotes", "json_text"]


class _Strict(BaseModel):
    """Unknown keys are typing mistakes in a rule file, so they are errors."""

    model_config = ConfigDict(extra="forbid")


class ArgCondition(_Strict):
    """A condition on another argument of the same call.

    ``equals`` compares a constant; ``names`` is a list of glob patterns tested
    against the argument's dotted name or its string value. A missing argument
    never satisfies a condition.
    """

    arg: int | None = None
    kw: str | None = None
    equals: bool | int | str | None = None
    names: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _complete(self) -> "ArgCondition":
        if self.arg is None and self.kw is None:
            raise ValueError("a condition needs 'arg' or 'kw'")
        if self.equals is None and not self.names:
            raise ValueError("a condition needs 'equals' or 'names'")
        return self


def _regex(value: str) -> str:
    try:
        re.compile(value)
    except re.error as exc:
        raise ValueError(f"invalid regular expression {value!r}: {exc}") from exc
    return value


Regex = Annotated[str, AfterValidator(_regex)]


class Sink(_Strict):
    """Where dangerous data does its damage.

    ``call`` holds dotted names; ``*.execute`` matches any receiver.
    ``except_call`` names functions that match but are something else.
    ``syntax`` matches a language construct instead of a call: HTML returned
    from a web handler, a list index, or a sequence repeated with ``*``. In C it is
    a use of freed memory, or a number that decides about memory.
    ``assign`` names JavaScript properties that are dangerous to write, such as
    ``*.innerHTML``. ``address`` means that only the start of the value matters: in
    ``"https://api.example/" + name`` the visitor cannot choose the server.
    ``evidence`` is looked for in the surrounding code or text; ``not_evidence``
    shows that the call has a harmless purpose.
    """

    call: list[str] = Field(default_factory=list)
    except_call: list[str] = Field(default_factory=list)
    assign: list[str] = Field(default_factory=list)
    syntax: Literal["return_html", "index", "repeat", "freed_memory", "memory_number"] | None = None
    language: Language | None = None
    arg: int | None = None
    kw: list[str] = Field(default_factory=list)
    on_receiver: bool = False
    form: Literal["value", "shell_argv", "shell_args", "program"] = "value"
    when: list[ArgCondition] = Field(default_factory=list)
    unless: list[ArgCondition] = Field(default_factory=list)
    receiver: Regex = ""
    evidence: Regex = ""
    not_evidence: Regex = ""
    evidence_required: bool = False
    receiver_required: bool = False
    sources_only: bool = False
    remote_only: bool = False  # not for input of the person who runs the program
    from_param: Confidence | None = None  # report the parameter of a function too, with this confidence
    numeric: bool = False
    address: bool = False
    ignore_sanitizers: list[str] = Field(default_factory=list)
    cwe: CweId | None = None
    confidence: Confidence | None = None
    reason: str = ""  # why the confidence is not higher
    strategy: str | None = None
    autofix: bool = True
    note: str = ""
    # "unpack" is for Python archives, the others are for C
    check: Literal["always", "copy", "append", "format_copy", "scanf_width", "size", "literal", "free", "amount", "unpack"] | None = None
    dst: int | None = None
    src: int | None = None
    size: int | None = None
    fmt: int | None = None

    @field_validator("call", mode="before")
    @classmethod
    def _as_list(cls, value: object) -> object:
        return [value] if isinstance(value, str) else value

    @model_validator(mode="after")
    def _complete(self) -> "Sink":
        if sum([bool(self.call), bool(self.syntax), bool(self.assign)]) != 1:
            raise ValueError("a sink needs exactly one of 'call', 'assign' or 'syntax'")
        if self.strategy is not None and self.strategy not in STRATEGIES:
            raise ValueError(f"unknown autofix strategy {self.strategy!r}")
        return self


class Sanitizer(_Strict):
    """What makes a value safe for one rule.

    ``call`` names functions whose result is safe, ``guard`` names a check the
    code makes before the sink, and ``parameterized`` covers ``execute(q, params)``.
    ``danger`` lists the characters an attack needs: a pattern such as ``\\w+``
    protects only if it cannot match any of them. ``escapes_html`` marks functions
    that protect text and quoted attributes, but not a script or a whole address.
    """

    call: list[str] = Field(default_factory=list)
    escapes_html: bool = False
    guard: Guard | None = None
    danger: str = ""
    parameterized: bool = False

    @field_validator("call", mode="before")
    @classmethod
    def _as_list(cls, value: object) -> object:
        return [value] if isinstance(value, str) else value

    @model_validator(mode="after")
    def _one_kind(self) -> "Sanitizer":
        if sum([bool(self.call), self.guard is not None, self.parameterized]) != 1:
            raise ValueError("a sanitizer needs exactly one of 'call', 'guard' or 'parameterized'")
        if (self.guard == "charset") != bool(self.danger):
            raise ValueError("'danger' belongs to the 'charset' guard and is required there")
        return self


class Origins(_Strict):
    """How much proof each kind of origin needs before it is reported.

    Input from a remote user is always reported. ``any`` reports every value,
    ``built`` only a value joined into other text, and ``never`` stays silent.
    ``skip_first`` ignores a value that is itself the start of the text: for a
    path that is the base folder, not the part that can climb out of it.
    ``ignore`` names sources that do not count: a link cannot set the headers of
    the visitor who opens it, so they cannot cause an open redirect. ``asked``
    is for the address that was just asked for: ``built`` reports it once it was
    changed, because ``//evil.example/`` without its last ``/`` is another server.
    """

    local: Policy = "any"  # command line, environment, keyboard
    param: Policy = "never"  # parameter of a normal function, caller unknown
    other: Policy = "never"  # result of a call the engine cannot see into
    asked: Policy = "any"  # req.url
    ignore: list[NonEmpty] = Field(default_factory=list)  # input that cannot carry this attack
    skip_first: bool = False


class SecretSpec(_Strict):
    names: list[NonEmpty]
    not_names: list[NonEmpty] = Field(default_factory=list)
    placeholders: list[NonEmpty] = Field(default_factory=list)
    tokens: dict[str, NonEmpty] = Field(default_factory=dict)
    min_length: int = 6
    min_entropy: float = 2.5


class AutofixSpec(_Strict):
    strategy: str | None = None
    note: str = ""

    @field_validator("strategy")
    @classmethod
    def _known(cls, value: str | None) -> str | None:
        if value is not None and value not in STRATEGIES:
            raise ValueError(f"unknown autofix strategy {value!r}")
        return value


class Rule(_Strict):
    id: Annotated[str, StringConstraints(pattern=r"^(PY|C|JS|ALL)-[A-Z]+-\d{3}$")]
    name: NonEmpty
    language: list[Language]
    cwe: CweId
    also_cwe: list[CweId] = Field(default_factory=list)
    owasp: Annotated[str, StringConstraints(pattern=r"^A(0[1-9]|10):2025 \S")]
    owasp_note: str = ""
    severity: Severity
    severity_reason: NonEmpty
    kind: Literal["taint", "call", "pattern", "secret"]
    hardening: bool = False
    sinks: list[Sink] = Field(default_factory=list)
    sanitizers: list[Sanitizer] = Field(default_factory=list)
    origins: Origins = Field(default_factory=Origins)
    secret: SecretSpec | None = None
    message: NonEmpty
    explanation: NonEmpty
    exploit: NonEmpty
    impact: NonEmpty
    fix: NonEmpty
    example_vulnerable: NonEmpty
    example_fixed: NonEmpty
    example_vulnerable_c: str = ""
    example_fixed_c: str = ""
    example_vulnerable_js: str = ""
    example_fixed_js: str = ""
    autofix: AutofixSpec = Field(default_factory=AutofixSpec)
    references: list[Annotated[str, StringConstraints(pattern=r"^https://")]] = Field(min_length=2)

    @field_validator("language", mode="before")
    @classmethod
    def _as_list(cls, value: object) -> object:
        return [value] if isinstance(value, str) else value

    @model_validator(mode="after")
    def _complete(self) -> "Rule":
        if self.kind == "secret":
            if self.secret is None:
                raise ValueError("a 'secret' rule needs a 'secret' section")
        elif not self.sinks:
            raise ValueError(f"a {self.kind!r} rule needs at least one sink")
        if self.owasp != owasp_label(self.owasp):
            raise ValueError(f"OWASP category should read {owasp_label(self.owasp)!r}")
        number = self.cwe.split("-")[1]
        if not any(f"/{number}.html" in ref for ref in self.references):
            raise ValueError(f"references must include the {self.cwe} page")
        prefix = self.id.split("-")[0]
        expected = {"PY": [Language.PYTHON], "C": [Language.C], "JS": [Language.JAVASCRIPT]}.get(prefix)
        if expected is not None and self.language != expected:
            raise ValueError(f"rule id prefix {prefix!r} does not match language {self.language}")
        return self

    def examples(self, language: Language) -> tuple[str, str]:
        """The vulnerable and the fixed example, in this language when the rule has one."""
        special = {
            Language.C: (self.example_vulnerable_c, self.example_fixed_c),
            Language.JAVASCRIPT: (self.example_vulnerable_js, self.example_fixed_js),
        }.get(language, ("", ""))
        return special if special[0] else (self.example_vulnerable, self.example_fixed)
