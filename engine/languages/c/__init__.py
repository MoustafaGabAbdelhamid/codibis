"""C analyzer: lex, recover structure, follow buffers and text."""

from __future__ import annotations

from ...deadline import Deadline
from ...fixkit import FixPlan
from ...flow import Hit
from ...loader import RuleSet
from ...models import FileIssue, Language
from ...source import SourceFile
from .checks import CFlow, find_secrets
from .fixes import CFixer
from .lexer import lex
from .parser import CParser


class CAnalysis:
    """The result of analysing one C file, before it becomes findings."""

    language = Language.C

    def __init__(self, source: SourceFile, rules: RuleSet, deadline: Deadline) -> None:
        self.source = source
        self._lexed = lex(source, deadline)
        self._parser = CParser(self._lexed, deadline)
        self._parsed = self._parser.parse()
        self.issues: list[FileIssue] = self._lexed.issues
        flow = CFlow(source, self._parser, self._parsed, rules, deadline)
        self.hits: list[Hit] = flow.run()
        for rule in rules.for_language(Language.C):
            if rule.kind == "secret":
                self.hits.extend(find_secrets(source, self._parser, self._parsed, rule))
        for name, line in flow.failed:
            message = f"{name} is nested too deeply and was only partly checked."
            self.issues.append(FileIssue(file=source.path, kind="internal", line=line, message=message))
        for line in sorted(flow.failed_lines)[:20]:
            message = "The analyzer failed on this statement and went on with the next one."
            self.issues.append(FileIssue(file=source.path, kind="internal", line=line, message=message))
        self._fixer: CFixer | None = None

    def span(self, hit: Hit) -> tuple[int, int, int, int]:
        start, end = hit.node  # type: ignore[misc]
        return (*self.source.position(start), *self.source.position(end))

    def fix(self, strategy: str, hit: Hit) -> FixPlan:
        if self._fixer is None:
            self._fixer = CFixer(self.source, self._parser, self._parsed, self.hits)
        return self._fixer.build(strategy, hit)

    def comments(self) -> list[tuple[int, str, bool]]:
        return self._lexed.comments
