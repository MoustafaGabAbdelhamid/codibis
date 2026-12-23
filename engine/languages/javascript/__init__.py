"""JavaScript analyzer: parse, follow taint, look for dangerous calls and secrets."""

from __future__ import annotations

from ...deadline import Deadline
from ...fixkit import FixPlan
from ...flow import Hit
from ...loader import RuleSet
from ...models import FileIssue, Language
from ...source import SourceFile
from .checks import find_secrets
from .fixes import JavaScriptFixer
from .parser import Node, parse_javascript
from .taint import JavaScriptFlow


class JavaScriptAnalysis:
    """The result of analysing one JavaScript file, before it becomes findings."""

    language = Language.JAVASCRIPT

    def __init__(self, source: SourceFile, rules: RuleSet, deadline: Deadline) -> None:
        self.source = source
        self._parsed = parse_javascript(source, deadline)
        self.issues: list[FileIssue] = self._parsed.issues
        self._flow = JavaScriptFlow(source, self._parsed.tree, rules, deadline)
        self.hits: list[Hit] = self._flow.run()
        for rule in rules.for_language(Language.JAVASCRIPT):
            if rule.kind == "secret":
                self.hits.extend(find_secrets(source, self._parsed.tree, rule))
        for name, line in self._flow.failed:
            message = f"{name} is nested too deeply and was only partly checked."
            self.issues.append(FileIssue(file=source.path, kind="internal", line=line, message=message))
        self._fixer: JavaScriptFixer | None = None

    def span(self, hit: Hit) -> tuple[int, int, int, int]:
        assert isinstance(hit.node, Node)
        return (*self.source.position(hit.node.start), *self.source.position(hit.node.end))

    def fix(self, strategy: str, hit: Hit) -> FixPlan:
        if self._fixer is None:
            self._fixer = JavaScriptFixer(self.source, self._parsed.tree, self._flow, self.hits)
        return self._fixer.build(strategy, hit)

    def comments(self) -> list[tuple[int, str, bool]]:
        return self._parsed.comments
