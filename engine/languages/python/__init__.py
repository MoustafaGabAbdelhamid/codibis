"""Python analyzer: parse, follow taint, look for dangerous calls and secrets."""

from __future__ import annotations

import io
import re
import tokenize

from ...deadline import Deadline
from ...fixkit import FixPlan, NoFix
from ...flow import Hit
from ...loader import RuleSet
from ...models import FileIssue, Language
from ...source import SourceFile
from .checks import find_secrets
from .fixes import PythonFixer
from .parser import parse_python
from .taint import FlowAnalyzer


class PythonAnalysis:
    """The result of analysing one Python file, before it becomes findings."""

    language = Language.PYTHON

    def __init__(self, source: SourceFile, rules: RuleSet, deadline: Deadline) -> None:
        parsed = parse_python(source, deadline)
        self.source = source
        self.issues: list[FileIssue] = parsed.issues
        self._flow = FlowAnalyzer(source, parsed.tree, rules, deadline)
        self.hits: list[Hit] = self._flow.run()
        for rule in rules.for_language(Language.PYTHON):
            if rule.kind == "secret":
                self.hits.extend(find_secrets(source, parsed.tree, rule))
        for name, line in self._flow.failed_functions:
            message = f"{name} is nested too deeply and was only partly checked."
            self.issues.append(FileIssue(file=source.path, kind="internal", line=line, message=message))
        for line in sorted(self._flow.failed_lines)[:20]:
            message = "The analyzer failed on this statement and went on with the next one."
            self.issues.append(FileIssue(file=source.path, kind="internal", line=line, message=message))
        self._fixer: PythonFixer | None = None

    def span(self, hit: Hit) -> tuple[int, int, int, int]:
        return self.source.span(hit.node)

    def fix(self, strategy: str, hit: Hit) -> FixPlan:
        if hit.extra.get("advice"):
            raise NoFix(str(hit.extra["advice"]))
        if self._fixer is None:
            self._fixer = PythonFixer(self._flow, self.hits)
        return self._fixer.build(strategy, hit)

    def comments(self) -> list[tuple[int, str, bool]]:
        """Comments as ``(line, text, stands alone)``. Text inside strings is not a comment."""
        found: list[tuple[int, str, bool]] = []
        text = "\n".join(self.source.lines)
        try:
            for token in tokenize.generate_tokens(io.StringIO(text).readline):
                if token.type == tokenize.COMMENT:
                    alone = not token.line[: token.start[1]].strip()
                    found.append((token.start[0], token.string, alone))
        except (tokenize.TokenError, SyntaxError, ValueError):
            last = found[-1][0] if found else 0
            for number, line in enumerate(self.source.lines[last:], last + 1):
                match = re.search(r"#\s*sca-ignore.*", line)
                if match:
                    found.append((number, match.group(), not line[: match.start()].strip()))
        return found
