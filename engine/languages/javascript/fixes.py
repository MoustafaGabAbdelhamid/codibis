"""Builds the edit that repairs a finding in JavaScript code.

Only changes that need no knowledge about the rest of the program are offered.
Shell commands and file paths stay with written advice.
"""

from __future__ import annotations

import json
import re

from ...fixkit import FixPlan, NoFix, unique_name
from ...flow import Hit
from ...models import TextEdit
from ...secrets_check import normalise
from ...source import SourceFile
from ..python.html_context import ADVICE, WHY, places
from ..python.values import Part, Value
from .parser import Node, literal
from .taint import JavaScriptFlow

_ESCAPE_HELPER = '''function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
}
'''
_BROWSER = re.compile(r"\b(document|window|localStorage)\.")
_NODE = re.compile(r"\b(require\s*\(|process\.|module\.exports|__dirname)|\bfrom\s+[\"']node:")
_QUESTION_MARK = re.compile(r"""["'](mysql2?(/promise)?|sqlite3?|better-sqlite3|node:sqlite)["']""")
_NUMBERED = re.compile(r"""["'](pg|pg-promise|postgres)["']""")
_VALUE_PLACE = re.compile(r"(?i)([=<>]|\blike|\bin\s*\(|\bvalues\s*\([^)]*|\bset\b.*=.*|\blimit|\boffset|\bbetween(\s+\S+\s+and)?)\s*$")
_IN_LIST = re.compile(r"(?i)\bin\s*\((\s*[^()]*,)?\s*$")
_ROW_COUNT = re.compile(r"(?i)\b(limit|offset)\s*$")


class JavaScriptFixer:
    def __init__(self, source: SourceFile, tree: Node, flow: JavaScriptFlow, hits: list[Hit]) -> None:
        self.source, self.tree, self.flow = source, tree, flow
        self.secrets = [(str(h.extra["name"]), str(h.extra["secret"])) for h in hits if h.extra.get("secret")]
        self._assigned: dict[str, str] = {}

    def build(self, strategy: str, hit: Hit) -> FixPlan:
        builder = {
            "parameterize_query": self.parameterize_query,
            "escape_output": self.escape_output,
            "literal_eval": self.json_parse,
            "strong_hash": self.strong_hash,
            "env_secret": self.env_secret,
        }.get(strategy)
        if builder is None:
            raise NoFix("There is no automatic fix for this. Follow the advice above.")
        return builder(hit)

    # -- edits --------------------------------------------------------------

    def text(self, node: Node) -> str:
        return self.source.text[node.start : node.end]

    def replace(self, node: Node, new: str) -> TextEdit:
        line, column = self.source.position(node.start)
        end_line, end_column = self.source.position(node.end)
        return TextEdit(line=line, column=column, end_line=end_line, end_column=end_column, replacement=new)

    def _quoted(self, text: str, near: Node) -> str:
        """A string literal with the quotes the file uses at this place."""
        inner = json.dumps(text, ensure_ascii=False)
        if "'" in self.text(near) and '"' not in self.text(near):
            return "'" + inner[1:-1].replace('\\"', '"').replace("'", "\\'") + "'"
        return inner

    def _after_imports(self) -> int:
        """The line after the last import at the top of the file."""
        line = 1
        for node in self.tree.children:
            text = self.text(node)
            imports = node.kind == "import_statement" or "declaration" in node.kind and "require(" in text
            if not (imports or node.kind == "expression_statement" and literal(node.children[0], self.source) is not None):
                if node.kind != "hash_bang_line":
                    break
            line = self.source.position(node.end)[0] + 1
        return line

    # -- strategies ---------------------------------------------------------

    def parameterize_query(self, hit: Hit) -> FixPlan:
        call, arg, value = hit.node, hit.arg, hit.value
        assert isinstance(call, Node) and isinstance(value, Value)
        arguments = call.get("arguments")
        if not isinstance(arg, Node) or arguments is None or arg.kind not in {"template_string", "binary_expression"}:
            raise NoFix("The query is put together somewhere else. Put a placeholder there and pass the values separately.")
        if len(arguments.children) > 1 and not self.flow.is_callback(arguments.children[1]):
            raise NoFix("The call already passes values. Add this one to them and put a placeholder into the text.")
        numbered, plain = _NUMBERED.search(self.source.text), _QUESTION_MARK.search(self.source.text)
        if bool(numbered) == bool(plain):
            raise NoFix("The database driver is not visible in this file, so the right placeholder (? or $1) is not known.")
        if hit.sink_name.rsplit(".", 1)[-1] in {"prepare()", "exec()"}:
            raise NoFix("Put a placeholder into the text, and pass the value in the call that runs the statement.")
        text, values = self._with_placeholders(value.parts, bool(numbered), hit.sink_name.endswith("execute()"))
        plan = FixPlan(note=hit.rule.autofix.note)
        plan.main = [self.replace(arg, f"{self._literal_like(text, arg)}, [{', '.join(values)}]")]
        return plan

    def _literal_like(self, text: str, arg: Node) -> str:
        if arg.kind == "template_string" and "\n" in text:
            return "`" + text.replace("\\", "\\\\").replace("`", "\\`").replace("${", "\\${") + "`"
        return self._quoted(text, arg)

    def _with_placeholders(self, parts: tuple[Part, ...], numbered: bool, prepared: bool) -> tuple[str, list[str]]:
        text, values = "", []
        texts = [part.text for part in parts]
        for index, part in enumerate(parts):
            constant = texts[index]
            if constant is not None:
                text += constant
                continue
            if not isinstance(part.node, Node):
                raise NoFix("A part of the query is not visible here.")
            value = self.text(part.node)
            after = texts[index + 1] if index + 1 < len(parts) else ""
            opened, closed = re.search(r"'(%?)$", text), re.match(r"(%?)'", after or "")
            if opened and closed and after is not None:  # LIKE '%${term}%' becomes LIKE ? with `%${term}%`
                text = text[: opened.start()]
                texts[index + 1] = after[closed.end() :]
                if opened[1] or closed[1]:
                    value = f"`{opened[1]}${{{value}}}{closed[1]}`"
            elif _IN_LIST.search(text):  # "1,2,3" would become one text
                raise NoFix("A list for IN (...) needs one placeholder per element.")
            elif _ROW_COUNT.search(text):  # MySQL refuses LIMIT '10'
                if prepared and not numbered:
                    raise NoFix("Drivers do not agree on a placeholder after LIMIT here. Put Number() around the value instead.")
                value = f"Number({value})"
            if text.count("'") % 2:
                raise NoFix("The value is only a part of a text in quotes. Pass the whole text as one value.")
            if not _VALUE_PLACE.search(text):
                raise NoFix("A placeholder can stand only for a value, not for a table, a column or a sort order. Check it against a fixed list.")
            values.append(value)
            text += f"${len(values)}" if numbered else "?"
        return text, values

    def escape_output(self, hit: Hit) -> FixPlan:
        value, arg = hit.value, hit.arg
        assert isinstance(value, Value) and isinstance(hit.node, Node)
        if not isinstance(arg, Node) or hit.extra.get("message"):
            place = next((place for place in places(value.parts) if place in WHY), "")
            raise NoFix(ADVICE.get(place, "Follow the advice above."))
        target = hit.node.get("left")
        prop = target.get("property") if target is not None else None
        if prop is not None and self.text(prop) == "innerHTML" and "<" not in value.text and hit.node.kind == "assignment_expression":
            plan = FixPlan(warning="The text is shown as it is from now on. HTML tags in it are no longer turned into formatting.")
            plan.main = [self.replace(prop, "textContent")]
            return plan
        found: list[Node] = []
        for part, place in zip(value.parts, places(value.parts), strict=True):
            if not any(taint.live(hit.rule.id) for taint in part.taints):
                continue
            if place in WHY:
                raise NoFix(ADVICE[place])
            if not isinstance(part.node, Node) or not arg.start <= part.node.start < part.node.end <= arg.end:
                raise NoFix("The page is put together somewhere else. Escape the value where it is added.")
            found.append(part.node)
        if not found:
            raise NoFix("Escape the value where it is added to the page.")
        plan = FixPlan(note="The value is shown as plain text from now on.")
        plan.main = [self.replace(node, f"escapeHtml({self.text(node)})") for node in found]
        if not re.search(r"\bescapeHtml\b", self.source.text):
            line = self._after_imports()
            before = "\n" if line > 1 else ""
            plan.setup = [TextEdit(line=line, column=0, end_line=line, end_column=0, replacement=f"{before}{_ESCAPE_HELPER}")]
            if self.source.line(line).strip():
                plan.setup[0].replacement += "\n"
        return plan

    def json_parse(self, hit: Hit) -> FixPlan:
        call, arg = hit.node, hit.arg
        assert isinstance(call, Node) and isinstance(hit.value, Value)
        function = call.get("function")
        if not isinstance(arg, Node) or function is None or hit.value.built:
            raise NoFix("The code is put together from several parts. Map the allowed actions to functions instead.")
        plan = FixPlan(warning=hit.rule.autofix.note)
        plan.main = [self.replace(function, "JSON.parse")]
        return plan

    def strong_hash(self, hit: Hit) -> FixPlan:
        assert isinstance(hit.node, Node)
        arguments = hit.node.get("arguments")
        name = arguments.children[0] if arguments is not None and arguments.children else None
        if literal(name, self.source) is None or name is None:
            raise NoFix("The name of the hash function is not a plain text value.")
        plan = FixPlan(note=hit.rule.autofix.note)
        plan.warning = "The result is different and longer. MD5 or SHA-1 values that are already stored will not match any more."
        plan.main = [self.replace(name, self._quoted("sha256", name))]
        return plan

    def env_secret(self, hit: Hit) -> FixPlan:
        value = hit.arg
        assert isinstance(value, Node)
        text = self.source.text
        if _BROWSER.search(text) and not _NODE.search(text):
            raise NoFix("This code runs in the browser, where every visitor can read it. Keep the secret on the server.")
        base = re.sub(r"[^A-Z0-9_]", "", normalise(str(hit.extra.get("name") or "")).upper())
        if hit.extra.get("form") in {"text", "wrapped"} or not base:
            raise NoFix("Move this value to an environment variable or a secrets manager.")
        parent = value.parent
        if hit.extra.get("form") == "fallback" and parent is not None and parent.kind == "binary_expression":
            left = parent.get("left")
            if left is None or not self.text(left).startswith("process.env"):
                raise NoFix("Remove the fixed fallback value and read the secret from an environment variable.")
            plan = FixPlan(note="Without the fallback the value is undefined when the variable is not set. Stop the program in that case.")
            plan.main = [self.replace(parent, self.text(left))]
            return plan
        secret = str(hit.extra["secret"])
        others = {normalise(name).upper() for name, other in self.secrets if other != secret}
        others |= {name for name, other in self._assigned.items() if other != secret}
        used = set(re.findall(r"process\.env\.(\w+)", text))
        name = unique_name(base, self._surroundings(value), used, others)
        self._assigned[name] = secret
        plan = FixPlan(note=f"Set the environment variable {name} before you start the program. {hit.rule.autofix.note}")
        plan.main = [self.replace(value, f"process.env.{name}")]
        return plan

    def _surroundings(self, node: Node) -> list[str]:
        """Names around a value, the nearest first."""
        found: list[str] = []
        parent = node.parent
        while parent is not None:
            name = {"pair": "key", "variable_declarator": "name"}.get(parent.kind)
            inner = parent.get(name) if name else None
            if inner is not None:
                found.append(re.sub(r"[^A-Z0-9_]", "", normalise(literal(inner, self.source) or self.text(inner)).upper()))
            parent = parent.parent
        return [name for name in found[1:] if name] or [""]
