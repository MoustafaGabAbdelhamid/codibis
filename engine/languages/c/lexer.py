"""C lexer: turns source text into tokens without comments.

String contents stay inside one token, so ``"strcpy(a, b)"`` in a string or a
comment can never look like code. Preprocessor lines are read separately:
``#define`` gives constants, ``#if 0`` blocks are dropped.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ...deadline import Deadline
from ...models import FileIssue
from ...source import SourceFile

IDENT, NUMBER, STRING, CHAR, PUNCT = "id", "num", "str", "chr", "op"

_TOKEN = re.compile(
    r"""
    (?P<space>[ \t\f\v]+|\\[ \t]*(?:\r\n|\r|\n))
  | (?P<newline>\r\n|\r|\n)
  | (?P<block>/\*.*?(?:\*/|\Z))
  | (?P<line>//(?:\\(?:\r\n|\r|\n)|[^\r\n])*)
  | (?P<str>(?:u8|[LuU])?"(?:\\(?:\r\n|[\s\S])|[^"\\\r\n])*(?P<strend>"?))
  | (?P<chr>[LuU]?'(?:\\[\s\S]|[^'\\\r\n])*(?P<chrend>'?))
  | (?P<num>\.?\d(?:[eEpP][+-]|[\w.])*)
  | (?P<id>[A-Za-z_$][\w$]*)
  | (?P<op>->|\+\+|--|<<=|>>=|\.\.\.|[-+*/%&|^=!<>]=|&&|\|\||<<|>>|[^\w\s])
  | (?P<other>.)
    """,
    re.VERBOSE | re.DOTALL,
)
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b"}
_ESCAPE = re.compile(r"\\(x[0-9a-fA-F]+|[0-7]{1,3}|\r\n|[\s\S])")
_PAIRS = {")": "(", "]": "[", "}": "{"}


@dataclass(slots=True)
class Token:
    kind: str
    text: str
    line: int
    start: int
    end: int

    @property
    def value(self) -> str:
        """The characters a string literal stands for."""
        body = self.text[self.text.index('"') + 1 :]
        body = body[:-1] if body.endswith('"') else body
        return _ESCAPE.sub(_unescape, body) if "\\" in body else body


def _unescape(match: re.Match[str]) -> str:
    code = match.group(1)
    if code[0] == "x":
        return chr(int(code[1:], 16) & 0xFF)
    if code[0] in "01234567":
        return chr(int(code, 8) & 0xFF)
    if code in ("\n", "\r", "\r\n"):
        return ""
    return _ESCAPES.get(code, code)


@dataclass
class Macro:
    name: str
    body: list[Token]
    params: list[str] | None = None
    line: int = 0


@dataclass
class LexedC:
    tokens: list[Token] = field(default_factory=list)
    macros: dict[str, Macro] = field(default_factory=dict)
    includes: list[tuple[str, int]] = field(default_factory=list)  # only those outside every #if
    code_line: int | None = None  # where the first code starts, or the #if around it
    comments: list[tuple[int, str, bool]] = field(default_factory=list)
    issues: list[FileIssue] = field(default_factory=list)
    match: dict[int, int] = field(default_factory=dict)
    choices: dict[int, list["Choice"]] = field(default_factory=dict)  # by first token, the outermost last


@dataclass(slots=True)
class Choice:
    """An ``#if`` whose branches are all part of the tokens, although only one of them is compiled."""

    branches: list[tuple[int, int]]  # half-open range of token indexes
    exhaustive: bool  # it has an #else, so one of the branches is always there


@dataclass
class _Conditional:
    """An ``#if`` with its branches. Tokens of every branch are kept apart until ``#endif``."""

    branches: list[list[Token]]
    dead: bool
    line: int = 0
    name: str = ""  # of "#ifndef NAME"
    guard: bool = False  # "#ifndef NAME / #define NAME" around a whole header is no real condition
    exhaustive: bool = False  # it has an #else


def lex(source: SourceFile, deadline: Deadline) -> LexedC:
    result = LexedC()
    text = source.text.replace("\0", " ")
    current: list[Token] = result.tokens
    stack: list[_Conditional] = []
    directive: list[Token] | None = None
    line, line_has_code = 1, False
    unterminated: tuple[int, str] | None = None
    joined: list[_Conditional] = []

    for match in _TOKEN.finditer(text):
        deadline.check()
        kind, piece = match.lastgroup or "", match.group()
        if kind in {"strend", "chrend"}:
            kind = kind[:3]
        if kind == "newline":
            if directive is not None:
                current = _directive(directive, result, stack, current, joined)
                directive = None
            line += 1
            line_has_code = False
            continue
        breaks = 0 if "\n" not in piece and "\r" not in piece else len(re.findall(r"\r\n|\r|\n", piece))
        if kind in {"block", "line"}:
            result.comments.append((line, piece, not line_has_code))
            if kind == "block" and not piece.endswith("*/"):
                unterminated = unterminated or (line, "a comment that starts here is never closed")
        elif kind not in {"space", "other"}:
            if (kind == "str" and not match["strend"]) or (kind == "chr" and not match["chrend"]):
                unterminated = unterminated or (line, "a quote that opens here is never closed")
            token = Token(kind, piece, line, match.start(), match.end())
            if piece == "#" and not line_has_code and directive is None:
                directive = []
            elif directive is not None:
                directive.append(token)
            else:
                current.append(token)
                if result.code_line is None:
                    outer = _condition(stack)
                    result.code_line = outer.line if outer else line
            line_has_code = True
        line += breaks
    if directive is not None:
        current = _directive(directive, result, stack, current, joined)
    while stack:  # "#endif" is missing
        current = _close(stack, result.tokens, joined)

    if unterminated:
        number, reason = unterminated
        result.issues.append(
            FileIssue(file=source.path, kind="syntax", line=number, message=f"Syntax error on line {number}: {reason}.")
        )
    _pair_brackets(result, source.path, deadline)
    _find_choices(result, joined)
    return result


def _condition(stack: list[_Conditional]) -> _Conditional | None:
    """The outermost ``#if`` that really depends on something."""
    return next((entry for entry in stack if not entry.guard), None)


def _directive(
    tokens: list[Token], result: LexedC, stack: list[_Conditional], current: list[Token], joined: list[_Conditional]
) -> list[Token]:
    """Handle one preprocessor line and return the list that receives the next tokens."""
    if not tokens:
        return current
    name, rest = tokens[0].text, tokens[1:]
    if name in {"if", "ifdef", "ifndef"}:
        dead = name == "if" and [token.text for token in rest] == ["0"]
        label = rest[0].text if name == "ifndef" and rest and result.code_line is None else ""
        stack.append(_Conditional([[]], dead, tokens[0].line, label))
        return stack[-1].branches[-1]
    if name in {"else", "elif", "elifdef", "elifndef"} and stack:
        stack[-1].branches.append([])
        stack[-1].exhaustive = name == "else"
        return stack[-1].branches[-1]
    if name == "endif" and stack:
        return _close(stack, result.tokens, joined)
    if name == "define" and rest and rest[0].kind == IDENT:
        macro, body, params = rest[0], rest[1:], None
        if body and body[0].text == "(" and body[0].start == macro.end:
            closing = next((i for i, token in enumerate(body) if token.text == ")"), len(body) - 1)
            params = [token.text for token in body[1:closing] if token.kind == IDENT]
            body = body[closing + 1 :]
        result.macros.setdefault(macro.text, Macro(macro.text, body, params, macro.line))
        if stack and stack[-1].name == macro.text and result.code_line is None:
            stack[-1].guard = True
    elif name == "include" and rest:
        text = rest[0].text.strip('"') if rest[0].kind == STRING else "".join(t.text for t in rest).strip("<>")
        if _condition(stack) is None:
            result.includes.append((text, tokens[0].line))
    return current


def _balanced(tokens: list[Token]) -> bool:
    depth = 0
    for token in tokens:
        if token.text in {"{", "("}:
            depth += 1
        elif token.text in {"}", ")"}:
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def _close(stack: list[_Conditional], top: list[Token], joined: list[_Conditional]) -> list[Token]:
    """Join the branches of a finished ``#if`` into the surrounding code.

    All branches are analysed when each is complete in itself. When a branch
    opens a brace that is closed later, only the first one is used, because
    two opening braces would not match one closing brace.
    """
    finished = stack.pop()
    target = stack[-1].branches[-1] if stack else top
    branches = finished.branches[1:] if finished.dead else finished.branches
    if all(_balanced(branch) for branch in branches):
        for branch in branches:
            target.extend(branch)
        if not finished.dead and any(branches):
            joined.append(finished)
    elif branches:
        target.extend(next((branch for branch in branches if branch), []))
    return target


def _find_choices(result: LexedC, joined: list[_Conditional]) -> None:
    """Where the branches ended up in the list of all tokens."""
    edges = {id(branch[at]) for entry in joined for branch in entry.branches if branch for at in (0, -1)}
    where = {id(token): index for index, token in enumerate(result.tokens) if id(token) in edges} if edges else {}
    for entry in joined:
        filled = [branch for branch in entry.branches if branch]
        if any(id(branch[at]) not in where for branch in filled for at in (0, -1)):
            continue  # it was inside a branch that is not used
        branches = [(where[id(branch[0])], where[id(branch[-1])] + 1) for branch in filled]
        exhaustive = entry.exhaustive and len(filled) == len(entry.branches)
        result.choices.setdefault(branches[0][0], []).append(Choice(branches, exhaustive))


def _pair_brackets(result: LexedC, path: str, deadline: Deadline) -> None:
    stack: list[int] = []
    problem: int | None = None
    for index, token in enumerate(result.tokens):
        deadline.check()
        if token.kind != PUNCT:
            continue
        if token.text in "([{":
            stack.append(index)
        elif token.text in _PAIRS:
            # A "}" also ends brackets that were left open inside; a stray ")" does not close a "{".
            while token.text == "}" and stack and result.tokens[stack[-1]].text != "{":
                unclosed = result.tokens[stack.pop()]
                problem = problem or unclosed.line
            if stack and result.tokens[stack[-1]].text == _PAIRS[token.text]:
                opening = stack.pop()
                result.match[opening] = index
                result.match[index] = opening
            else:
                problem = problem or token.line
    if stack:
        problem = problem or result.tokens[stack[0]].line
    if problem is not None and not result.issues:
        message = f"Syntax error on line {problem}: brackets do not match. The rest of the file was still checked."
        result.issues.append(FileIssue(file=path, kind="syntax", line=problem, message=message))
