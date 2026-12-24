"""Finds functions, statements and declarations in a list of C tokens.

This is not a full C parser. It recovers just enough structure to follow a
value through a function body: blocks, conditions, loops, declarations.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from ...deadline import Deadline
from .lexer import CHAR, IDENT, NUMBER, PUNCT, STRING, Choice, LexedC, Macro, Token

NUMERIC_TYPES = frozenset(
    """int long short unsigned signed size_t ssize_t float double bool _Bool int8_t int16_t int32_t int64_t
    uint8_t uint16_t uint32_t uint64_t uint u8 u16 u32 u64 uintptr_t intptr_t ptrdiff_t off_t time_t pid_t
    uid_t gid_t mode_t socklen_t DWORD WORD UINT INT LONG ULONG BOOL SHORT USHORT LONGLONG ULONGLONG SIZE_T SSIZE_T
    INT16 INT32 INT64 UINT16 UINT32 UINT64 FLOAT32 FLOAT64 DWORD32 DWORD64 Py_ssize_t Py_hash_t Py_UCS4
    gint guint gsize gssize""".split()
)
CHAR_TYPES = frozenset(["char", "wchar_t", "uint8_t", "u_char", "BYTE", "TCHAR", "CHAR", "u8", "int8_t", "UINT8", "INT8", "UCHAR"])
QUALIFIERS = frozenset(
    "const static register volatile extern inline auto restrict __restrict _Atomic _Thread_local constexpr".split()
)
TYPE_WORDS = NUMERIC_TYPES | CHAR_TYPES | QUALIFIERS | {"void", "struct", "union", "enum", "FILE"}
KEYWORDS = frozenset(
    "if else while do for switch case default return break continue goto sizeof typedef _Alignof alignof".split()
)
TYPE_SIZES = {
    "char": 1, "int8_t": 1, "uint8_t": 1, "u_char": 1, "u8": 1, "BYTE": 1, "CHAR": 1, "bool": 1, "_Bool": 1,
    "short": 2, "int16_t": 2, "uint16_t": 2, "u16": 2, "WORD": 2,
    "int": 4, "float": 4, "int32_t": 4, "uint32_t": 4, "u32": 4, "unsigned": 4, "signed": 4, "uint": 4,
    "DWORD": 4, "wchar_t": 4, "INT32": 4, "UINT32": 4, "FLOAT32": 4, "INT16": 2, "UINT16": 2, "UINT8": 1, "INT8": 1,
    "UCHAR": 1, "INT64": 8, "UINT64": 8, "FLOAT64": 8, "Py_ssize_t": 8,
    "long": 8, "double": 8, "size_t": 8, "ssize_t": 8, "int64_t": 8, "uint64_t": 8, "u64": 8,
}  # fmt: skip

Range = tuple[int, int]  # half-open range of token indexes


@dataclass(slots=True)
class Stmt:
    kind: str
    span: Range = (0, 0)
    cond: Range | None = None
    init: Range | None = None
    step: Range | None = None
    body: list["Stmt"] = field(default_factory=list)
    orelse: list["Stmt"] = field(default_factory=list)


@dataclass(slots=True)
class Parameter:
    name: str
    numeric: bool
    line: int
    pointer: bool = False


@dataclass(slots=True)
class Function:
    name: str
    params: list[Parameter]
    variadic: bool
    line: int
    body: list[Stmt]
    static: bool = False  # only this file can call it


@dataclass(slots=True)
class Declarator:
    """One variable of a declaration: ``char *p, buf[64] = "x"`` has two."""

    name: str
    index: int  # token index of the name
    base: str
    pointer: bool
    sizes: list[Range]
    init: Range | None
    numeric: bool


@dataclass
class ParsedC:
    lexed: LexedC
    functions: list[Function] = field(default_factory=list)
    globals: list[Range] = field(default_factory=list)
    struct_fields: dict[str, int | None] = field(default_factory=dict)
    struct_numbers: set[str] = field(default_factory=set)
    failed: list[tuple[str, int]] = field(default_factory=list)


class CParser:
    def __init__(self, lexed: LexedC, deadline: Deadline) -> None:
        self.lexed = lexed
        self.deadline = deadline
        self.tokens = lexed.tokens
        self.match = lexed.match

    # -- file level --------------------------------------------------------

    def parse(self) -> ParsedC:
        parsed = ParsedC(self.lexed)
        tokens, index, start = self.tokens, 0, 0
        while index < len(tokens):
            self.deadline.check()
            text = tokens[index].text if tokens[index].kind == PUNCT else ""
            if text == "{":
                closing = self.match.get(index, len(tokens))
                if index and tokens[index - 1].kind == STRING and index > 1 and tokens[index - 2].text == "extern":
                    index += 1
                    start = index
                    continue
                header = self._function_header(index, start)
                if header is not None:
                    name_index, opening = header
                    parameters, variadic = self._parameters(opening)
                    token = tokens[name_index]
                    try:
                        body = self._block(index + 1, closing)
                    except RecursionError:  # thousands of nested blocks
                        parsed.failed.append((f"{token.text}()", token.line))
                        body = []
                    static = any(t.text == "static" for t in tokens[start:name_index])
                    parsed.functions.append(Function(token.text, parameters, variadic, token.line, body, static))
                    index = start = closing + 1
                    continue
                if any(t.text in {"struct", "union"} for t in tokens[start:index]) and "=" not in {
                    t.text for t in tokens[start:index]
                }:
                    self._struct(index + 1, closing, parsed)
                index = closing + 1
                continue
            if text in "([" and text and index in self.match:
                index = self.match[index] + 1
                continue
            if text == ";":
                if index > start:
                    parsed.globals.append((start, index))
                start = index + 1
            elif text == "}":
                start = index + 1
            index += 1
        return parsed

    def _function_header(self, brace: int, start: int) -> tuple[int, int] | None:
        """``name(...) {`` with an optional attribute between ``)`` and ``{``."""
        index = brace - 1
        while index > start and self.tokens[index].kind == IDENT and self.tokens[index].text not in KEYWORDS:
            index -= 1  # trailing macro such as NORETURN
        while index > start and self.tokens[index].text == ")":
            opening = self.match.get(index)
            if opening is None or opening <= start:
                return None
            name = self.tokens[opening - 1]
            if name.kind != IDENT or name.text in KEYWORDS:
                return None
            if name.text.startswith("__attribute"):
                index = opening - 2
                continue
            return opening - 1, opening
        return None

    def _parameters(self, opening: int) -> tuple[list[Parameter], bool]:
        closing = self.match.get(opening, opening)
        found: list[Parameter] = []
        variadic = False
        for low, high in self.split(opening + 1, closing, ","):
            words = self.tokens[low:high]
            if any(token.text == "..." for token in words):
                variadic = True
                continue
            names = [i for i in range(low, high) if self.tokens[i].kind == IDENT]
            if len(names) < 2:
                continue  # "void", or a type without a name
            name = self.tokens[names[-1]]
            pointer = any(token.text in {"*", "["} for token in words)
            types = {self.tokens[i].text for i in names[:-1]}
            numeric = not pointer and bool(types & (NUMERIC_TYPES | {"char"}))
            found.append(Parameter(name.text, numeric, name.line, pointer))
        return found, variadic

    def _struct(self, low: int, high: int, parsed: ParsedC) -> None:
        """Remember the size of array members such as ``char name[32]``."""
        for start, end in self.split(low, high, ";"):
            for item in self.declarators(start, end, require_type=False):
                size = self.array_bytes(item, {}) if item.sizes else None
                if size is not None and size <= TYPE_SIZES.get(item.base, 0) and end + 1 >= high:
                    size = None  # "char data[1];" at the end: as many bytes as were reserved behind the struct
                if item.name in parsed.struct_fields and parsed.struct_fields[item.name] != size:
                    size = None  # two structs use the name with different sizes
                parsed.struct_fields[item.name] = size
                if item.numeric:
                    parsed.struct_numbers.add(item.name)

    # -- statements --------------------------------------------------------

    def _block(self, low: int, high: int) -> list[Stmt]:
        body: list[Stmt] = []
        index = low
        while index < high:
            stmt, following = self._statement(index, high)
            if stmt is not None:
                body.append(stmt)
            index = max(following, index + 1)
        return body

    def _single(self, index: int, high: int) -> tuple[list[Stmt], int]:
        if index >= high:
            return [], index
        stmt, following = self._statement(index, high)
        if stmt is None:
            return [], following
        return (stmt.body if stmt.kind == "block" else [stmt]), following

    def _statement(self, index: int, high: int) -> tuple[Stmt | None, int]:
        self.deadline.check()
        waiting = self.lexed.choices.get(index)
        while waiting:
            choice = waiting.pop()
            if self._is_choice(choice, high):
                return self._choice(choice), choice.branches[-1][1]
        token = self.tokens[index]
        text = token.text
        if text == "{" and token.kind == PUNCT:
            closing = min(self.match.get(index, high), high)
            return Stmt("block", (index, closing), body=self._block(index + 1, closing)), closing + 1
        if text == ";":
            return None, index + 1
        if token.kind == IDENT:
            if text in {"if", "while", "switch", "for"} and index + 1 < high and self.tokens[index + 1].text == "(":
                return self._compound(text, index, high)
            if text == "do":
                body, following = self._single(index + 1, high)
                stmt = Stmt("while", (index, following), body=body)
                if following < high and self.tokens[following].text == "while":
                    closing = self.match.get(following + 1, following)
                    stmt.cond = (following + 2, closing)
                    following = closing + 2
                return stmt, following
            if text == "else":
                body, following = self._single(index + 1, high)
                return Stmt("block", (index, following), body=body), following
            if text in {"case", "default"}:
                start = index
                while index < high and self.tokens[index].text != ":":
                    index += 1
                return Stmt("label", (start, index)), index + 1
            if index + 1 < high and self.tokens[index + 1].text == ":" and text not in KEYWORDS:
                return Stmt("target", (index, index + 1)), index + 2
            if text == "goto" and index + 1 < high:
                return Stmt("goto", (index + 1, index + 2)), self._end(index, high) + 1
            if text in {"break", "continue", "goto"}:
                return Stmt("jump", (index, index + 1)), self._end(index, high) + 1
            if text == "return":
                end = self._end(index, high)
                return Stmt("return", (index + 1, end)), end + 1
            if index + 1 < high and self.tokens[index + 1].text == "(":  # LIST_FOR_EACH(item, list) { ... }
                closing = self.match.get(index + 1, high)
                if closing + 1 < high and self.tokens[closing + 1].text == "{":
                    body, following = self._single(closing + 1, high)
                    return Stmt("while", (index, following), cond=(index + 2, closing), body=body), following
            following = closing + 1 if index + 1 < high and self.tokens[index + 1].text == "(" else index + 1
            if text.isupper() and following < high and self.tokens[following].text in {"goto", "return", "break", "continue", "if"}:
                return Stmt("expr", (index, following)), following  # a macro without a semicolon
        end = self._end(index, high)
        return Stmt("expr", (index, end)), end + 1

    def _is_choice(self, choice: Choice, high: int) -> bool:
        """Whether every branch of an ``#if`` holds whole statements, and the split matters.

        Branches are read one after the other. That is wrong when the first one leaves
        the function, because everything behind it would count as unreachable.
        """
        end = choice.branches[-1][1]
        if end > high or end < high and self.tokens[end].text in {"else", ";", ",", ")"}:
            return False
        for low, after in choice.branches:
            depth = 0
            for token in self.tokens[low:after]:
                if token.kind == PUNCT and token.text in "{}":
                    depth += 1 if token.text == "{" else -1
                elif not depth and token.text in {"case", "default"}:
                    return False
            if self.tokens[low].text == "else" or self.tokens[after - 1].text not in {";", "}"}:
                return False
        return len(choice.branches) > 1 or not choice.exhaustive

    def _choice(self, choice: Choice) -> Stmt:
        """The same as ``if (a) { ... } else if (b) { ... } else { ... }`` with unknown conditions."""
        bodies = [self._block(low, high) for low, high in choice.branches]
        leaves = [bool(body) and body[-1].kind in {"return", "goto", "jump"} for body in bodies]
        span = (choice.branches[0][0], choice.branches[-1][1])
        rest: list[Stmt] = [] if not choice.exhaustive and all(leaves) else bodies.pop()
        for (low, _), body in reversed(list(zip(choice.branches, bodies))):
            rest = [Stmt("if", (low, span[1]), cond=(low, low), body=body, orelse=rest)]
        return rest[0] if len(rest) == 1 else Stmt("block", span, body=rest)

    def _compound(self, text: str, index: int, high: int) -> tuple[Stmt, int]:
        closing = min(self.match.get(index + 1, high), high)
        body, following = self._single(closing + 1, high)
        stmt = Stmt({"if": "if", "switch": "switch"}.get(text, "while"), (index, following), body=body)
        inside = (index + 2, closing)
        if text == "for":
            parts = self.split(*inside, ";", keep_empty=True)
            stmt.init = parts[0] if parts else None
            stmt.cond = parts[1] if len(parts) > 1 else None
            stmt.step = parts[2] if len(parts) > 2 else None
        else:
            stmt.cond = inside
        last = stmt
        while text == "if" and following < high and self.tokens[following].text == "else":
            start = following + 1
            chained = start + 1 < high and self.tokens[start].text == "if" and self.tokens[start + 1].text == "("
            if not chained:
                last.orelse, following = self._single(start, high)
                break
            closing = min(self.match.get(start + 1, high), high)  # else if: no recursion
            body, following = self._single(closing + 1, high)
            branch = Stmt("if", (start, following), cond=(start + 2, closing), body=body)
            last.orelse, last = [branch], branch
        return stmt, following

    def _end(self, index: int, high: int) -> int:
        """Index of the ``;`` that ends the statement."""
        while index < high:
            text = self.tokens[index].text
            if self.tokens[index].kind == PUNCT:
                if text == ";":
                    return index
                if text in "([{" and index in self.match:
                    index = self.match[index]
                elif text == "}":
                    return index
            index += 1
        return high

    # -- pieces of expressions ---------------------------------------------

    def split(self, low: int, high: int, separator: str, keep_empty: bool = False) -> list[Range]:
        """Split a token range at a separator that is not inside brackets."""
        parts: list[Range] = []
        start = index = low
        while index < high:
            token = self.tokens[index]
            if token.kind == PUNCT:
                if token.text in "([{" and index in self.match:
                    index = min(self.match[index], high - 1)
                elif token.text == separator:
                    parts.append((start, index))
                    start = index + 1
            index += 1
        parts.append((start, high))
        return parts if keep_empty else [part for part in parts if part[0] < part[1]]

    def declarators(self, low: int, high: int, require_type: bool = True) -> list[Declarator]:
        """Variables declared by a statement, or an empty list if it is not a declaration."""
        tokens = self.tokens
        if low >= high or tokens[low].kind != IDENT or tokens[low].text in KEYWORDS:
            return []
        index = low
        base = ""
        typed = False
        types: set[str] = set()
        while index < high and tokens[index].kind == IDENT:
            text = tokens[index].text
            following = tokens[index + 1] if index + 1 < high else None
            if text in {"struct", "union", "enum"}:
                index += 2
                typed, base = True, "struct"
                continue
            if text in TYPE_WORDS:
                typed = True
                if text not in QUALIFIERS:
                    types.add(text)
                    base = text if text in TYPE_SIZES and base not in {"char", "short"} else base or text
                index += 1
                continue
            if not base and following is not None and (following.kind == IDENT or following.text == "*"):
                # "name_t x" or "name_t *x"; "a * b;" is not worth a special case
                base, typed = text, True
                types.add(text)
                index += 1
                continue
            break
        if not typed or index >= high:
            return []
        found: list[Declarator] = []
        for start, end in self.split(index, high, ","):
            pointer, position = False, start
            while position < end and (tokens[position].text == "*" or tokens[position].text in QUALIFIERS):
                pointer = pointer or tokens[position].text == "*"
                position += 1
            if position >= end or tokens[position].kind != IDENT:
                continue  # function pointer or something unusual
            name_index = position
            sizes: list[Range] = []
            position += 1
            while position < end and tokens[position].text == "[":
                closing = min(self.match.get(position, end), end)
                sizes.append((position + 1, closing))
                position = closing + 1
            if position < end and tokens[position].text == "(":
                continue  # function prototype
            init = (position + 1, end) if position < end and tokens[position].text == "=" else None
            numeric = not pointer and not sizes and bool(types & (NUMERIC_TYPES | {"char"}))
            found.append(Declarator(tokens[name_index].text, name_index, base, pointer, sizes, init, numeric))
        return found

    def array_bytes(self, item: Declarator, constants: dict[str, int]) -> int | None:
        """Size of a fixed array in bytes, or None when it is not a plain constant."""
        if not item.sizes:
            return None
        low, high = item.sizes[-1] if item.base in CHAR_TYPES and not item.pointer else item.sizes[0]
        if low >= high:
            if item.init is None:
                return None
            text = self.string_at(*item.init)
            return None if text is None else len(text) + 1
        count = self.integer(low, high, constants)
        width = 8 if item.pointer else TYPE_SIZES.get(item.base)
        return count * width if count is not None and width is not None else None

    def string_at(self, low: int, high: int) -> str | None:
        """The value of one or more string literals next to each other."""
        tokens = self.tokens[low:high]
        if not tokens or any(token.kind != STRING for token in tokens):
            return None
        return "".join(token.value for token in tokens)

    def integer(self, low: int, high: int, constants: dict[str, int], depth: int = 0) -> int | None:
        """Value of a constant expression with ``+ - * /``, macros and parentheses."""
        return evaluate(self.tokens[low:high], self.lexed.macros, constants, depth)


def evaluate(tokens: list[Token], macros: dict[str, Macro], constants: dict[str, int], depth: int = 0) -> int | None:
    if depth > 10 or not tokens or len(tokens) > 60:
        return None
    position = 0

    def peek() -> str:
        return tokens[position].text if position < len(tokens) else ""

    def primary() -> int | None:
        nonlocal position
        if position >= len(tokens):
            return None
        token = tokens[position]
        position += 1
        if token.text == "(":
            value = total()
            if peek() != ")":
                return None
            position += 1
            return value
        if token.text == "-":
            value = primary()
            return None if value is None else -value
        if token.kind == NUMBER:
            return number(token.text)
        if token.kind == CHAR:
            return 0
        if token.kind == IDENT:
            if token.text in constants:
                return constants[token.text]
            macro = macros.get(token.text)
            if macro is not None and macro.params is None:
                return evaluate(macro.body, macros, constants, depth + 1)
        return None

    def product() -> int | None:
        nonlocal position
        value = primary()
        while peek() in {"*", "/", "<<"}:
            operator = tokens[position].text
            position += 1
            other = primary()
            if value is None or other is None or (operator == "/" and other == 0) or (operator == "<<" and not 0 <= other < 64):
                return None
            value = value * other if operator == "*" else value // other if operator == "/" else value << other
        return value

    def total() -> int | None:
        nonlocal position
        value = product()
        while peek() in {"+", "-"}:
            operator = tokens[position].text
            position += 1
            other = product()
            if value is None or other is None:
                return None
            value = value + other if operator == "+" else value - other
        return value

    result = total()
    return result if position == len(tokens) else None


def number(text: str) -> int | None:
    text = text.rstrip("uUlL")
    try:
        if text[:2].lower() == "0x":
            return int(text, 16)
        if len(text) > 1 and text[0] == "0" and text.isdigit():
            return int(text, 8)
        return int(text)
    except ValueError:
        return None


def calls_in(tokens: list[Token], low: int, high: int) -> Iterator[int]:
    """Indexes of names directly followed by ``(``."""
    for index in range(low, high - 1):
        if tokens[index].kind == IDENT and tokens[index + 1].text == "(" and tokens[index].text not in KEYWORDS:
            yield index
