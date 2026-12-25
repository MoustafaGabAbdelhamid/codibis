"""C checks: unsafe calls, format strings, buffer sizes and shell commands.

The analyzer walks each function once, in order. For every buffer it knows the
size and the longest text it can hold, so ``strcpy(buf, "ok")`` and a copy that
follows ``if (strlen(s) >= sizeof buf) return;`` stay clean.
"""

from __future__ import annotations

import logging
import re
import string
from collections.abc import Callable
from dataclasses import dataclass, replace

from ...deadline import Deadline, ScanTimeout
from ...flow import OTHER, PARAM, SOURCE, Hit, Step, Taint, merge_taints
from ...loader import RuleSet
from ...models import Confidence, Language, Rule, Sink
from ...secrets_check import judge_key_bytes, judge_secret
from ...source import SourceFile
from .calls import CCallFollower, parameters_of
from .lexer import CHAR, IDENT, NUMBER, PUNCT, STRING, Token
from .parser import CHAR_TYPES, KEYWORDS, TYPE_SIZES, TYPE_WORDS, CParser, Declarator, Function, ParsedC, Range, Stmt, evaluate
from .memory import MemoryChecks
from .state import CONSTANT, NOTHING, CValue, Scope, State, join, limited, merge
from .state import NUMBER as ANY_NUMBER

log = logging.getLogger("codibis.engine")

RETURN_MACRO = re.compile(r"(^|_)RETURN(_|$)")
STOPPERS = frozenset(
    """exit _exit _Exit abort quick_exit longjmp err errx die fatal usage __builtin_trap Py_FatalError
    rb_raise rb_enc_raise rb_exc_raise rb_sys_fail rb_bug rb_fatal rb_memerror rb_notimplement rb_throw rb_jump_tag croak Perl_croak""".split()
)
SAME_TEXT = frozenset("strdup strndup strchr strrchr strstr strcasestr strtok strtok_r basename dirname".split())
TRANSLATORS = frozenset("_ gettext dgettext dcgettext ngettext N_ T_".split())
TEXT_MACROS = frozenset("RSTRING_PTR PyBytes_AS_STRING PyString_AS_STRING".split())  # the characters of a Ruby or Python text
TO_NUMBER = frozenset(
    "atoi atol atoll atof strtol strtoul strtoll strtoull strtod ntohl ntohs htonl htons abs labs".split()
)
SMALLER = frozenset(["min", "MIN", "Min"])
CHAR_TESTS = {
    "isalnum": string.ascii_letters + string.digits,
    "isalpha": string.ascii_letters,
    "isdigit": string.digits,
    "isxdigit": string.hexdigits,
}
CHECKER = re.compile(r"(?i)(valid|allowed|safe|permitted|verif|check|sanit|legal|trusted)")
WELL_KNOWN = frozenset(["NULL", "stdin", "stdout", "stderr", "errno", "true", "false", "__func__", "__FILE__"])
READ_ONLY = re.compile(r"^(va_(start|end|copy|arg)|str(len|n?cmp|n?casecmp|c?spn|pbrk)|v?f?printf|f?puts|puts|free|perror|memcmp|assert|syslog)$")
_CONVERSION = re.compile(
    r"%(?P<skip>\*)?(?P<flags>[-+ #0']*)(?P<width>\d+|\*)?(?:\.(?P<precision>\d+|\*)?)?"
    r"(?P<size>hh|h|ll|l|L|q|j|z|t|m)?(?P<type>\[\^?\]?[^\]]*\]|[a-zA-Z%])"
)
_NUMBER_WIDTH = {"d": 11, "i": 11, "u": 10, "x": 8, "X": 8, "o": 11, "c": 1, "p": 18}
_LONG_WIDTH = {"d": 20, "i": 20, "u": 20, "x": 16, "X": 16, "o": 22}
_INTTYPES = re.compile(r"(?:PRI|SCN)(?P<type>[diouxX])(?:LEAST|FAST)?(?:8|16|32|(?P<wide>64|MAX|PTR))")  # <inttypes.h>
ALLOCATOR = re.compile(r"[a-z]*alloc(?:ate|_array|_n)?$", re.IGNORECASE)  # xmalloc, PyMem_Malloc, g_malloc, ckd_calloc
_COMPARE = {"<", ">", "<=", ">=", "==", "!="}
_LEVELS: tuple[frozenset[str], ...] = (
    frozenset([","]),
    frozenset(["=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="]),
    frozenset(["?"]),
    frozenset(["||"]),
    frozenset(["&&"]),
    frozenset(["|", "^", "&"]),
    frozenset(_COMPARE),
    frozenset(["<<", ">>"]),
    frozenset(["+", "-"]),
    frozenset(["*", "/", "%"]),
)
_LEVEL_OF = {text: level for level, group in enumerate(_LEVELS) for text in group}
_MAYBE_UNARY = {"*", "&", "+", "-"}


@dataclass(slots=True)
class CCall:
    name: str
    index: int  # token index of the name
    span: Range
    args: list[Range]
    values: list[CValue]

    def value(self, position: int | None) -> CValue | None:
        return self.values[position] if position is not None and position < len(self.values) else None


class CFlow:
    def __init__(self, source: SourceFile, parser: CParser, parsed: ParsedC, rules: RuleSet, deadline: Deadline) -> None:
        self.source = source
        self.parser = parser
        self.parsed = parsed
        self.tokens = parser.tokens
        self.match = parser.match
        self.macros = parsed.lexed.macros
        self.rules = rules
        self.deadline = deadline
        self.hits: list[Hit] = []
        self.failed: list[tuple[str, int]] = list(parsed.failed)
        self.failed_lines: set[int] = set()
        self.function: Function | None = None
        self._seen: set[tuple[str, int]] = set()
        self._breaks: list[list[State]] = []
        self._scopes = [Scope()]  # the open blocks
        self._continues: list[list[State]] = []
        self._gotos: dict[str, State] = {}  # what holds where a goto jumps to its label
        self._checked: list[set[str]] = []
        self._pointers: set[str] = set()
        self._bytes: set[str] = set()  # texts, whose elements are single bytes
        self._statement: Range = (0, 0)
        self.language = Language.C
        self.memory = MemoryChecks(self)
        self.calls = CCallFollower(self, parsed.functions)
        self._local_functions = {function.name for function in parsed.functions}
        self._fills = {entry.call: entry for entry in rules.sources.c.fills}
        self._checks: dict[str, Callable[[Rule, Sink, CCall, State], None]] = {
            "always": self._check_always,
            "copy": self._check_copy,
            "append": self._check_append,
            "format_copy": self._check_format_copy,
            "scanf_width": self._check_scanf,
            "size": self._check_size,
            "literal": self._check_literal,
            "free": self.memory.check_free,
            "amount": self._check_amount,
        }

    def run(self) -> list[Hit]:
        shared: State = {}
        for span in self.parsed.globals:
            self.deadline.check()
            for item in self.parser.declarators(*span):
                self._declare(item, shared)
        self.calls.globals = {re.split(r"[.\[]", key, maxsplit=1)[0] for key in shared} | self._named_with_struct()
        for function in self.parsed.functions:
            self.function = function
            state = dict(shared)
            self._bind_parameters(function, state)
            self._breaks, self._continues, self._checked, self._gotos, self._scopes = [], [], [], {}, [Scope()]
            try:
                self.walk(function.body, state)
            except RecursionError:
                self.failed.append((f"{function.name}()", function.line))
        return self.calls.settle(self.hits, self.source.used_elsewhere)

    def _named_with_struct(self) -> set[str]:
        """Global variables that are declared together with their type: ``struct { ... } server, *current;``."""
        names: set[str] = set()
        for low, high in self.parsed.globals:
            closing = next((index for index in range(high - 1, low, -1) if self.tokens[index].text == "}"), None)
            if closing is not None and self.tokens[low].text != "typedef" and "=" not in {t.text for t in self.tokens[low:closing]}:
                parts = self.parser.split(closing + 1, high, ",")
                names.update(t.text for part in parts for t in self.tokens[slice(*part)][:3] if t.kind == IDENT)
        return names

    def _bind_parameters(self, function: Function, state: State) -> None:
        for index, parameter in enumerate(function.params):
            code = self.source.code(parameter.line)
            name = parameter.name
            (self._pointers.add if parameter.pointer else self._pointers.discard)(name)
            self._bytes.discard(name)
            # main(int c, char **v): the second and third parameter are input, whatever they are called.
            if function.name in {"main", "wmain"} and (index in {1, 2} or name in self.rules.sources.c.main_params):
                step = Step(parameter.line, "source", code, "arguments typed by the person who starts the program")
                taint = Taint(SOURCE, name, f"Input from {name}", (step,))
            else:
                step = Step(parameter.line, "source", code, f"{name} is a parameter; what callers pass is not known")
                taint = Taint(PARAM, name, f"The parameter '{name}'", (step,), numeric=parameter.numeric)
            state[name] = CValue(taints=(taint,), numeric=parameter.numeric)

    # ----------------------------------------------------------------------
    # Statements. walk() returns True when the code after the block is not reached.
    # ----------------------------------------------------------------------

    def walk(self, body: list[Stmt], state: State) -> bool:
        ended = False
        for stmt in body:
            self.deadline.check()
            if stmt.kind == "target":  # "error:" goes on with everything that jumps here
                jumped = self._gotos.pop(self.tokens[stmt.span[0]].text, None)
                if jumped is not None and ended:
                    state.clear()
                    state.update(jumped)
                    ended = False
                elif jumped is not None:
                    merge(state, jumped)
                continue
            if ended:
                continue
            self.calls.statements += bool(self.calls.frames)
            try:
                ended = self._step(stmt, state)
            except (ScanTimeout, RecursionError):
                raise
            except Exception:  # a mistake in the engine costs one statement, not the whole file
                line = self.tokens[stmt.span[0]].line if stmt.span[0] < len(self.tokens) else 1
                log.exception("analysis of %r failed at line %d", self.source.path, line)
                self.failed_lines.add(line)
        return ended

    def _inside(self, body: list[Stmt], state: State) -> bool:
        """Walk a block in braces. A variable declared in it hides one of the same name only there."""
        labels = frozenset(self.tokens[stmt.span[0]].text for stmt in body if stmt.kind == "target")
        self._scopes.append(Scope(labels=labels))
        try:
            ended = self.walk(body, state)
        finally:
            scope = self._scopes.pop()
        self._uncover(scope, state)
        return ended

    @staticmethod
    def _uncover(scope: Scope, state: State) -> None:
        for name, outside in scope.hidden.items():
            for known in [key for key in state if key == name or key.startswith((name + ".", name + "["))]:
                del state[known]
            state.update(outside)

    def _step(self, stmt: Stmt, state: State) -> bool:
        if stmt.kind == "expr":
            return self._expression(stmt.span, state)
        if stmt.kind == "block":
            return (self._inside if self.tokens[stmt.span[0]].text == "{" else self.walk)(stmt.body, state)
        if stmt.kind == "if":
            return self._if(stmt, state)
        if stmt.kind == "while":
            self._loop(stmt, state)
        elif stmt.kind == "switch":
            return self._switch(stmt, state)
        elif stmt.kind == "return":
            self._statement = stmt.span
            value = self.value(*stmt.span, state)
            if self.memory.is_null(*stmt.span):
                value = replace(CONSTANT, null=True)
            self.memory.check_return(stmt.span, value, state)
            if self.calls.frames:
                line = self.tokens[stmt.span[0]].line if stmt.span[0] < len(self.tokens) else 0
                self.calls.leave(value, state, line, stmt.span)
            return True
        elif stmt.kind == "jump":
            waiting = self._continues if self.tokens[stmt.span[0]].text == "continue" else self._breaks
            if waiting:
                waiting[-1].append(dict(state))
            return True
        elif stmt.kind == "goto":
            label = self.tokens[stmt.span[0]].text
            there = dict(state)
            for scope in reversed(self._scopes):
                if scope.labels is None or label in scope.labels:
                    break
                self._uncover(scope, there)
            if label in self._gotos:
                merge(self._gotos[label], there)
            else:
                self._gotos[label] = there
            return True
        return False

    def _expression(self, span: Range, state: State) -> bool:
        self._statement = span
        items = self.parser.declarators(*span)
        for item in items:
            self._declare(item, state)
        if items:
            return False
        self.value(*span, state)
        if span[0] in self.calls.stopped:  # die() of this file, which calls exit()
            return True
        first = self.tokens[span[0]] if span[0] < span[1] else None
        if first is not None and first.kind == IDENT and RETURN_MACRO.search(first.text):  # Py_RETURN_NONE;
            return True
        return first is not None and first.text in STOPPERS and self.tokens[min(span[0] + 1, span[1] - 1)].text == "("

    def _if(self, stmt: Stmt, state: State) -> bool:
        rest = dict(state)  # what holds when no condition so far was true
        states: list[State] = []  # branches from which the program goes on
        while True:
            cond = stmt.cond or (0, 0)
            self._statement = cond
            self.value(*cond, rest)
            inside = dict(rest)
            self.refine(*cond, True, inside)
            within = self._inside if cond[0] < cond[1] else self.walk  # #if opens no block
            if not within(stmt.body, inside):
                states.append(inside)
            self.refine(*cond, False, rest)
            if len(stmt.orelse) != 1 or stmt.orelse[0].kind != "if":
                break
            stmt = stmt.orelse[0]  # else if: a loop, so a long chain needs no deep recursion
        if not within(stmt.orelse, rest):
            states.append(rest)
        state.clear()
        state.update(states[0] if states else rest)
        for other in states[1:]:
            merge(state, other)
        return not states

    def _loop(self, stmt: Stmt, state: State) -> None:
        if stmt.init and stmt.init[0] < stmt.init[1]:
            self._expression(stmt.init, state)
        cond = stmt.cond if stmt.cond and stmt.cond[0] < stmt.cond[1] else None
        endless = stmt.cond is not None and [token.text for token in self.tokens[slice(*stmt.cond)]] in ([], ["1"], ["true"])
        self._breaks.append([])
        self._continues.append([])
        self._checked.append(set())
        for _ in range(2 if len(self._breaks) <= 3 else 1):
            inner = dict(state)
            if cond:
                self._statement = cond
                self.value(*cond, inner)
                merge(state, inner)
                self.refine(*cond, True, inner)
            again = [] if self._inside(stmt.body, inner) else [inner]
            again += self._continues[-1]
            self._continues[-1] = []
            for following in again:
                if stmt.step and stmt.step[0] < stmt.step[1]:
                    self.value(*stmt.step, following)
                merge(state, following)
        self._continues.pop()
        exits = self._breaks.pop()
        if endless and exits:  # while (1) ends only with a break
            state.clear()
            state.update(exits.pop(0))
        self._keep_checked(self._checked.pop(), state)
        if cond:
            self.refine(*cond, False, state)
        for other in exits:
            merge(state, other)

    @staticmethod
    def _keep_checked(keys: set[str], state: State) -> None:
        """After a loop over every character, the text passed the check or was empty."""
        for key in keys:
            value = state.get(key)
            if value is None:
                continue
            passed = [taint for taint in value.taints if taint.cleared]
            state[key] = replace(value, taints=tuple(passed))
            original = state.get(value.alias)
            if original is not None and passed:
                cleared = frozenset.union(*[taint.cleared for taint in passed])
                taints = tuple(replace(t, cleared=t.cleared | cleared) for t in original.taints)
                state[value.alias] = replace(original, taints=taints)

    def _switch(self, stmt: Stmt, state: State) -> bool:
        cond = stmt.cond or (0, 0)
        self._statement = cond
        self.value(*cond, state)
        before = dict(state)
        self._breaks.append([])
        alive = complete = False  # complete: with "default" one of the cases always runs
        current = dict(before)
        for child in stmt.body:
            if child.kind == "label":
                complete = complete or self.tokens[child.span[0]].text == "default"
                fresh = dict(before)
                if alive:
                    merge(fresh, current)
                current, alive = fresh, True
            elif alive and self.walk([child], current):
                alive = False
        ends = ([current] if alive else []) + self._breaks.pop()
        if complete and not ends:
            return True
        if complete:
            state.clear()
            state.update(ends.pop(0))
        for other in ends:
            merge(state, other)
        return False

    # ----------------------------------------------------------------------
    # Declarations and assignments
    # ----------------------------------------------------------------------

    def _declare(self, item: Declarator, state: State) -> None:
        if item.name not in self._scopes[-1].hidden:
            outside = {key: value for key, value in state.items() if re.split(r"[.\[]", key, maxsplit=1)[0] == item.name}
            self._scopes[-1].hidden[item.name] = outside
        (self._pointers.add if item.pointer else self._pointers.discard)(item.name)
        text = item.base in CHAR_TYPES - {"wchar_t", "TCHAR"} and item.pointer != bool(item.sizes) and len(item.sizes) < 2
        stars = sum(token.text == "*" for token in self.tokens[max(item.index - 2, 0) : item.index])
        (self._bytes.add if text and stars < 2 else self._bytes.discard)(item.name)
        for low, high in item.sizes:
            if low < high:
                self._check_number(low, high, self.value(low, high, state), "the size of an array")
        if item.sizes:
            value = CValue(capacity=self.parser.array_bytes(item, {}), is_array=True, empty=True)
            if value.capacity is None:
                value = replace(value, **self._room(self.value(*item.sizes[-1], state)))
            if item.init is not None and item.init[0] < item.init[1]:  # "char b[8] =" while somebody is typing
                text = self.parser.string_at(*item.init)
                if text is not None:
                    value = value.content(literal=True, text=text, length=len(text))
                elif self.tokens[item.init[0]].text == "{":
                    value = replace(value, length=0)
                    if item.pointer:
                        self._text_table(item, state)
            if len(item.sizes) > 1:  # char names[10][32]: names[i] is a buffer of 32 bytes
                state[item.name] = NOTHING
                state[f"{item.name}[]"] = value
                return
            state[item.name] = value
            return
        value = self.value(*item.init, state) if item.init else CValue(empty=True, numeric=item.numeric)
        if item.numeric:
            value = replace(value, numeric=True)
        elif not value.numeric:
            if item.init and self.memory.is_null(*item.init):
                value = replace(CONSTANT, null=True)
            elif item.init:
                value = self.memory.linked(item.init, value, state)
            value = replace(value, is_array=False, assumed=False, alias=(self.key(*item.init) or "") if item.init else "")
        self._store(item.name, value, state, self.tokens[item.index].line)

    def _text_table(self, item: Declarator, state: State) -> None:
        """``const char *names[] = {"red", "green"}``: every names[i] is one of these texts."""
        low, high = item.init or (0, 0)
        texts = [self.parser.string_at(*part) for part in self.parser.split(low + 1, min(self.match.get(low, high), high), ",")]
        lengths = [len(text) for text in texts if text is not None]
        if lengths and len(lengths) == len(texts):
            state[f"{item.name}[]"] = CValue(literal=True, length=max(lengths))

    def _store(self, key: str, value: CValue, state: State, line: int) -> None:
        for known in [k for k in state if k.startswith((key + ".", key + "["))]:
            del state[known]
        self._changed(key, state)
        if value.taints:
            code = self.source.code(line)
            taints = tuple(taint.step(line, "flows", code, f"stored in {key}") for taint in value.taints)
            value = replace(value, taints=taints)
        state[key] = value

    @staticmethod
    def _changed(key: str, state: State) -> None:
        """The text ``key`` is another one from here on, so its old length says nothing."""
        for known in [k for k, v in state.items() if key in v.counts or key in v.tight]:
            state[known] = replace(state[known], counts=frozenset(), tight=frozenset())

    def _assign(self, low: int, position: int, high: int, state: State) -> CValue:
        value = self.value(position + 1, high, state)
        operator = self.tokens[position].text
        self.memory.check_access(low, position, state)
        self._check_indexes(low, position, state)
        key = self.key(low, position)
        if key is None:
            return value
        if key.endswith("]"):
            if value.numeric:
                for known in [k for k, v in state.items() if v.tight]:  # text[n - 1] = 0 makes it shorter
                    state[known] = replace(state[known], tight=frozenset())
                return value  # buf[i] = c changes one character
            if key.endswith("[]"):  # list[i] = text: any element may hold it now
                value = join(value, state.get(key, value))
            state[key] = replace(value, is_array=False)
            return value
        if operator != "=":
            before = state.get(key, NOTHING)
            within = limited(value) and limited(before)
            value = CValue(numeric=True, taints=merge_taints(value.taints, before.taints), bounded=within)
        old = state.get(key)
        if old is not None and old.is_array:
            return value  # arrays cannot be assigned
        if old is not None and old.numeric and not value.numeric and key not in self._pointers:  # len = end - start
            value = CValue(numeric=True, taints=tuple(replace(t, numeric=True) for t in value.taints))
        through = self.tokens[self.trim(low, position)[0]].text == "*"  # *out = value
        if through and any(token.text == "NULL" for token in self.tokens[slice(*self.trim(position + 1, high))]):
            value = replace(CONSTANT, null=True)
        elif not value.numeric and not through:
            value = replace(CONSTANT, null=True) if self.memory.is_null(position + 1, high) else self.memory.linked((position + 1, high), value, state)
        alias = "" if value.numeric else self.key(position + 1, high) or ""
        self._store(key, replace(value, is_array=False, assumed=False, alias=alias), state, self.tokens[low].line)
        return value

    # ----------------------------------------------------------------------
    # Expressions
    # ----------------------------------------------------------------------

    def key(self, low: int, high: int) -> str | None:
        """Canonical name of a variable: ``p->name``, ``(*p).name`` and ``&p.name`` match."""
        low, high = self.trim(low, high)
        while low < high and self.tokens[low].text in {"*", "&"} and self.tokens[low].kind == PUNCT:
            low, high = self.trim(low + 1, high)
        if low >= high or self.tokens[low].kind != IDENT:
            return None
        name = self.tokens[low].text
        index = low + 1
        while index < high:
            text = self.tokens[index].text
            if text in {".", "->"} and index + 1 < high and self.tokens[index + 1].kind == IDENT:
                name += "." + self.tokens[index + 1].text
                index += 2
            elif text == "[":
                closing = self.match.get(index, high)
                constant = closing == index + 2 and self.tokens[index + 1].kind == NUMBER
                name += f"[{self.tokens[index + 1].text}]" if constant else "[]"
                index = closing + 1
            elif text in {"++", "--"}:
                index += 1
            else:
                return None
        return name

    def trim(self, low: int, high: int) -> Range:
        """Drop outer parentheses and casts."""
        while low < high and self.tokens[low].text == "(" and low in self.match:
            closing = self.match[low]
            if closing == high - 1:
                low, high = low + 1, high - 1
            elif closing < high - 1 and self._is_cast(low, closing):
                low = closing + 1
            else:
                break
        return low, high

    def _is_cast(self, opening: int, closing: int) -> bool:
        inside = self.tokens[opening + 1 : closing]
        if not inside or any(t.kind != IDENT and t.text != "*" for t in inside) or inside[0].kind != IDENT:
            return False
        following = self.tokens[closing + 1]
        if following.kind == PUNCT and following.text not in {"(", "*", "&", "-", "~", "!", "+"}:
            return False
        return (
            any(t.text in TYPE_WORDS or t.text.endswith("_t") for t in inside)
            or inside[-1].text == "*"
            or (len(inside) == 1 and following.kind != PUNCT)
        )

    def _operators(self, low: int, high: int) -> tuple[int, list[int]]:
        """Positions of the weakest operators in a range and their level."""
        best, found = len(_LEVELS), []
        index = low
        while index < high:
            token = self.tokens[index]
            if token.kind == PUNCT:
                if token.text in "([{" and index in self.match:
                    index = self.match[index] + 1
                    continue
                level = _LEVEL_OF.get(token.text)
                if level is not None and level <= best and not self._is_unary(index, low):
                    if level < best:
                        best, found = level, []
                    found.append(index)
            index += 1
        return best, found

    def _is_unary(self, index: int, low: int) -> bool:
        if self.tokens[index].text not in _MAYBE_UNARY:
            return False
        if index == low:
            return True
        before = self.tokens[index - 1]
        if before.text == ")" and index - 1 in self.match:
            return self._is_cast(self.match[index - 1], index - 1)
        return not (before.kind in {NUMBER, STRING, CHAR} or before.text == "]" or before.kind == IDENT and before.text not in KEYWORDS)

    def value(self, low: int, high: int, state: State) -> CValue:
        self.deadline.check()
        low, high = self.trim(low, high)
        if low >= high:
            return NOTHING
        first = self.tokens[low]
        if first.text == "{" and first.kind == PUNCT:
            return NOTHING  # initializer list
        level, positions = self._operators(low, high)
        if not positions:
            return self._primary(low, high, state)
        if level == 1:
            return self._assign(low, positions[0], high, state)
        if level == 2:
            return self._ternary(low, positions[0], high, state)
        bounds = [low, *positions, high]
        pieces = [
            self.value(start if number == 0 else start + 1, end, state)
            for number, (start, end) in enumerate(zip(bounds, bounds[1:]))
        ]
        if level == 0:
            return pieces[-1]
        if level in {3, 4, 6}:
            return ANY_NUMBER
        return self._arithmetic(low, high, positions, pieces)

    def _arithmetic(self, low: int, high: int, positions: list[int], pieces: list[CValue]) -> CValue:
        from_number = pieces[0].numeric and self.tokens[positions[0]].text != "+"
        for piece in pieces:
            if from_number:
                break  # 64 - used: only a number can follow
            if not piece.numeric and (
                piece.taints or piece.capacity is not None or piece.text is not None or piece.fits
            ):
                offset = [p.number for p in pieces if p is not piece]  # pointer arithmetic: buf + 4
                if len(offset) == 1 and offset[0] is not None and self.tokens[positions[0]].text == "-":
                    offset = [-offset[0]]
                room = None
                if piece.capacity is not None and len(offset) == 1 and offset[0] is not None:
                    room = piece.capacity - offset[0]
                spare = piece.spare - offset[0] if len(offset) == 1 and offset[0] is not None else 0
                fits = piece.fits if spare > 0 else frozenset[str]()
                known = piece.exact and len(offset) == 1 and offset[0] is not None
                tight = piece.fits if known and spare <= 0 else piece.tight if known else frozenset[str]()
                return replace(
                    piece, capacity=room, is_array=False, fits=fits, spare=spare, tight=tight, text=None, length=piece.length
                )  # fmt: skip
        taints = merge_taints(*[piece.taints for piece in pieces])
        number = evaluate(self.tokens[low:high], self.macros, {})
        most: int | None = None
        operators = {self.tokens[position].text for position in positions}
        limits = [piece.limit for piece in pieces]
        if number is None and operators <= {"+", "-"}:
            total = limits[0]
            for position, limit in zip(positions, limits[1:]):
                if self.tokens[position].text == "+":
                    total = None if total is None or limit is None else total + limit
                elif total is not None:
                    exact = pieces[positions.index(position) + 1].number
                    total -= exact or 0
            most = total
        elif number is None and operators == {"*"} and None not in limits:
            most = 1
            for limit in limits:
                most *= limit or 0
        elif number is None and operators == {"%"} and limits[-1] is not None:
            most = limits[-1] - 1
        elif number is None and operators == {"&"}:
            most = min((limit for limit in limits if limit is not None), default=None)
        bounded = operators == {"%"} or all(limited(p) for p in pieces)
        counts, spare = self._counted(operators, positions, pieces)
        others = [piece.number for piece in pieces if not piece.counts]
        exact = len(counts) == 1 and len(others) == len(pieces) - 1 and all(piece.exact for piece in pieces if piece.counts)
        exact = exact and None not in others and (operators <= {"+", "-"} or set(others) == {1})
        constant = not taints and (number is not None or all(piece.literal for piece in pieces))
        return CValue(
            numeric=True, taints=taints, number=number, most=most, literal=constant, bounded=bounded, counts=counts, spare=spare, exact=exact
        )  # fmt: skip

    def _counted(self, operators: set[str], positions: list[int], pieces: list[CValue]) -> tuple[frozenset[str], int]:
        """``strlen(a) + strlen(b) + 1`` is enough for a copy of ``a`` followed by ``b``."""
        counts = frozenset[str]().union(*[piece.counts for piece in pieces])
        if not counts or not (operators <= {"+", "-"} or operators == {"*"}):
            return frozenset(), 0
        spare = 0
        for position, piece in zip([None, *positions], pieces):
            size = piece.spare if piece.counts else piece.number
            if operators == {"*"}:  # sizeof(char) * (strlen(a) + 1)
                spare = max(spare, piece.spare)
            elif position is None or self.tokens[position].text == "+":
                spare += size if size is not None else 1 if piece.literal else 0
            elif size is None or piece.counts:
                return frozenset(), 0
            else:
                spare -= size
        return counts, spare

    def _ternary(self, low: int, question: int, high: int, state: State) -> CValue:
        self.value(low, question, state)
        depth, colon = 0, high
        index = question + 1
        while index < high:
            token = self.tokens[index]
            if token.kind == PUNCT:
                if token.text in "([{" and index in self.match:
                    index = self.match[index]
                elif token.text == "?":
                    depth += 1
                elif token.text == ":":
                    if depth == 0:
                        colon = index
                        break
                    depth -= 1
            index += 1
        yes, no = dict(state), dict(state)
        self.refine(low, question, True, yes)
        self.refine(low, question, False, no)
        return join(self.value(question + 1, colon, yes), self.value(colon + 1, high, no))

    def _primary(self, low: int, high: int, state: State) -> CValue:
        token = self.tokens[low]
        if token.kind == STRING or token.kind == IDENT and low + 1 < high and self.tokens[low + 1].kind == STRING:
            return self._literal_text(low, high)
        if token.kind == NUMBER:
            exact = evaluate([token], self.macros, {})
            return CValue(numeric=True, number=exact, literal=True)
        if token.kind == CHAR:
            return CValue(numeric=True, literal=True, number=0 if token.text in {r"'\0'"} else None)
        if token.kind == PUNCT:
            if token.text in {"++", "--"}:
                self._bump(low + 1, high, state)
                return self.value(low + 1, high, state)
            inner = self.value(low + 1, high, state)
            if token.text in {"!", "~", "-", "+"}:
                number = -inner.number if token.text == "-" and inner.number is not None else None
                return CValue(numeric=True, taints=inner.taints, number=number)
            if token.text == "*":
                self.memory.check_access(low, high, state)
                return replace(inner, is_array=False, block=0, freed=None, null=False)
            return inner
        if token.text == "sizeof":
            return self._sizeof(low + 1, high, state)
        if low + 1 < high and self.tokens[low + 1].text == "(":
            closing = self.match.get(low + 1, high - 1)
            result = self._call(low, closing, state)
            if closing + 1 < high:  # f(x)->name
                return CValue(taints=result.taints)
            return result
        if self.tokens[high - 1].text in {"++", "--"}:
            value = self.value(low, high - 1, state)
            self._bump(low, high - 1, state)
            return value
        self.memory.check_access(low, high, state)
        self._check_indexes(low, high, state)
        return self._variable(low, high, state)

    def _check_indexes(self, low: int, high: int, state: State) -> None:
        for index in range(low + 1, high):
            if self.tokens[index].text == "[" and index in self.match and self.match[index] <= high:
                inside = index + 1, self.match[index]
                self._check_number(*inside, self.value(*inside, state), f"an index into {self._shown(low, index)}")

    def _check_number(self, low: int, high: int, value: CValue, shown: str) -> None:
        """A number from outside that decides about memory needs an upper limit."""
        for entry in self.rules.syntax_sinks("memory_number"):
            taint = self._unchecked(entry.rule, value)
            if taint is not None and low < high:
                reason = f"The number was followed from {taint.name} and is compared with no upper limit on the way."
                call = CCall(shown, low, (low, high), [], [value])
                self._report(entry.rule, entry.sink, call, Confidence.HIGH, reason, taint.phrase, taint, shown=shown)

    @staticmethod
    def _unchecked(rule: Rule, value: CValue) -> Taint | None:
        if value.limit is not None or value.bounded:
            return None
        return next((t for t in value.taints if t.kind == SOURCE and t.numeric and t.live(rule.id)), None)

    def _check_amount(self, rule: Rule, sink: Sink, call: CCall, state: State) -> None:
        for position in {sink.size or 0, sink.arg if sink.arg is not None else sink.size or 0}:
            value = call.value(position)
            taint = self._unchecked(rule, value) if value is not None else None
            if taint is not None:
                reason = f"The size was followed from {taint.name} and is compared with no upper limit on the way."
                shown = f"the size of the memory from {call.name}()"
                self._report(rule, sink, call, Confidence.HIGH, reason, taint.phrase, taint, shown=shown)
                return

    @staticmethod
    def _forget_fields(key: str, state: State) -> None:
        for field in [k for k, v in state.items() if v.assumed and k.startswith((key + ".", key + "["))]:
            del state[field]

    def _bump(self, low: int, high: int, state: State) -> None:
        key = self.key(low, high)
        value = state.get(key) if key else None
        if key and value is not None and value.numeric:
            state[key] = replace(value, number=None, most=None, literal=False)

    def _literal_text(self, low: int, high: int) -> CValue:
        pieces: list[str] = []
        exact = True
        for token in self.tokens[low:high]:
            if token.kind == STRING:
                pieces.append(token.value)
            else:  # "%" PRIu64 "\n"
                macro = self.macros.get(token.text)
                known = _INTTYPES.fullmatch(token.text)
                if macro is not None and all(t.kind == STRING for t in macro.body):
                    pieces.extend(t.value for t in macro.body)
                elif known is not None:
                    pieces.append(("ll" if known["wide"] else "") + known["type"])
                else:
                    exact = False
        text = "".join(pieces)
        return CValue(literal=True, text=text if exact else None, length=len(text) if exact else None)

    def _sizeof(self, low: int, high: int, state: State) -> CValue:
        self.memory.quiet += 1
        try:
            return self._size_of(low, high, state)
        finally:
            self.memory.quiet -= 1

    def _size_of(self, low: int, high: int, state: State) -> CValue:
        low, high = self.trim(low, high)
        tokens = self.tokens[low:high]
        if any(token.text == "*" for token in tokens[1:]):
            return CValue(numeric=True, number=8)
        text = self.parser.string_at(low, high)
        if text is not None:
            return CValue(numeric=True, number=len(text) + 1)
        if tokens and tokens[0].kind == IDENT and tokens[0].text in TYPE_SIZES and len(tokens) <= 2:
            return CValue(numeric=True, number=TYPE_SIZES[tokens[-1].text if tokens[-1].text in TYPE_SIZES else tokens[0].text])
        key = self.key(low, high)
        if key is not None and self.tokens[low].text not in {"*", "&"}:
            value = self._variable(low, high, state)
            if value.is_array:
                return CValue(numeric=True, number=value.capacity)
            if key in self._pointers:
                return CValue(numeric=True, number=8)  # size of a pointer, a classic mistake
        return ANY_NUMBER

    def _variable(self, low: int, high: int, state: State) -> CValue:
        key = self.key(low, high)
        if key is None:
            return NOTHING
        if key.endswith("]") and key.count("[") == 1 and key.split("[")[0] in self._bytes and self.tokens[low].text != "*":
            value = state.get(key) or state.get(key.split("[")[0], NOTHING)
            if not any(taint.kind == SOURCE for taint in value.taints):
                return CValue(numeric=True, most=255, taints=tuple(replace(t, numeric=True) for t in value.taints))
        value = state.get(key) or state.get(re.sub(r"\[\w*\]", "[]", key))
        if value is not None:
            return value
        token = self.tokens[low]
        macro = self.macros.get(key)
        if macro is not None and macro.params is None:
            texts = [t for t in macro.body if t.kind == STRING]
            if texts and len(texts) == len(macro.body):
                text = "".join(t.value for t in texts)
                return CValue(literal=True, text=text, length=len(text))
            exact = evaluate(macro.body, self.macros, {})
            return CValue(literal=True, numeric=exact is not None, number=exact)
        for entry in self.rules.call_sinks(Language.C, key):
            if entry.rule.kind == "call":  # a weak function handed over by name: digest_with(EVP_md5, ...)
                self._weak_function(entry.rule, entry.sink, CCall(key, low, (low, low + 1), [], []))
                return CONSTANT
        root = re.split(r"[.\[]", key, maxsplit=1)[0]
        base = state.get(root)
        member = re.sub(r"\[\w*\]", "", key.rsplit(".", 1)[-1]) if "." in key else ""
        size = self.parsed.struct_fields.get(member) if member else None
        if base is not None:
            shown = self._shown(low, high)
            taints = tuple(
                replace(t, name=shown, phrase=f"Input from {shown}" if t.kind == SOURCE else f"The value of {shown}")
                for t in base.taints
            )
            if base.is_array and key.endswith("]") and "." not in key:
                return CValue(taints=base.taints, numeric=True)  # one character
            if not taints and member and not base.empty:
                taints = self._unknown(f"the field {shown}", token.line).taints
            if member in self.parsed.struct_numbers:
                return CValue(taints=tuple(replace(t, numeric=True) for t in taints), numeric=True)
            return CValue(taints=taints, capacity=size, is_array=size is not None, length=size - 1 if size else None)
        if key.isupper() or key in WELL_KNOWN or key in self._local_functions:
            return CONSTANT
        unknown = self._unknown(f"the variable {self._shown(low, high)}", token.line)
        return replace(unknown, capacity=size, is_array=size is not None, length=size - 1 if size else None)

    def _unknown(self, what: str, line: int) -> CValue:
        step = Step(line, "source", self.source.code(line), f"{what} is not known to the engine")
        return CValue(taints=(Taint(OTHER, what, what[0].upper() + what[1:], (step,)),))

    def _shown(self, low: int, high: int) -> str:
        if low >= high:
            return ""
        text = re.sub(r"\s+", " ", self.source.text[self.tokens[low].start : self.tokens[high - 1].end])
        return text if len(text) <= 60 else text[:59] + "…"

    # ----------------------------------------------------------------------
    # Calls
    # ----------------------------------------------------------------------

    def _call(self, index: int, closing: int, state: State) -> CValue:
        name = self.tokens[index].text
        args = self.parser.split(index + 2, closing, ",")
        call = CCall(name, index, (index, closing + 1), args, [self.value(*arg, state) for arg in args])
        if name not in self._local_functions:
            for entry in self.rules.call_sinks(Language.C, name):
                if entry.rule.kind == "call":
                    self._weak_function(entry.rule, entry.sink, call)
                elif entry.sink.check:
                    self._checks[entry.sink.check](entry.rule, entry.sink, call, state)
            if not any(entry.sink.check == "free" for entry in self.rules.call_sinks(Language.C, name)):
                self.memory.check_arguments(call, state)
        else:
            followed = self.calls.call(call, state)
            if followed is not None:
                return followed
        self._effects(call, state)
        return self._result(call, state)

    def _result(self, call: CCall, state: State) -> CValue:
        name, values = call.name, call.values
        line = self.tokens[call.index].line
        first = values[0] if values else NOTHING
        if name in self._local_functions:
            return self._opaque(call, line)
        if name in self.rules.sources.c.returns:
            return CValue(taints=(self._source(name, line),))
        if name == "strlen":
            exact = len(first.text) if first.text is not None else None
            key = self.key(*call.args[0]) if call.args else None
            return CValue(
                numeric=True, number=exact, most=first.length, taints=self._as_length(first), bounded=True,
                counts=frozenset([key] if key else []), exact=True,
            )  # fmt: skip
        if name in TO_NUMBER:
            return CValue(numeric=True, taints=tuple(replace(t, numeric=True) for t in first.taints))
        if name in SMALLER and len(values) == 2:
            known = [value.limit for value in values if value.limit is not None]
            within = any(limited(v) for v in values)
            taints = merge_taints(*[v.taints for v in values])
            return CValue(numeric=True, most=min(known) if known else None, taints=taints, bounded=within)
        if name in {"asctime", "ctime", "asctime_r", "ctime_r"}:
            return CValue(length=25)  # "Sun Dec 27 10:00:00 2026" and the end of the line
        if name in SAME_TEXT:
            if name in {"strtok", "strtok_r"} and call.args:  # strtok(NULL, " ") goes on with the text of the last call
                if self.tokens[call.args[0][0]].text in {"NULL", "0", "nullptr"}:
                    first = state.get("strtok()", NOTHING)
                else:
                    state["strtok()"] = first
            copied = {"block": 0, "freed": None} if name in {"strdup", "strndup"} else {}
            return replace(first, capacity=None, is_array=False, fits=frozenset(), tight=frozenset(), text=None, **copied)
        if name in TRANSLATORS and values:
            return values[-1] if name in {"dgettext", "dcgettext"} else first
        if name in {"malloc", "alloca", "xmalloc", "realloc", "calloc"} and call.args:
            size = values[-1] if name != "calloc" else NOTHING
            if name == "calloc" and len(values) == 2 and None not in (values[0].number, values[1].number):
                size = CValue(number=values[0].number * values[1].number)
            room = self._room(values[-1]) or self._room(first)
            if name in {"malloc", "alloca", "xmalloc"} and len(values) == 1 and size.exact and size.spare <= 0:
                room = {"tight": size.counts}
            return CValue(capacity=size.number, empty=True, **room)  # type: ignore[arg-type]
        if name in {"strcpy", "strcat", "strncpy", "strncat", "fgets", "gets", "memcpy", "memmove"} and call.args:
            key = self.key(*call.args[0])
            return replace(state.get(key, first) if key else first, is_array=False)
        if name in {"recv", "read", "recvfrom"} and len(values) > 2:  # number of bytes that arrived
            taint = replace(self._source(name, line), numeric=True)
            return CValue(numeric=True, most=values[2].limit, taints=(taint,), bounded=True)
        if name in CHAR_TESTS or READ_ONLY.match(name) or name in self._fills or name in {"sprintf", "snprintf"}:
            return ANY_NUMBER
        if name.isupper() and name not in TEXT_MACROS and not ALLOCATOR.search(name):
            return NOTHING
        room = next((found for found in map(self._room, values) if found), {})  # ckd_calloc(strlen(s) + 1, 1)
        if ALLOCATOR.search(name) and values:
            return CValue(capacity=first.number if len(values) == 1 else None, empty=True, **room)  # type: ignore[arg-type]
        return replace(self._opaque(call, line), **room)  # type: ignore[arg-type]

    def _opaque(self, call: CCall, line: int) -> CValue:
        what = f"the result of {call.name}()"
        traced = [t for value in call.values for t in value.taints if t.kind == SOURCE]
        if traced:
            taint = traced[0]
            code = self.source.code(line)
            moved = replace(
                taint.step(line, "flows", code, f"passes through {call.name}(), which is not analysed"),
                kind=OTHER,
                name=what,
                phrase=f"The result of {call.name}(), which received {taint.phrase[0].lower() + taint.phrase[1:]},",
                numeric=False,
            )
            return CValue(taints=(moved,))
        return self._unknown(what, line)

    def _source(self, name: str, line: int) -> Taint:
        code = self.source.code(line)
        return Taint(SOURCE, f"{name}()", f"Input from {name}()", (Step(line, "source", code, f"input enters through {name}()"),))

    @staticmethod
    def _as_length(value: CValue) -> tuple[Taint, ...]:
        return tuple(replace(taint, numeric=True) for taint in value.taints)

    @staticmethod
    def _room(size: CValue) -> dict[str, object]:
        """What fits into storage of this size, when it was computed with ``strlen()``."""
        return {"fits": size.counts, "spare": size.spare, "exact": size.exact} if size.counts and size.spare > 0 else {}

    def _effects(self, call: CCall, state: State) -> None:
        """Update what is known about buffers that this call writes to."""
        name, values, args = call.name, call.values, call.args
        line = self.tokens[call.index].line
        if name in self._local_functions or not args:
            self._maybe_filled(call, state)
            return
        entry = self._fills.get(name)
        if entry is not None:
            targets = range(entry.arg, len(args) if entry.rest else min(entry.arg + 1, len(args)))
            formats = self._conversions(values[entry.arg - 1].text) if entry.rest and entry.arg - 1 < len(values) else []
            formats = [item for item in formats if item["type"] != "%" and not item["skip"]]
            for number, position in enumerate(targets):
                self._fill(call, position, formats[number] if number < len(formats) else None, state)
            return
        first = self.key(*args[0])
        if name in {"asprintf", "vasprintf"} and first and len(values) > 1:
            taints, constant = self._formatted(values[1], values[2:], name.startswith("v"))
            length = self._output_length(values[1], values[2:])
            self._write(first, CValue(taints=taints, literal=constant, length=length), state, line)
            return
        target = state.get(first) if first else None
        if first is None or target is None:
            if first and name in {"strcpy", "strncpy", "strcat", "sprintf", "snprintf", "vsnprintf", "memcpy", "memmove"}:
                target = replace(values[0], empty=True)
            else:
                self._maybe_filled(call, state)
                return
        assert target is not None
        if name in {"strcpy", "stpcpy", "strncpy", "memcpy", "memmove"} and len(values) > 1:
            new = values[1]
            length = new.length if name in {"strcpy", "stpcpy"} else self._shorter(new.length, values[2].limit if len(values) > 2 else None)
            self._write(first, target.content(taints=new.taints, literal=new.literal, text=new.text, length=length), state, line)
        elif name in {"strcat", "strncat"} and len(values) > 1:
            new, old = values[1], target
            length = None if old.length is None or new.length is None else old.length + new.length
            self._write(
                first,
                target.content(
                    taints=merge_taints(old.taints, new.taints),
                    literal=(old.literal or old.empty) and new.literal,
                    length=length,
                ),
                state,
                line,
            )
        elif name in {"sprintf", "snprintf", "vsprintf", "vsnprintf"}:
            position = 1 if name in {"sprintf", "vsprintf"} else 2
            fmt = values[position] if position < len(values) else NOTHING
            taints, constant = self._formatted(fmt, values[position + 1 :], name.startswith("v"))
            length = self._output_length(fmt, values[position + 1 :])
            if position == 2:
                limit = values[1].limit if len(values) > 1 else None
                length = self._shorter(length, limit - 1 if limit else None)
            self._write(first, target.content(taints=taints, literal=constant, length=length), state, line)
        else:
            self._maybe_filled(call, state)

    @staticmethod
    def _shorter(a: int | None, b: int | None) -> int | None:
        return b if a is None else a if b is None else min(a, b)

    def _write(self, key: str, value: CValue, state: State, line: int) -> None:
        self._store(key, value, state, line)

    def _maybe_filled(self, call: CCall, state: State) -> None:
        """An unknown function probably fills an empty buffer that it receives."""
        if READ_ONLY.match(call.name):
            return
        for span in call.args:
            key = self.key(*span)
            for known in [k for k, v in state.items() if key in v.tight]:  # trim(text) may make it shorter
                state[known] = replace(state[known], tight=frozenset())
            value = state.get(key) if key else None
            if key and value is not None and value.empty and (value.is_array or self.tokens[span[0]].text == "&"):
                line = self.tokens[call.index].line
                unknown = self._unknown(f"the text that {call.name}() stores in {key}", line)
                room = value.capacity - 1 if value.capacity else None  # a function that is given the buffer
                state[key] = value.content(taints=unknown.taints, length=room)

    def _fill(self, call: CCall, position: int, conversion: dict[str, str] | None, state: State) -> None:
        key = self.key(*call.args[position])
        if key is None:
            return
        line = self.tokens[call.index].line
        taint = self._source(call.name, line)
        self._forget_fields(key, state)
        old = state.get(key, call.values[position])
        if old.numeric or conversion is not None and conversion["type"][0] not in "s[":
            state[key] = CValue(numeric=True, taints=(replace(taint, numeric=True),))
            return
        length: int | None = None
        if call.name == "fgets" and len(call.values) > 1:
            limit = call.values[1].limit
            length = limit - 1 if limit is not None else None
        elif call.name in {"read", "recv", "recvfrom"} and len(call.values) > 2:
            length = call.values[2].limit
        elif conversion is not None and (conversion["width"] or "").isdigit():
            length = int(conversion["width"])
        elif call.name == "sscanf":
            length = call.values[0].length
        state[key] = old.content(taints=(taint,), length=length)

    # -- format strings ----------------------------------------------------

    @staticmethod
    def _conversions(text: str | None) -> list[dict[str, str]]:
        return [match.groupdict(default="") for match in _CONVERSION.finditer(text or "")]

    def _formatted(self, fmt: CValue, values: list[CValue], opaque: bool) -> tuple[tuple[Taint, ...], bool]:
        """Origins of the text that ``sprintf`` builds. Numbers cannot carry an attack."""
        if fmt.text is None:
            return merge_taints(fmt.taints, *[value.taints for value in values]), fmt.literal and not values
        if opaque:
            return fmt.taints, False
        used = [item for item in self._conversions(fmt.text) if item["type"] != "%"]
        texts = [value for item, value in zip(used, values) if item["type"][0] in "s[" and not value.numeric]
        return merge_taints(*[value.taints for value in texts]), all(v.literal or not v.taints for v in texts)

    def _output_length(self, fmt: CValue, values: list[CValue]) -> int | None:
        """Longest possible output of a format, or None when there is no limit."""
        if fmt.text is None:
            return None
        remaining = list(values)
        total, position = 0, 0
        for match in _CONVERSION.finditer(fmt.text):
            total += match.start() - position
            position = match.end()
            kind = match["type"]
            if kind == "%":
                total += 1
                continue
            if match["width"] == "*" or match["precision"] == "*" or not remaining:
                return None
            value = remaining.pop(0)
            if kind == "s":
                size = value.length
                if match["precision"]:
                    size = self._shorter(size, int(match["precision"]))
            else:
                table = _LONG_WIDTH if match["size"] in {"l", "ll", "j", "z", "t"} else _NUMBER_WIDTH
                size = self._digits(value, kind, table.get(kind))
            if size is None:
                return None
            total += max(size, int(match["width"] or 0))
        return total + len(fmt.text) - position

    @staticmethod
    def _digits(value: CValue, kind: str, widest: int | None) -> int | None:
        """Room for one number. A constant from another file is taken as short: its size is no evidence."""
        if widest is None or kind not in "diuxX":
            return widest
        if value.most is not None and value.number is None and value.most >= 0:
            return min(widest, len(f"{value.most:x}" if kind in "xX" else str(value.most)) + (kind in "di"))
        if value.number is not None:
            if value.number < 0 and kind not in "di":
                return widest
            return min(widest, len(f"{value.number:x}" if kind in "xX" else str(value.number)))
        return 1 if value.literal else widest

    # ----------------------------------------------------------------------
    # Sinks
    # ----------------------------------------------------------------------

    def _report(
        self,
        rule: Rule,
        sink: Sink,
        call: CCall,
        confidence: Confidence,
        reason: str,
        phrase: str,
        taint: Taint | None = None,
        **extra: object,
    ) -> None:
        if (rule.id, call.index) in self._seen:
            return
        involved = [*call.values, CValue(taints=(taint,)) if taint else None]
        self._seen.add((rule.id, call.index))
        line = self.tokens[call.index].line
        shown = str(extra.get("shown") or f"{call.name}()")
        steps = taint.steps if taint else ()
        self.hits.append(
            Hit(
                rule=rule,
                sink=sink,
                node=(self.tokens[call.span[0]].start, self.tokens[call.span[1] - 1].end),
                confidence=confidence,
                reason=reason,
                sink_name=shown,
                source_phrase=phrase,
                steps=(*steps, Step(line, "sink", self.source.code(line), f"reaches {shown}")),
                arg=call,
                function=self.function,
                extra={
                    "statement": self._statement,
                    "params": parameters_of(*involved),
                    "only_params": all(t.kind == PARAM for value in involved if value is not None for t in value.taints),
                    **extra,
                },
            )
        )

    def _target(self, call: CCall, position: int | None) -> tuple[CValue, str]:
        value = call.value(position) or NOTHING
        name = self._shown(*call.args[position]) if position is not None and position < len(call.args) else "the buffer"
        name = name.lstrip("&")
        return value, f"{name}, which holds {value.capacity} bytes" if value.capacity is not None else name

    def _check_always(self, rule: Rule, sink: Sink, call: CCall, state: State) -> None:
        value, target = self._target(call, sink.dst)
        self._report(
            rule, sink, call, Confidence.HIGH, f"{call.name}() has no way to limit how much it writes.",
            "a line of any length is read", None, target=target, dst=value,
        )  # fmt: skip

    def _overflow(self, rule: Rule, sink: Sink, call: CCall, dst: CValue, target: str, src: CValue, need: int | None) -> None:
        """Common decision for copies whose length is ``need`` bytes (None: no limit)."""
        taint = next(iter(src.taints), None)
        if dst.capacity is not None:
            if need is not None and need <= dst.capacity:
                return
            if need is None and src.literal and taint is None:
                return  # a constant from another file
            if need is not None:
                phrase = f"the text can need {need} bytes"
                reason = f"The longest possible text needs {need} bytes, but only {dst.capacity} are available."
            else:
                name = taint.phrase[0].lower() + taint.phrase[1:] if taint else "the text"
                phrase = f"{name} has no length limit"
                reason = f"The destination has {dst.capacity} bytes and nothing limits the length of the text."
            self._report(rule, sink, call, Confidence.HIGH, reason, phrase, taint, target=target, dst=dst)
            return
        if need is not None or src.measured or src.literal or dst.empty and not dst.is_array and not dst.fits:
            return
        name = taint.phrase[0].lower() + taint.phrase[1:] if taint else "the text"
        self._report(
            rule, sink, call, Confidence.MEDIUM, "The size of the destination is not known here, and the text has no length limit.",
            f"{name} has no length limit", taint, target=target, dst=dst,
        )  # fmt: skip

    def _check_copy(self, rule: Rule, sink: Sink, call: CCall, state: State) -> None:
        dst, target = self._target(call, sink.dst)
        src = call.value(sink.src)
        if src is None:
            return
        key = self.key(*call.args[sink.src or 0])
        if key in dst.fits:
            return
        if key in dst.tight:
            taint, text = next(iter(src.taints), None), self._shown(*call.args[sink.src or 0])
            self._report(
                rule, sink, call, Confidence.HIGH, "The storage was made with strlen() of this text, which does not count the zero at the end.",
                f"{text} needs one more byte than strlen({text})", taint, target=target, dst=dst,
            )  # fmt: skip
            return
        self._overflow(rule, sink, call, dst, target, src, None if src.length is None else src.length + 1)

    def _check_append(self, rule: Rule, sink: Sink, call: CCall, state: State) -> None:
        dst, target = self._target(call, sink.dst)
        src = call.value(sink.src)
        if src is None or self.key(*call.args[sink.src or 0]) in dst.fits:
            return
        need = None
        if src.length is not None and dst.length is not None:
            need = dst.length + src.length + 1
        elif dst.capacity is not None and src.length is not None and dst.length is None:
            return self._report(
                rule, sink, call, Confidence.MEDIUM, "How much text is already in the buffer is not known.",
                "the buffer may already be full", None, target=target, dst=dst,
            )  # fmt: skip
        self._overflow(rule, sink, call, dst, target, src, need)

    def _check_format_copy(self, rule: Rule, sink: Sink, call: CCall, state: State) -> None:
        dst, target = self._target(call, sink.dst)
        fmt = call.value(sink.fmt)
        if fmt is None:
            return
        values = call.values[(sink.fmt or 0) + 1 :]
        texts = [self.key(*span) for span, value in zip(call.args[(sink.fmt or 0) + 1 :], values) if not value.numeric]
        if dst.fits and all(key in dst.fits for key in texts):
            return
        need = None if call.name.startswith("v") else self._output_length(fmt, values)
        taints, _ = self._formatted(fmt, values, call.name.startswith("v"))
        used = [item for item in self._conversions(fmt.text) if item["type"] != "%"]
        shown = [value for item, value in zip(used, values) if item["type"][0] == "s"] if fmt.text is not None else values
        unlimited = next((value for value in shown if value.taints and value.length is None and not value.numeric), None)
        source = CValue(taints=unlimited.taints if unlimited else taints, literal=fmt.literal and not taints)
        self._overflow(rule, sink, call, dst, target, source, None if need is None else need + 1)

    def _check_scanf(self, rule: Rule, sink: Sink, call: CCall, state: State) -> None:
        fmt = call.value(sink.fmt)
        if fmt is None or fmt.text is None:
            return
        position = (sink.fmt or 0) + 1
        limit = call.values[0].length if call.name == "sscanf" else None
        problems: list[tuple[int, int | None]] = []
        worst: tuple[CValue, str, str] | None = None
        for item in self._conversions(fmt.text):
            if item["type"] == "%" or item["skip"]:
                continue
            index, position = position, position + 1
            if item["type"][0] not in "s[" or item["size"] == "m" or index >= len(call.values):
                continue
            dst, target = self._target(call, index)
            width = int(item["width"]) if item["width"].isdigit() else limit
            if width is not None and (dst.capacity is None or width + 1 <= dst.capacity):
                continue
            problems.append((index, dst.capacity))
            shown = f"%{item['type']}"
            phrase = f"{shown} has no width, so a word of any length is read" if width is None else f"{shown} may read {width} characters"
            worst = worst or (dst, target, phrase)
        if worst is not None:
            dst, target, phrase = worst
            self._report(
                rule, sink, call, Confidence.HIGH, "The format does not limit how many characters are stored.",
                phrase, None, target=target, dst=dst, problems=problems,
            )  # fmt: skip

    def _check_size(self, rule: Rule, sink: Sink, call: CCall, state: State) -> None:
        dst, target = self._target(call, sink.dst)
        size = call.value(sink.size)
        if size is None or dst.capacity is None:
            return
        if call.name == "fread" and len(call.values) > 1:  # stores size times count bytes
            unit = call.values[1].limit
            limit = unit * size.limit if unit is not None and size.limit is not None else None
            size = replace(size, number=None, most=limit)
        appending = call.name == "strncat"
        room = dst.capacity - (1 if appending else 0)
        size_tokens = {token.text for token in self.tokens[slice(*call.args[sink.size or 0])]}
        if appending and "strlen" not in size_tokens and not (dst.length == 0 or dst.empty):
            room = -1 if dst.length is None else room - dst.length
        if size.limit is not None:
            if size.limit <= room:
                return
            if appending and room < size.limit <= dst.capacity:
                phrase = "the limit does not count the text that is already there"
            else:
                phrase = f"the limit is {size.limit} bytes"
            reason = f"The size argument allows {size.limit} bytes, more than the buffer has left."
            self._report(rule, sink, call, Confidence.HIGH, reason, phrase, None, target=target, dst=dst)
            return
        src = call.value(sink.src)
        if src is not None and src.length is not None and call.name in {"strncpy", "strncat"} and src.length < room:
            return
        taint = next(iter(size.taints), None)
        traced = taint is not None and taint.kind == SOURCE
        if "strlen" in size_tokens and "sizeof" not in size_tokens:
            confidence, reason = Confidence.HIGH, "The limit is the length of the source, so it does not protect the destination."
            phrase = "the limit follows the source, not the buffer"
        elif traced:
            confidence, reason = Confidence.HIGH, f"The size comes from {taint.name} and is not checked."
            phrase = f"the size comes from {taint.name}"
        elif taint is not None:
            confidence, reason = Confidence.MEDIUM, f"The size comes from {taint.name} and no check against the buffer was found."
            phrase = f"the size comes from {taint.name}"
        else:
            return
        self._report(rule, sink, call, confidence, reason, phrase, taint, target=target, dst=dst)

    def _check_literal(self, rule: Rule, sink: Sink, call: CCall, state: State) -> None:
        position = sink.fmt if sink.fmt is not None else sink.arg
        value = call.value(position)
        if value is None or value.literal or value.numeric or value.empty:
            return
        live = [taint for taint in value.taints if taint.live(rule.id)]
        if not live:
            return
        taint = next((t for t in live if t.kind == SOURCE), live[0])
        if call.name.startswith("v") and self.function and taint.kind == PARAM:
            if self.key(*call.args[position]) in {parameter.name for parameter in self.function.params}:
                return  # log_message(const char *fmt, ...) passes on what it was given
        if taint.checked_by:
            confidence = Confidence.MEDIUM
            reason = taint.doubt
        elif taint.kind == SOURCE:
            confidence = Confidence.HIGH
            reason = f"The value was followed from {taint.name} to {call.name}() and is not checked on the way."
        elif taint.kind == PARAM:
            confidence = Confidence.MEDIUM
            reason = f"The value comes from the parameter '{taint.name}'. What callers pass is not known."
        else:
            confidence = Confidence.MEDIUM
            reason = f"The value comes from {taint.name}, which the engine cannot see into."
        self._report(rule, sink, call, confidence, reason, taint.phrase, taint, position=position)

    def _weak_function(self, rule: Rule, sink: Sink, call: CCall) -> None:
        low, high = self._statement
        names = [self.function.name if self.function else ""]
        names += [token.text for token in self.tokens[low:high] if token.kind == IDENT and token.text != call.name]
        found = re.search(sink.evidence, " ".join(names)) if sink.evidence else None
        if not sink.evidence:
            confidence, reason = sink.confidence or Confidence.HIGH, "The function is unsafe whatever data it gets."
        elif found:
            confidence, reason = Confidence.HIGH, f"The surrounding code mentions '{found.group()}', so the result protects something."
        else:
            confidence, reason = Confidence.MEDIUM, "Nothing nearby shows what the result is used for. It may be a harmless checksum."
        self._report(rule, sink, call, confidence, reason, "")

    # ----------------------------------------------------------------------
    # Conditions
    # ----------------------------------------------------------------------

    def refine(self, low: int, high: int, truth: bool, state: State) -> None:
        """Record in ``state`` what is known once a condition turned out to be ``truth``."""
        low, high = self.trim(low, high)
        if low >= high:
            return
        if self.tokens[low].text == "!" and self._operators(low + 1, high)[0] >= len(_LEVELS):
            self.refine(low + 1, high, not truth, state)
            return
        level, positions = self._operators(low, high)
        if level in {3, 4}:  # || and &&
            bounds = [low, *positions, high]
            parts = [(s if n == 0 else s + 1, e) for n, (s, e) in enumerate(zip(bounds, bounds[1:]))]
            if (level == 4) == truth:
                for part in parts:
                    self.refine(*part, truth, state)
            elif len(parts) <= 12:  # one of the parts decided; keep what they have in common
                options = []
                for part in parts:
                    option = dict(state)
                    self.refine(*part, truth, option)
                    options.append(option)
                result = options[0]
                for option in options[1:]:
                    merge(result, option)
                state.update(result)
            return
        if level == 6 and len(positions) == 1:
            self._refine_compare(low, positions[0], high, truth, state)
        elif level >= len(_LEVELS):
            self._refine_call(low, high, truth, state)

    @staticmethod
    def _again(state: State) -> State:
        """A copy for looking at a condition a second time: ``if (close(p) == 1)`` frees ``p`` only once."""
        return {key: value if value.freed is None else replace(value, freed=None) for key, value in state.items()}

    def _refine_compare(self, low: int, position: int, high: int, truth: bool, state: State) -> None:
        operator = self.tokens[position].text
        left, right = (low, position), (position + 1, high)
        if operator in {"==", "!="}:
            equal = (operator == "==") == truth
            if not equal and self.memory.differs(left, right, state):
                return
            for side, other in ((left, right), (right, left)):
                number = 0 if self.memory.is_null(*other) else self.value(*other, self._again(state)).number
                if number == 0:
                    self._refine_call(*side, not equal, state)
                elif equal and number is not None:
                    self._limit(side, number, state)
                elif equal and self._same_length(side, other, state):
                    return
            return
        if not truth:
            operator = {"<": ">=", "<=": ">", ">": "<=", ">=": "<"}[operator]
        if operator in {">", ">="}:
            left, right, operator = right, left, {">": "<", ">=": "<="}[operator]
        bound = self.value(*right, self._again(state))
        limit = bound.limit
        if limit is None:
            if not any(taint.kind == SOURCE and taint.numeric for taint in bound.taints) or bound.bounded:
                self._bound(left, state)
            self._measure(left, state)
            return
        self._limit(left, limit - 1 if operator == "<" else limit, state)

    def _limit(self, span: Range, most: int, state: State) -> None:
        """``span <= most`` holds from here on. Handles ``n``, ``strlen(s)`` and ``n + 1``."""
        low, high = self.trim(*span)
        level, positions = self._operators(low, high)
        if level == 8 and len(positions) == 1:
            offset = self.value(positions[0] + 1, high, self._again(state)).number
            if offset is not None:
                change = -offset if self.tokens[positions[0]].text == "+" else offset
                self._limit((low, positions[0]), most + change, state)
            return
        if high - low >= 3 and self.tokens[low].text == "strlen" and self.tokens[low + 1].text == "(":
            key = self.key(low + 2, high - 1)
            value = self._known(key, (low + 2, high - 1), state)
            if key and value is not None and (value.length is None or value.length > most):
                state[key] = replace(value, length=max(most, 0))
            return
        key = self.key(low, high)
        value = self._known(key, (low, high), state)
        for text in value.counts if value is not None and len(value.counts) == 1 else ():  # n = strlen(text); if (n < 32)
            old = state.get(text)
            if old is not None and not old.numeric and (old.length is None or old.length > most - value.spare):
                state[text] = replace(old, length=max(most - value.spare, 0))
        if key and value is not None and (value.numeric or value.assumed) and (value.most is None or value.most > most):
            state[key] = replace(value, numeric=True, most=most)

    def _known(self, key: str | None, span: Range, state: State) -> CValue | None:
        """What is known about a variable, also if this function never assigned it (``head.length``)."""
        if key is None:
            return None
        return state.get(key) or replace(self.value(*span, self._again(state)), assumed=True)

    def _bound(self, span: Range, state: State) -> None:
        """``if (index < count)``: there is an upper limit, even if its value is not known here."""
        for key, value in self._variables_in(span, state):
            if value.numeric:
                state[key] = replace(value, bounded=True)

    def _variables_in(self, span: Range, state: State) -> list[tuple[str, CValue]]:
        low, high = self.trim(*span)
        level, positions = self._operators(low, high)
        sides = [(low, positions[0]), (positions[0] + 1, high)] if level in {8, 9} and positions else [(low, high)]
        keys = [self.key(*side) for side in sides]
        found = [(key, self._known(key, side, state)) for key, side in zip(keys, sides) if key]
        return [(key, value) for key, value in found if value is not None and value.taints]

    def _measure(self, span: Range, state: State) -> None:
        """``if (strlen(src) >= capacity) return;`` with a capacity that is a parameter."""
        low, high = self.trim(*span)
        for text in (state.get(self.key(low, high) or "") or NOTHING).counts:
            state[text] = replace(state.get(text, NOTHING), measured=True)
        if high - low >= 3 and self.tokens[low].text == "strlen" and self.tokens[low + 1].text == "(":
            key = self.key(low + 2, high - 1)
            value = state.get(key) if key else None
            if key and value is not None:
                state[key] = replace(value, measured=True)

    def _refine_call(self, low: int, high: int, truth: bool, state: State) -> None:
        """``!strcmp(cmd, "start")`` and ``isalnum(c)``."""
        low, high = self.trim(low, high)
        if low < high and self.tokens[low].text == "!":
            self._refine_call(low + 1, high, not truth, state)
            return
        key = self.key(low, high)
        if key is not None:  # if (p) and if (p == NULL)
            value = state.get(key)
            if value is not None and not value.numeric and not value.is_array and self.tokens[low].text != "*":
                state[key] = replace(value, null=not truth, freed=value.freed if truth else None)
            return
        if low + 1 >= high or self.tokens[low].kind != IDENT or self.tokens[low + 1].text != "(":
            return
        name = self.tokens[low].text
        args = self.parser.split(low + 2, self.match.get(low + 1, high - 1), ",")
        if name in self.calls.functions:
            before = self._again(state)
            self.calls.check(CCall(name, low, (low, high), args, [self.value(*span, before) for span in args]), truth, state)
        if name in {"strcmp", "strcasecmp", "strncmp"} and not truth and len(args) >= 2 and name != "strncmp":
            for one, two in ((args[0], args[1]), (args[1], args[0])):
                key = self.key(*one)
                known = self.value(*two, self._again(state))
                old = self._known(key, one, state)
                if key and old is not None and known.literal:
                    state[key] = replace(old, taints=(), literal=True, text=known.text, length=known.length)
        elif CHECKER.search(name) and truth and args:
            key = self.key(*args[0])
            old = self._known(key, args[0], state)
            if key and old is not None and old.taints:
                state[key] = replace(old, taints=tuple(replace(t, checked_by=f"{name}()") for t in old.taints))
        elif name in CHAR_TESTS and truth and args:
            key = re.sub(r"\[\w*\]$", "", self.key(*args[0]) or "")
            self._allow(key, frozenset(CHAR_TESTS[name]), state)
            if self._checked and key:
                self._checked[-1].add(key)

    def _same_length(self, side: Range, other: Range, state: State) -> bool:
        """``strspn(s, "abc") == strlen(s)``: every character is in the allowed set."""
        low, high = self.trim(*side)
        if low + 1 >= high or self.tokens[low].text != "strspn" or self.tokens[low + 1].text != "(":
            return False
        args = self.parser.split(low + 2, self.match.get(low + 1, high - 1), ",")
        if len(args) != 2 or not any(token.text == "strlen" for token in self.tokens[other[0] : other[1]]):
            return False
        allowed = self.value(*args[1], self._again(state)).text
        if allowed is not None:
            self._allow(self.key(*args[0]) or "", frozenset(allowed), state)
        return True

    def _allow(self, key: str, allowed: frozenset[str], state: State) -> None:
        value = state.get(key)
        if value is None:
            return
        danger = self.rules.danger
        harmless = [rule for rule in self.rules.guarded("charset") if not danger[rule] & allowed]
        state[key] = replace(value, taints=tuple(t.clear(harmless, "character check") for t in value.taints))


# --------------------------------------------------------------------------
# Hardcoded credentials
# --------------------------------------------------------------------------


def find_secrets(source: SourceFile, parser: CParser, parsed: ParsedC, rule: Rule) -> list[Hit]:
    spec = rule.secret
    assert spec is not None
    tokens = parser.tokens
    hits: list[Hit] = []
    seen: set[int] = set()

    def report(name: str, token: Token, first: Token, form: str, more: list[Token] | None = None) -> None:
        """``more`` holds literals directly behind the first one: "abc" "def" is one text in C."""
        if token.start in seen:
            return
        pieces = [token, *(more or [])]
        value = "".join(piece.value for piece in pieces)
        verdict = judge_secret(name, value, spec, source.path)
        if verdict is None:
            return
        seen.update(piece.start for piece in pieces)
        step = Step(first.line, "sink", source.code(first.line), "the secret is stored in the source code")
        hits.append(
            Hit(
                rule=rule,
                sink=None,
                node=(first.start, pieces[-1].end),
                confidence=verdict.confidence,
                reason=verdict.reason,
                sink_name=name,
                source_phrase=f"'{name}'" if name else "this text",
                steps=(step,),
                arg=token,
                extra={"secret": value, "name": name, "form": form if len(pieces) == 1 else "joined",
                       "spans": [(piece.start, piece.end) for piece in pieces]},
            )
        )

    for macro in parsed.lexed.macros.values():
        if macro.body and all(token.kind == STRING for token in macro.body):
            report(macro.name, macro.body[0], macro.body[0], "macro", macro.body[1:])
    for index, token in enumerate(tokens):  # unsigned char key[16] = {0x5a, 0x1f, ...};
        if token.text != "{" or index < 4 or tokens[index - 1].text != "=" or tokens[index - 2].text != "]":
            continue
        name_token = tokens[parser.match.get(index - 2, 1) - 1]
        body = tokens[index + 1 : parser.match.get(index, index + 1)]
        values = [parser.integer(index + 1 + n, index + 2 + n, {}) for n, t in enumerate(body) if t.kind in {NUMBER, CHAR}]
        verdict = judge_key_bytes(name_token.text, [value for value in values if value is not None], spec)
        if verdict is not None and all(t.kind in {NUMBER, CHAR} or t.text in {",", "-"} for t in body):
            step = Step(name_token.line, "sink", source.code(name_token.line), "the key is stored in the source code")
            hits.append(
                Hit(rule, None, (name_token.start, tokens[parser.match[index]].end), verdict.confidence, verdict.reason,
                    name_token.text, f"'{name_token.text}'", (step,), arg=token, extra={"name": name_token.text, "form": "array"})
            )  # fmt: skip
    inside = [(f.body[0].span[0], f.body[-1].span[1], f) for f in parsed.functions if f.body]
    for index, token in enumerate(tokens):
        if token.kind != STRING or index and tokens[index - 1].kind == STRING:
            continue
        following = index + 1
        while following < len(tokens) and tokens[following].kind == STRING:
            following += 1
        more = tokens[index + 1 : following]
        before = tokens[index - 1].text if index else ""
        if before in {"=", "==", "!="} and index >= 2:
            name_index = index - 2
            while name_index > 0 and tokens[name_index].text == "]":
                name_index = parser.match.get(name_index, 1) - 1
            name = tokens[name_index]
            if name.kind == IDENT:
                local = any(low <= index < high for low, high, _ in inside)
                array = tokens[index - 2].text == "]"
                form = "compare" if before != "=" else "array" if array else "local" if local else "global"
                member = name_index > 0 and tokens[name_index - 1].text == "." and not local
                report(name.text, token, name, "field" if member else form, more)
                continue
        if before in {"(", ","}:
            opening = index - 1
            while opening > 0 and tokens[opening].text != "(":
                opening = parser.match.get(opening, opening) - 1 if tokens[opening].text in {")", "]"} else opening - 1
            function = tokens[opening - 1].text if opening else ""
            if function in {"strcmp", "strncmp", "strcasecmp", "memcmp", "strcpy", "strncpy", "crypt", "setenv"}:
                closing = parser.match.get(opening, opening + 1)
                for low, high in parser.split(opening + 1, closing, ","):
                    names = [t for t in tokens[low:high] if t.kind == IDENT]
                    if names and not low <= index < high:
                        report(names[-1].text, token, tokens[opening - 1], "call", more)
        if len(token.value) >= 12 or more:
            report("", token, token, "text", more)
    return hits
