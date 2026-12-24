"""Builds secure versions of C calls from tokens.

``sizeof dst`` is used only when ``dst`` is a real array. For a pointer the
size is unknown at this place, so the developer gets advice instead.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from ...fixkit import FixPlan, NoFix, unique_name
from ...flow import Hit
from ...models import TextEdit
from ...secrets_check import normalise
from ...source import SourceFile
from .checks import CCall
from .lexer import IDENT, STRING, Token
from .parser import CParser, ParsedC, Range
from .state import NOTHING, CValue

_WIDTH_SLOT = re.compile(r"%(?P<skip>\*)?(?P<width>\d*)(?P<rest>(?:hh|h|ll|l|L|q|j|z|t|m)?(?:\[\^?\]?[^\]]*\]|[a-zA-Z%]))")


# Types that getenv(), which returns char *, does not fit.
_OTHER_TYPES = {"unsigned", "uint8_t", "u_char", "BYTE", "wchar_t", "WCHAR", "char16_t", "char32_t", "TCHAR"}


class CFixer:
    def __init__(self, source: SourceFile, parser: CParser, parsed: ParsedC, hits: list[Hit]) -> None:
        self.source = source
        self.parser = parser
        self.parsed = parsed
        self.tokens = parser.tokens
        self.match = parser.match
        self.lexed = parsed.lexed
        self.secrets = [(str(h.extra["name"]), str(h.extra["secret"])) for h in hits if h.extra.get("secret")]
        self._used_after_free = {h.extra.get("freed") for h in hits if h.sink is not None and h.sink.syntax == "freed_memory"}
        self._assigned: dict[str, str] = {}  # environment variables handed out in this scan
        self._builders: dict[str, Callable[[Hit], FixPlan]] = {
            "bounded_copy": self.bounded_copy,
            "replace_gets": self.replace_gets,
            "literal_format": self.literal_format,
            "env_secret": self.env_secret,
            "null_after_free": self.null_after_free,
        }

    def build(self, strategy: str, hit: Hit) -> FixPlan:
        builder = self._builders.get(strategy)
        if builder is None:
            raise NoFix("This problem needs a change that only a developer can make.")
        return builder(hit)

    # -- helpers -----------------------------------------------------------

    def _edit(self, start: int, end: int, text: str) -> TextEdit:
        line, column = self.source.position(start)
        end_line, end_column = self.source.position(end)
        return TextEdit(line=line, column=column, end_line=end_line, end_column=end_column, replacement=text)

    def _text(self, span: Range) -> str:
        if span[0] >= span[1]:
            raise NoFix("An argument is missing in this call.")
        return self.source.text[self.tokens[span[0]].start : self.tokens[span[1] - 1].end]

    def _replace(self, span: Range, text: str) -> TextEdit:
        return self._edit(self.tokens[span[0]].start, self.tokens[span[1] - 1].end, text)

    def _need_include(self, header: str, plan: FixPlan) -> None:
        """Add ``#include`` where it always counts: never inside an ``#ifdef``, and before the first code."""
        code = self.lexed.code_line or len(self.source.lines) + 1
        usable = [(name, line) for name, line in self.lexed.includes if line <= code]
        if any(name == header for name, _ in usable):
            return
        line = max((number for _, number in usable), default=code - 1) + 1
        text = f"#include <{header}>\n"
        if line > len(self.source.lines):
            text = "\n" + text
        elif not usable:
            text += "\n"
        edit = TextEdit(line=line, column=0, end_line=line, end_column=0, replacement=text)
        if edit not in plan.setup:
            plan.setup.append(edit)

    def _names(self, span: Range) -> set[str]:
        return {token.text for token in self.tokens[span[0] : span[1]] if token.kind == IDENT}

    def _has_effect(self, span: Range) -> bool:
        """Would it matter if this expression ran twice, as in ``n++`` or ``next()``?"""
        for index in range(*span):
            token = self.tokens[index]
            if token.text in {"++", "--"} or token.text.endswith("=") and token.text not in {"==", "!=", "<=", ">="}:
                return True
            if token.text == "(" and index > span[0] and self.tokens[index - 1].kind == IDENT:
                if self.tokens[index - 1].text not in {"sizeof", "strlen"}:
                    return True
        return False

    def _array(self, hit: Hit, call: CCall) -> tuple[str, CValue]:
        """The destination, which must be an array so that ``sizeof`` is its real size."""
        dst = hit.extra.get("dst")
        dst = dst if isinstance(dst, CValue) else NOTHING
        position = hit.sink.dst if hit.sink and hit.sink.dst is not None else 0
        needed = [position] + [n for n in (hit.sink.src, hit.sink.size, hit.sink.fmt) if n is not None] if hit.sink else [position]
        if max(needed) >= len(call.args):
            raise NoFix("An argument is missing in this call.")
        name = self._text(call.args[position])
        if not dst.is_array or not re.fullmatch(r"[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*|\[[^\[\]]*\])*", name):
            raise NoFix(
                f"The size of {name} is not known here, because it is a pointer. "
                "Pass the size to this function as a parameter and use snprintf()."
            )
        if dst.capacity is not None and dst.capacity <= 1:
            raise NoFix(f"{name} is declared with room for one byte only, so its real size is decided somewhere else.")
        return name, dst

    def _stands_alone(self, call: CCall) -> bool:
        """True when the call is a whole statement, so another function may be called."""
        low, high = call.span
        if [token.text for token in self.tokens[max(low - 3, 0) : low]] == ["(", "void", ")"]:
            low -= 3
        before = self.tokens[low - 1].text if low else "{"
        after = self.tokens[high].text if high < len(self.tokens) else ""
        if after != ";" or before not in {";", "{", "}", ":", ")", "else", "do"} or self._around(low) == "(":
            return False
        return before != ":" or "?" not in self._declaration_words(low)  # a label, not "x ? y : strcpy(...)"

    def _around(self, index: int) -> str:
        """The innermost open bracket around a token, with "=" for a list of values, ``= { ..., HERE }``."""
        while index > 0:
            index -= 1
            text = self.tokens[index].text
            if text in {")", "]", "}"} and index in self.match:
                index = self.match[index]
            elif text in {"(", "["}:
                return text
            elif text == "{":
                return "=" if index and self.tokens[index - 1].text in {"=", ",", "{"} else text
        return ""

    # -- strategies --------------------------------------------------------

    def bounded_copy(self, hit: Hit) -> FixPlan:
        call = hit.arg
        assert isinstance(call, CCall)
        name = call.name
        plan = FixPlan(note=hit.rule.autofix.note)
        if name in {"scanf", "fscanf", "sscanf"}:
            return self._scanf_width(hit, call)
        dst, value = self._array(hit, call)
        args = [self._text(span) for span in call.args]
        if name in {"snprintf", "vsnprintf", "fgets", "read", "recv", "recvfrom", "memcpy", "memmove", "strncat"}:
            return self._right_size(hit, call, dst, value)
        if not self._stands_alone(call):
            raise NoFix(f"The return value of {name}() is used, so the call cannot be replaced safely.")
        root = self.tokens[call.args[0][0]].text
        if any(root in self._names(span) for span in call.args[1:]):
            raise NoFix(f"{dst} is read and written by the same call. Build the text in a second buffer first.")
        if name == "strncpy" and not self._copies_everything(call, value):
            new = f'snprintf({dst}, sizeof {dst}, "%.*s", (int)({args[2]}), {args[1]})'
        elif name in {"strcpy", "stpcpy", "lstrcpyA", "_mbscpy", "strncpy"}:
            new = f'snprintf({dst}, sizeof {dst}, "%s", {args[1]})'
        elif name in {"strcat", "lstrcatA", "_mbscat"}:
            new = f"strncat({dst}, {args[1]}, sizeof {dst} - strlen({dst}) - 1)"
            plan.note = "Text that does not fit is cut off. strncat() always adds the closing zero byte."
        elif name == "sprintf":
            new = f"snprintf({dst}, sizeof {dst}, {', '.join(args[1:])})"
        elif name == "vsprintf":
            new = f"vsnprintf({dst}, sizeof {dst}, {', '.join(args[1:])})"
        else:
            raise NoFix("Use a function that takes the size of the destination.")
        self._need_include("string.h" if new.startswith("strncat") else "stdio.h", plan)
        plan.main = [self._replace(call.span, new)]
        return plan

    def _copies_everything(self, call: CCall, dst: CValue) -> bool:
        """``strncpy(d, s, strlen(s))``: the size does not cut the text short on purpose."""
        if len(call.args) < 3:
            return True
        number = call.values[2].number
        if number is not None:
            return dst.capacity is not None and number >= dst.capacity
        return self._length_of(call.args[2], call.args[1])

    def _length_of(self, size: Range, text: Range) -> bool:
        """``strlen(text)`` or ``strlen(text) + 1``."""
        written = re.sub(r"\s+", "", self._text(size))
        wanted = re.sub(r"\s+", "", self._text(text))
        return written in {f"strlen({wanted})", f"strlen({wanted})+1", f"1+strlen({wanted})"}

    def _used_later(self, call: CCall, span: Range) -> bool:
        """Is the size used again below, as in ``buffer[n] = 0``? Then cutting the copy is not enough."""
        names = self._names(span) - {"sizeof", "strlen"}
        end = next((high for low, high in self._functions() if low <= call.index < high), len(self.tokens))
        return any(token.kind == IDENT and token.text in names for token in self.tokens[call.span[1] : end])

    def _functions(self) -> list[Range]:
        return [(f.body[0].span[0], f.body[-1].span[1]) for f in self.parsed.functions if f.body]

    def _right_size(self, hit: Hit, call: CCall, dst: str, value: CValue) -> FixPlan:
        """The function is fine, only its size argument is wrong."""
        assert hit.sink is not None and hit.sink.size is not None
        span = call.args[hit.sink.size]
        plan = FixPlan()
        if call.name in {"memcpy", "memmove"} and "strlen" in self._names(span):
            if "+" in self._text(span) and self._length_of(span, call.args[1]) and self._stands_alone(call):
                self._need_include("stdio.h", plan)
                plan.main = [self._replace(call.span, f'snprintf({dst}, sizeof {dst}, "%s", {self._text(call.args[1])})')]
                plan.note = hit.rule.autofix.note
                return plan
            raise NoFix("This copies text without its closing zero byte. Use snprintf() with \"%s\", which always adds it.")
        if self._has_effect(span):
            raise NoFix("The size is changed while it is calculated. Store it in a variable first and compare it with the buffer size.")
        if call.name == "strncat":
            new = f"sizeof {dst} - strlen({dst}) - 1"
            self._need_include("string.h", plan)
        elif call.name in {"memcpy", "memmove"}:
            size = self._text(span)
            fixed = call.values[hit.sink.size].number is not None
            if not fixed and self._used_later(call, span):
                raise NoFix(f"The size is used again below. Check it before the copy and stop when it is larger than sizeof {dst}.")
            new = f"sizeof {dst}" if fixed else f"({size}) < sizeof {dst} ? ({size}) : sizeof {dst}"
            if not fixed and re.fullmatch(r"\w+", size):
                new = f"{size} < sizeof {dst} ? {size} : sizeof {dst}"
            plan.note = "Data that does not fit is dropped. If that is an error in your program, check the length first and stop."
        elif call.name in {"read", "recv", "recvfrom"}:
            new = f"sizeof {dst} - 1"
            plan.note = "One byte stays free for the closing zero byte."
        else:
            new = f"sizeof {dst}"
        plan.main = [self._replace(span, new)]
        return plan

    def _scanf_width(self, hit: Hit, call: CCall) -> FixPlan:
        position = hit.sink.fmt if hit.sink and hit.sink.fmt is not None else 0
        low, high = call.args[position]
        if high - low != 1 or self.tokens[low].kind != STRING:
            raise NoFix("The format is built from several pieces. Add a maximum width to every %s.")
        widths: dict[int, int] = {}
        for index, capacity in hit.extra.get("problems", []):  # type: ignore[union-attr]
            if capacity is None or capacity < 2:
                raise NoFix("The size of the destination is not known here. Add a width that is one less than its size.")
            widths[index] = capacity - 1
        current = position + 1
        text = self.tokens[low].text

        def add_width(match: re.Match[str]) -> str:
            nonlocal current
            if match["skip"] or match["rest"] == "%":
                return match.group()
            index, current = current, current + 1
            return f"%{widths[index]}{match['rest']}" if index in widths else match.group()

        plan = FixPlan(main=[self._replace((low, high), _WIDTH_SLOT.sub(add_width, text))])
        plan.note = "The width is one less than the buffer size, because scanf() adds a closing zero byte."
        return plan

    def null_after_free(self, hit: Hit) -> FixPlan:
        """``free(p); p = NULL;``: releasing NULL again does nothing."""
        index = hit.extra.get("freed")
        assert isinstance(index, int)
        if hit.extra.get("split"):
            raise NoFix("The memory is freed in more than one place. Decide which of them stays.")
        if index in self._used_after_free:
            raise NoFix("The memory is also used after it was freed. Move that use before the first call.")
        low, high = index + 2, self.match.get(index + 1, index + 1)
        name = self._text((low, high))
        if name != hit.sink_name or not re.fullmatch(r"[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*)*", name):
            raise NoFix("The two calls use different names for the same memory. Decide which one releases it.")
        before = self.tokens[index - 1].text if index else ""
        if before not in {"{", ";", "}"} or self.tokens[high + 1].text != ";" or self._around(index) == "(":
            raise NoFix(f"Release {name} only once, and set it to NULL right after that.")
        end = self.tokens[high + 1].end
        return FixPlan(main=[self._edit(end, end, f" {name} = NULL;")])

    def replace_gets(self, hit: Hit) -> FixPlan:
        """``gets()`` drops the line break and ``fgets()`` keeps it, so the fix removes it again."""
        call = hit.arg
        assert isinstance(call, CCall)
        dst, _ = self._array(hit, call)
        strip = f"{dst}[strcspn({dst}, \"\\n\")] = '\\0'"
        after = self.tokens[call.span[1] + 1].text if call.span[1] + 1 < len(self.tokens) else ""
        if not self._stands_alone(call) or after == "else":
            raise NoFix(f"Use fgets({dst}, sizeof {dst}, stdin) here. It keeps the line break, so remove it afterwards: {strip};")
        line, column = self.source.position(self.tokens[call.span[0]].start)
        before = self.source.line(line)[:column]
        gap = "\n" + before + ("\t" if "\t" in before else "    ") if not before.strip() else " "
        new = f"if (fgets({dst}, sizeof {dst}, stdin) != NULL){gap}{strip}"
        plan = FixPlan(main=[self._replace(call.span, new)])
        plan.note = "fgets() keeps the line break that gets() removes, so the second line takes it out again."
        self._need_include("stdio.h", plan)
        self._need_include("string.h", plan)
        return plan

    def literal_format(self, hit: Hit) -> FixPlan:
        call = hit.arg
        assert isinstance(call, CCall)
        position = hit.extra.get("position")
        assert isinstance(position, int)
        if position != len(call.args) - 1:
            raise NoFix("The call also passes values, so the program expects a certain format. Write that format as fixed text.")
        if call.name in {"wprintf", "fwprintf", "swprintf"}:
            raise NoFix('Pass a fixed wide format such as L"%ls".')
        start = self.tokens[call.args[position][0]].start
        return FixPlan(main=[self._edit(start, start, '"%s", ')])

    def env_secret(self, hit: Hit) -> FixPlan:
        token, form = hit.arg, hit.extra.get("form")
        assert isinstance(token, Token)
        own_name = str(hit.extra.get("name") or "")
        if form == "global":
            raise NoFix("C does not allow a function call here. Set the variable in main() with getenv().")
        if form == "array":
            raise NoFix("This is an array, so getenv() cannot replace the text. Use a pointer: const char *p = getenv(...).")
        if not self._variable(own_name) or form not in {"local", "macro"}:
            raise NoFix("Read the secret with getenv() and check the result for NULL before you use it.")
        if not token.text.startswith('"'):
            raise NoFix("This text has wide characters, but getenv() returns normal ones.")
        around = [""]
        if form == "macro":
            self._check_macro(own_name)
        else:
            index = next(i for i, other in enumerate(self.tokens) if other.start == token.start)
            words = self._declaration_words(index)
            if "static" in words or "constexpr" in words:
                raise NoFix("A static variable needs fixed text in C. Assign getenv() to it in a statement of its own.")
            if words & _OTHER_TYPES:
                raise NoFix("getenv() returns char *, which does not fit this variable.")
            around += [f.name.upper() for f in self.parsed.functions if f.body and f.body[0].span[0] <= index < f.body[-1].span[1]]
        secret = str(hit.extra["secret"])
        others = {self._variable(name) for name, value in self.secrets if value != secret}
        others |= {name for name, value in self._assigned.items() if value != secret}
        name = unique_name(self._variable(own_name), around, self._variables_in_use(), others)
        self._assigned[name] = secret
        plan = FixPlan(main=[self._edit(token.start, token.end, f'getenv("{name}")')])
        plan.note = f"Set the environment variable {name} before you start the program. getenv() returns NULL when it is missing, so check for that."
        self._need_include("stdlib.h", plan)
        return plan

    @staticmethod
    def _variable(name: str) -> str:
        return re.sub(r"[^A-Z0-9_]", "", normalise(name).upper())

    def _variables_in_use(self) -> set[str]:
        tokens = self.tokens
        return {
            tokens[i + 2].value
            for i in range(len(tokens) - 2)
            if tokens[i].text in {"getenv", "secure_getenv"} and tokens[i + 1].text == "(" and tokens[i + 2].kind == STRING
        }

    def _declaration_words(self, index: int) -> set[str]:
        """All words of the statement around a token, also when it stands inside ``{ ... }``."""
        words: set[str] = set()
        while index > 0:
            index -= 1
            text = self.tokens[index].text
            before = self.tokens[index - 1].text if index else ""
            if text in {")", "]", "}"} and index in self.match:
                opening = self.match[index]
                if text == "}" and (not opening or self.tokens[opening - 1].text not in {"=", ",", "{"}):
                    break  # the end of a block, not of a list of values
                index = opening
            elif text == ";" or text == "{" and before not in {"=", ",", "{"}:
                break
            else:
                words.add(text)
        return words

    def _check_macro(self, name: str) -> None:
        """A macro that is glued to other text or used in a fixed table must stay a string literal."""
        reason = f"{name} is used where C needs fixed text, so read the secret with getenv() at run time."
        if any(token.text == name for macro in self.lexed.macros.values() if macro.name != name for token in macro.body):
            raise NoFix(reason)
        functions = self._functions()
        for index, token in enumerate(self.tokens):
            if token.kind != IDENT or token.text != name:
                continue
            around = self.tokens[max(index - 1, 0) : index] + self.tokens[index + 1 : index + 2]
            before = self.tokens[index - 1].text if index else ""
            if any(item.kind == STRING for item in around) or before in {"=", "{"}:
                raise NoFix(reason)
            if not any(low <= index < high for low, high in functions) or self._around(index) == "=":
                raise NoFix(reason)
            if before == "sizeof" or before == "(" and index > 1 and self.tokens[index - 2].text == "sizeof":
                raise NoFix(f"The size of {name} is used, so read the secret with getenv() at run time.")
