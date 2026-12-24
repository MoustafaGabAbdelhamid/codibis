"""Builds secure versions of Python code from the syntax tree.

Every builder rewrites the developer's own line. The new line has to do the same
as the old one for normal input. When that is not certain, the builder raises
``NoFix`` with the reason, and the developer gets the written advice instead.
Three fixes cannot keep everything as it was (new data format, no calculations,
other hash values); they carry a ``warning`` that is shown before they are used.
"""

from __future__ import annotations

import ast
import re
import shlex
from collections.abc import Callable

from ...fixkit import FixPlan, NoFix, unique_name
from ...flow import Hit
from ...models import TextEdit
from ...secrets_check import normalise
from ...source import SourceFile
from .html_context import ADDRESS, ADVICE, places
from .knowledge import program_name, shell_text_index
from .parser import quiet_parse
from .taint import FlowAnalyzer
from .values import Env, Part, Value

_SHELL_SYNTAX = set("|&;<>$`*?[]{}~#!()\n\\")
_SHELL_VARIABLE = re.compile(r"%\w+%")
# Commands of the shell itself, on Linux or on Windows. There is no program file to start.
_SHELL_BUILTINS = frozenset(
    """
    alias assoc bg break call cd chcp chdir cls color continue copy date del dir echo endlocal erase eval exec
    exit export fc fg for goto history if jobs let local md mkdir mklink move path pause popd printf prompt pushd
    rd read readonly rem ren rename return rmdir set setlocal shift source start time title trap type typeset
    ulimit umask unalias unset ver verify vol wait .
    """.split()
)
_VALUE_CLAUSES = {"WHERE", "AND", "OR", "VALUES", "SET", "HAVING", "ON", "LIMIT", "OFFSET", "BETWEEN", "WHEN", "THEN", "ELSE"}
_NAME_CLAUSES = {"SELECT", "FROM", "JOIN", "INTO", "UPDATE", "TABLE", "BY", "CREATE", "DROP", "ALTER", "INDEX", "PRAGMA"}
_WORDS_BEFORE_VALUE = {"LIKE", "ILIKE", "GLOB", "LIMIT", "OFFSET", "BETWEEN", "AND", "THEN", "ELSE", "WHEN", "REGEXP"}
_NUMBER_CLAUSES = {"LIMIT", "OFFSET"}
_DRIVERS = {
    "?": ("sqlite3", "aiosqlite", "pysqlite2", "pysqlite3", "apsw", "pyodbc", "duckdb", "mariadb", "libsql"),
    "%s": ("psycopg", "psycopg2", "aiopg", "pymysql", "MySQLdb", "mysql", "aiomysql", "flask_mysqldb", "flaskext", "django"),
    "other": ("asyncpg", "oracledb", "cx_Oracle"),
}
_REQUEST_GETTERS = {"get", "getlist", "get_argument"}

SIZE_LIMIT = 1000
SAFE_JOIN = '''def safe_join(base, name):
    """Join name to base and refuse any path that leaves base."""
    root = os.path.realpath(base)
    target = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath([root, target]) != root:
        raise ValueError("path leaves the base folder")
    return target
'''


_Meanings = dict[str, set[str]]


def _position(node: ast.AST) -> tuple[int, int]:
    return node.lineno, node.col_offset  # type: ignore[attr-defined]


def _end(node: ast.AST) -> tuple[int, int]:
    return node.end_lineno or 0, node.end_col_offset or 0  # type: ignore[attr-defined]


class PythonFixer:
    def __init__(self, flow: FlowAnalyzer, hits: list[Hit]) -> None:
        self.flow = flow
        self.source: SourceFile = flow.source
        self.tree = flow.tree
        self.secrets = [(str(h.extra["name"]), str(h.extra["secret"])) for h in hits if h.extra.get("secret")]
        self.hit: Hit | None = None
        self._parents: dict[int, ast.AST] | None = None
        self._names: dict[int, list[ast.Name]] = {}
        self._file_names: _Meanings | None = None
        self._scope_names: dict[int, _Meanings] = {}
        self._used_variables: set[str] | None = None
        self._assigned: dict[str, str] = {}  # environment variables handed out in this scan
        self._builders: dict[str, Callable[[Hit], FixPlan]] = {
            "parameterize_query": self.parameterize_query,
            "escape_output": self.escape_output,
            "argv_no_shell": self.argv_no_shell,
            "env_secret": self.env_secret,
            "safe_path": self.safe_path,
            "safe_loader": self.safe_loader,
            "literal_eval": self.literal_eval,
            "strong_hash": self.strong_hash,
            "set_argument": self.set_argument,
            "secure_random": self.secure_random,
            "check_range": self.check_range,
        }

    def build(self, strategy: str, hit: Hit) -> FixPlan:
        builder = self._builders.get(strategy)
        if builder is None:
            raise NoFix("This problem needs a change that only a developer can make.")
        self.hit = hit
        return builder(hit)

    # -- helpers -----------------------------------------------------------

    def text(self, node: ast.AST | None) -> str:
        """Source text of a node, checked to mean exactly the same as the node."""
        if node is None:
            raise NoFix("The value is built in a way that cannot be rewritten safely.")
        segment = self.source.segment(node)
        try:
            again = quiet_parse(f"({segment}\n)", "eval").body  # type: ignore[attr-defined]
        except (SyntaxError, ValueError):
            raise NoFix("The code cannot be read back exactly.") from None
        if ast.dump(again) != ast.dump(node).replace("ctx=Store()", "ctx=Load()"):
            raise NoFix("The code cannot be read back exactly.")
        return segment

    def replace(self, node: ast.AST, text: str) -> TextEdit:
        line, column, end_line, end_column = self.source.span(node)
        return TextEdit(line=line, column=column, end_line=end_line, end_column=end_column, replacement=text)

    @staticmethod
    def insert(line: int, column: int, text: str) -> TextEdit:
        return TextEdit(line=line, column=column, end_line=line, end_column=column, replacement=text)

    def parent(self, node: ast.AST) -> ast.AST | None:
        if self._parents is None:
            self._parents = {id(child): owner for owner in ast.walk(self.tree) for child in ast.iter_child_nodes(owner)}
        return self._parents.get(id(node))

    def _setup_position(self) -> tuple[int, bool, bool]:
        """Line where imports go, whether imports exist there, and whether code follows directly."""
        body = list(self.tree.body)
        docstring = None
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
            docstring = body.pop(0)
        last = None
        for number, stmt in enumerate(body):
            following = body[number + 1] if number + 1 < len(body) else None
            if not isinstance(stmt, (ast.Import, ast.ImportFrom)):
                break
            if following is not None and following.lineno == stmt.end_lineno:
                if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
                    raise NoFix("Put the import on a line of its own first, so that a second import can follow it.")
                break  # import os; x = ...: the new import has to stand before this line
            last = stmt
        if last is not None:
            return (last.end_lineno or last.lineno) + 1, True, False
        if docstring is not None:
            return (docstring.end_lineno or 1) + 1, False, False
        if body:
            decorators = getattr(body[0], "decorator_list", [])
            return min([body[0].lineno, *[d.lineno for d in decorators]]), False, True
        return 1, False, True

    def need_import(self, module: str, plan: FixPlan) -> str:
        """Make sure ``module`` can be used at the finding, and return the name to use for it."""
        assert self.hit is not None
        node = self.hit.node
        assert isinstance(node, ast.AST)
        for stmt in self.tree.body:
            if not isinstance(stmt, ast.Import):
                continue
            for alias in stmt.names:
                name = alias.asname or alias.name.split(".")[0]
                provides = alias.name if alias.asname else name
                in_time = self.hit.function is not None or _position(stmt) < _position(node)
                if provides == module and in_time and not self._taken(name, module):
                    return name
        name = next((n for n in (module, f"{module}_module") if not self._taken(n, module)), None)
        if name is None:
            raise NoFix(f"The names {module} and {module}_module already mean something else in this file.")
        self._add_setup(f"import {module}" + (f" as {name}" if name != module else ""), plan)
        return name

    def _taken(self, name: str, module: str = "") -> bool:
        """Does ``name`` mean something else than ``module``, for the file or around the finding?"""
        meanings = self._module_names().get(name, set()) | self._local_names().get(name, set())
        return bool(meanings - {module})

    def _add_setup(self, statement: str, plan: FixPlan) -> None:
        """Add an import line at the top of the file."""
        line, after_imports, code_follows = self._setup_position()
        text = statement + "\n"
        if not after_imports:
            text = text + "\n\n" if code_follows else "\n" + text
        if line > len(self.source.lines):
            text = "\n" + text
        edit = self.insert(line, 0, text)
        if edit not in plan.setup:
            plan.setup.append(edit)

    def _module_names(self) -> _Meanings:
        """What every name at the top of the file means: the name of a module, or "" for anything else."""
        if self._file_names is None:
            self._file_names = {}
            queue: list[ast.AST] = [self.tree]
            while queue:
                node = queue.pop()
                self._bind(node, self._file_names)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    continue  # names inside are not visible at the top
                queue.extend(ast.iter_child_nodes(node))
            for node in ast.walk(self.tree):
                if isinstance(node, ast.Global):
                    for name in node.names:
                        self._file_names.setdefault(name, set()).add("")
        return self._file_names

    def _local_names(self) -> _Meanings:
        """The same for the function around the finding, or for the class body it stands in."""
        assert self.hit is not None
        node: ast.AST | None = self.hit.node  # type: ignore[assignment]
        outer: ast.AST | None = None
        while node is not None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                outer = node
            elif isinstance(node, ast.ClassDef) and outer is None:
                outer = node
            node = self.parent(node)
        if outer is None:
            return {}
        if id(outer) not in self._scope_names:
            found = self._scope_names[id(outer)] = {}
            for child in ast.walk(outer):
                if child is not outer:
                    self._bind(child, found)
        return self._scope_names[id(outer)]

    @staticmethod
    def _bind(node: ast.AST, found: _Meanings) -> None:
        """Add the names to which this node gives a meaning."""
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                found.setdefault(alias.asname or root, set()).add(alias.name if alias.asname else root)
            return
        names: list[str | None] = []
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            names = [node.id]
        elif isinstance(node, ast.arg):
            names = [node.arg]
        elif isinstance(node, ast.ImportFrom):
            names = [alias.asname or alias.name for alias in node.names]
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            names = [node.name]
        elif isinstance(node, ast.MatchMapping):
            names = [node.rest]
        for name in names:
            if name:
                found.setdefault(name, set()).add("")

    def _names_of(self, hit: Hit) -> list[ast.Name]:
        """All variable names in the function of a finding, collected once per function."""
        scope = self._scope(hit)
        if id(scope) not in self._names:
            self._names[id(scope)] = [node for node in ast.walk(scope) if isinstance(node, ast.Name)]
        return self._names[id(scope)]

    def need_safe_join(self, plan: FixPlan) -> str:
        """Add the helper that refuses paths outside the base folder. Returns its name."""
        for stmt in self.tree.body:  # our own helper from an earlier fix, or the one of Werkzeug
            if isinstance(stmt, ast.FunctionDef) and stmt.name.startswith("safe_join") and self._is_our_helper(stmt):
                if self.hit is not None and (self.hit.function is not None or stmt.lineno < self.hit.node.lineno):  # type: ignore[attr-defined]
                    return stmt.name
        name = next((n for n in ("safe_join", "safe_join_path") if not self._taken(n)), None)
        if name is None:
            raise NoFix("The name safe_join already means something else in this file.")
        module = self.need_import("os", plan)
        helper = SAFE_JOIN.replace("safe_join", name).replace("os.path", f"{module}.path")
        line, after_imports, code_follows = self._setup_position()
        rest = self.source.lines[line - 1 :]
        blank = next((index for index, text in enumerate(rest) if text.strip()), 2)
        start = "" if code_follows and not plan.setup else "\n\n"
        if line > len(self.source.lines) and not plan.setup:
            start = "\n" + start
        plan.setup.append(self.insert(line, 0, start + helper + "\n" * max(0, 2 - blank)))
        return name

    @staticmethod
    def _is_our_helper(function: ast.FunctionDef) -> bool:
        ours = ast.parse(SAFE_JOIN).body[0]
        assert isinstance(ours, ast.FunctionDef)
        pattern = re.compile(r"\w+\.path\.")
        shape = [pattern.sub("os.path.", ast.unparse(stmt)) for stmt in function.body]
        return shape == [ast.unparse(stmt) for stmt in ours.body]

    @staticmethod
    def literal(text: str, quote: str = '"') -> str:
        """A readable Python literal. Text with line breaks becomes a triple-quoted string."""
        if "\n" in text and '"""' not in text and "\\" not in text and not text.endswith('"'):
            return f'"""{text}"""'
        other = "'" if quote == '"' else '"'
        if quote in text and other not in text:
            quote = other
        body = text.replace("\\", "\\\\").replace(quote, "\\" + quote)
        body = body.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
        return f"{quote}{body}{quote}"

    def quote_of(self, node: ast.AST | None) -> str:
        for child in ast.walk(node) if node is not None else ():
            if isinstance(child, (ast.Constant, ast.JoinedStr)) and not isinstance(getattr(child, "value", ""), (int, float)):
                match = re.match(r"[rRbBuUfF]*('|\")", self.source.segment(child))
                if match:
                    return match.group(1)
        return '"'

    def template(self, pieces: list[tuple[str, str]], quote: str) -> str:
        """Join ``("text", ...)`` and ``("expr", ...)`` pieces into one literal, f-string or name."""
        pieces = [piece for piece in pieces if piece != ("text", "")]
        if len(pieces) == 1 and pieces[0][0] == "expr":
            return pieces[0][1]
        if all(kind == "text" for kind, _ in pieces):
            return self.literal("".join(text for _, text in pieces), quote)
        expressions = "".join(text for kind, text in pieces if kind == "expr")
        if "\\" in expressions or "\n" in expressions or ('"' in expressions and "'" in expressions):
            return " + ".join(
                self.literal(text, quote) if kind == "text" else f"str({text})" for kind, text in pieces
            )
        if '"' in expressions:
            quote = "'"
        elif "'" in expressions:
            quote = '"'
        body = ""
        for kind, text in pieces:
            body += "{" + text + "}" if kind == "expr" else text.replace("{", "{{").replace("}", "}}")
        if "\n" in body and '"""' not in body and "\\" not in body:
            return f'f"""{body}"""'
        escaped = ""
        for kind, text in pieces:
            if kind == "expr":
                escaped += "{" + text + "}"
            else:
                text = text.replace("\\", "\\\\").replace(quote, "\\" + quote).replace("\n", "\\n").replace("\t", "\\t")
                escaped += text.replace("{", "{{").replace("}", "}}")
        return f"f{quote}{escaped}{quote}"

    # -- where a value was built -------------------------------------------

    def _assignment(self, hit: Hit) -> ast.expr | None:
        """The expression assigned to the sink's variable, if it can be edited in place."""
        origin = hit.value.origin
        if origin is None or not isinstance(hit.arg, ast.Name) or origin is hit.arg:
            return None
        statement = self.parent(origin)
        if not isinstance(statement, (ast.Assign, ast.AnnAssign)) or statement.value is not origin:
            return None
        return origin

    def _scope(self, hit: Hit) -> ast.AST:
        return hit.function or self.tree

    def _single_use(self, hit: Hit) -> bool:
        name = hit.arg.id if isinstance(hit.arg, ast.Name) else ""
        names = [node for node in self._names_of(hit) if node.id == name]
        loads = sum(isinstance(node.ctx, ast.Load) for node in names)
        stores = sum(isinstance(node.ctx, ast.Store) for node in names)
        return loads == 1 and stores == 1

    def _still_valid(self, hit: Hit, nodes: list[ast.expr]) -> None:
        """Values built earlier are read again at the call, so they must be the same there."""
        inside = {id(node) for node in ast.walk(hit.arg)} if isinstance(hit.arg, ast.AST) else set()
        moved = [node for node in nodes if id(node) not in inside]
        if not moved:
            return
        start = min(_position(node) for node in moved)
        end = _position(hit.node)  # type: ignore[arg-type]
        names = {n.id for node in moved for n in ast.walk(node) if isinstance(n, ast.Name)}
        for node in self._names_of(hit):
            if not isinstance(node.ctx, ast.Load) and node.id in names and start < _position(node) < end:
                raise NoFix(f"The variable {node.id} changes between the two lines.")
        between = [
            node
            for node in ast.walk(self._scope(hit))
            if isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)) and start < _position(node) < end
        ]
        for node in moved:
            if not self._reads_the_same(node, between):
                raise NoFix(
                    f"{self.source.segment(node)} would be read a second time, and it may be different by then. "
                    "Store it in a variable first."
                )

    def _changes(self, hit: Hit, node: ast.expr) -> bool:
        """Does ``sql`` get a new value between this place and the call, as in ``sql += ...``?"""
        name = node.id if isinstance(node, ast.Name) else None
        start, end = _position(node), _position(hit.node)  # type: ignore[arg-type]
        return name is not None and any(
            other.id == name and not isinstance(other.ctx, ast.Load) and start <= _position(other) < end
            for other in self._names_of(hit)
        )

    def _reads_the_same(self, node: ast.expr, between: list[ast.expr]) -> bool:
        """Can this expression be read again later without a surprise?"""
        if isinstance(node, (ast.Constant, ast.Name)):
            return True
        root: ast.expr = node
        while isinstance(root, (ast.Attribute, ast.Subscript)):
            if isinstance(root, ast.Subscript) and not isinstance(root.slice, (ast.Constant, ast.Name)):
                return False
            root = root.value
        if isinstance(root, ast.Call):
            called = root.func
            if isinstance(called, ast.Name) and called.id in {"str", "int", "float"} and len(root.args) == 1:
                return root is node and self._reads_the_same(root.args[0], between)
            getter = isinstance(called, ast.Attribute) and called.attr in _REQUEST_GETTERS
            simple = all(isinstance(a, ast.Constant) for a in [*root.args, *[k.value for k in root.keywords]])
            return bool(getter and simple and self._is_request(called.value))
        if self._is_request(root):
            return True
        if not isinstance(root, ast.Name):
            return False
        for other in between:  # was the object changed, or handed to a function that may change it?
            if isinstance(other, (ast.Attribute, ast.Subscript)) and not isinstance(other.ctx, ast.Load):
                return False
            if isinstance(other, ast.Call) and any(isinstance(n, ast.Name) and n.id == root.id for n in ast.walk(other)):
                inner = {id(n) for n in ast.walk(other)}
                if id(node) not in inner:
                    return False
        return True

    def _is_request(self, node: ast.expr) -> bool:
        while isinstance(node, (ast.Attribute, ast.Subscript)):
            node = node.value
        return isinstance(node, ast.Name) and node.id in self.flow.rules.sources.python.request_objects

    @staticmethod
    def _parts(hit: Hit) -> tuple[Part, ...]:
        parts = hit.value.parts
        if not parts:
            raise NoFix("The value is put together in several places, so it cannot be rewritten safely.")
        if any(part.text is None and (part.node is None or not part.plain) for part in parts):
            raise NoFix("The value uses special formatting, so it cannot be rewritten safely.")
        return parts

    # -- strategies --------------------------------------------------------

    def parameterize_query(self, hit: Hit) -> FixPlan:
        call = hit.node
        assert isinstance(call, ast.Call)
        if len(call.args) != 1 or call.keywords:
            raise NoFix("The call already has parameters. Move the remaining value into them.")
        if self.flow.imports.uses("sqlalchemy", "flask_sqlalchemy"):
            raise NoFix("With SQLAlchemy use text('... :name') and pass {'name': value}.")
        mark = self._placeholder(call)
        pieces, params, nodes = self._sql(self._parts(hit), mark, hit)
        if not params:
            raise NoFix("No value could be moved out of the SQL text.")
        plan = FixPlan()
        origin = self._assignment(hit)
        quote = self.quote_of(origin or hit.arg)
        sql = self.template(pieces, quote)
        values = f"({params[0]},)" if len(params) == 1 else f"({', '.join(params)})"
        self._still_valid(hit, nodes)
        if origin is not None and self._single_use(hit):
            line, column = self.source.span(hit.arg)[2:]
            plan.main = [self.replace(origin, sql), self.insert(line, column, f", {values}")]
        else:
            plan.main = [self.replace(hit.arg, f"{sql}, {values}")]
        return plan

    def _placeholder(self, call: ast.Call) -> str:
        """``?`` or ``%s``: a wrong guess would break the query, so the import has to prove it."""
        if isinstance(call.func, ast.Attribute) and call.func.attr == "raw":
            return "%s"
        found = [mark for mark, modules in _DRIVERS.items() if self.flow.imports.uses(*modules)]
        if not found:
            raise NoFix(
                "This file does not import the database driver, so the placeholder is not known: "
                "sqlite3 uses ?, the MySQL and PostgreSQL drivers use %s."
            )
        if len(found) > 1:
            raise NoFix("This file uses several database drivers, and each has its own placeholder: ? for sqlite3, %s for MySQL and PostgreSQL.")
        if found[0] == "other":
            raise NoFix("This driver numbers its placeholders: $1 with asyncpg, :1 with Oracle. Move the value into a parameter by hand.")
        return found[0]

    def _sql(self, parts: tuple[Part, ...], mark: str, hit: Hit) -> tuple[list[tuple[str, str]], list[str], list[ast.expr]]:
        """Replace every value in the SQL text by a placeholder."""
        pieces: list[tuple[str, str]] = []
        params: list[str] = []
        nodes: list[ast.expr] = []
        quote = ""
        inside: list[tuple[str, str]] = []
        plain = ""  # SQL seen so far, for deciding what a position means
        after_value = False

        def add(text: str) -> None:
            nonlocal plain
            plain += text
            shown = text.replace("%", "%%") if mark == "%s" else text
            if pieces and pieces[-1][0] == "text":
                pieces[-1] = ("text", pieces[-1][1] + shown)
            else:
                pieces.append(("text", shown))

        def add_mark() -> None:
            nonlocal plain
            plain += "?"
            if pieces and pieces[-1][0] == "text":
                pieces[-1] = ("text", pieces[-1][1] + mark)
            else:
                pieces.append(("text", mark))

        for part in parts:
            named = isinstance(part.node, (ast.Name, ast.Attribute)) and not quote and not self._changes(hit, part.node)
            if part.text is None or named:
                assert part.node is not None
                if part.text is not None:  # a named constant such as TABLE stays as it is
                    plain += part.text
                    pieces.append(("expr", self.text(part.node)))
                    continue
                value = self._unwrapped(part.node, {"str"})
                nodes.append(part.node)
                if quote:
                    inside.append(("expr", self.text(value)))
                    continue
                if after_value:
                    raise NoFix("Two values touch each other in the SQL text.")
                self._require_value_position(plain)
                number = bool(part.taints) and all(taint.numeric for taint in part.taints)
                if self._clause(plain) in _NUMBER_CLAUSES and not number:
                    params.append(f"int({self.text(value)})")
                else:
                    self._require_column(plain, number)
                    params.append(self.text(value))
                add_mark()
                after_value = True
                continue
            text, index = part.text, 0
            while index < len(text):
                char = text[index]
                if after_value and (char.isalnum() or char == "_"):
                    raise NoFix("A value is only a part of a word in the SQL text.")
                after_value = False
                if quote:
                    if char == quote and text[index + 1 : index + 2] == quote:
                        inside.append(("text", char))
                        index += 1
                    elif char == quote:
                        if any(kind == "expr" for kind, _ in inside):
                            params.append(self.template(self._joined(inside), '"'))
                            add_mark()
                        else:
                            add(quote + "".join(t for _, t in inside).replace(quote, quote * 2) + quote)
                        quote, inside = "", []
                    else:
                        inside.append(("text", char))
                elif char in "'\"":
                    quote, inside = char, []
                else:
                    add(char)
                index += 1
        if quote:
            raise NoFix("The quotes in the SQL text do not match.")
        return pieces, params, nodes

    @staticmethod
    def _joined(pieces: list[tuple[str, str]]) -> list[tuple[str, str]]:
        result: list[tuple[str, str]] = []
        for kind, text in pieces:
            if kind == "text" and result and result[-1][0] == "text":
                result[-1] = ("text", result[-1][1] + text)
            else:
                result.append((kind, text))
        return result

    @staticmethod
    def _without_text(sql: str) -> str:
        return re.sub(r"'(?:[^']|'')*'", "''", sql)

    @classmethod
    def _clause(cls, sql: str) -> str:
        words = [word.upper() for word in re.findall(r"[A-Za-z_]+", cls._without_text(sql))]
        return next((word for word in reversed(words) if word in _VALUE_CLAUSES | _NAME_CLAUSES), "")

    @classmethod
    def _open_word(cls, sql: str) -> str:
        """The word before the innermost open bracket: IN for ``id IN (1, ``."""
        text, depth = cls._without_text(sql), 0
        for index in range(len(text) - 1, -1, -1):
            if text[index] == ")":
                depth += 1
            elif text[index] == "(":
                if depth == 0:
                    before = re.search(r"([A-Za-z_]+)\s*$", text[:index])
                    return before.group(1).upper() if before else ""
                depth -= 1
        return ""

    @classmethod
    def _require_column(cls, sql: str, number: bool) -> None:
        """``count(*) > '5'`` is not the same as ``count(*) > 5``: only a typed column converts the text."""
        if not number and re.search(r"\)\s*(?:[=<>!]+|LIKE|BETWEEN)\s*$", cls._without_text(sql), re.IGNORECASE):
            raise NoFix("The value is compared with a calculated number. Convert it with int() first, then use a placeholder.")

    @classmethod
    def _require_value_position(cls, sql: str) -> None:
        """Placeholders work for values only, not for table or column names."""
        words = [word.upper() for word in re.findall(r"[A-Za-z_]+", cls._without_text(sql))]
        clause = cls._clause(sql)
        last = sql.rstrip()[-1:]
        if cls._open_word(sql) == "IN":
            raise NoFix("A list for IN (...) needs one placeholder per element.")
        in_value = clause in _VALUE_CLAUSES and (last in "=<>(,+-*/|" and last or words and words[-1] in _WORDS_BEFORE_VALUE)
        if not in_value:
            raise NoFix(
                "The value is used as a table name, column name or keyword. Placeholders work only for values, "
                "so check it against a fixed list of allowed names."
            )

    def _unwrapped(self, node: ast.expr, functions: set[str]) -> ast.expr:
        """``str(uid)`` is only there for the string building; the driver takes ``uid``."""
        if isinstance(node, ast.Call) and len(node.args) == 1 and not node.keywords:
            if self.flow.name_of(node.func, Env()) in functions and not isinstance(node.args[0], ast.Starred):
                return node.args[0]
        return node

    def escape_output(self, hit: Hit) -> FixPlan:
        if hit.sink is not None and hit.sink.cwe == "CWE-1336":
            return self._constant_template(hit)
        plan = FixPlan()
        rule = hit.rule.id
        misplaced = self.flow.misplaced(hit.rule, hit.value)
        if misplaced is not None:
            raise NoFix(ADVICE[misplaced[1]])
        parts = []
        for part, place in zip(hit.value.parts, places(hit.value.parts)):
            dangerous = [taint for taint in part.taints if taint.live(rule)]
            if not dangerous:
                continue
            if place in ADVICE and (place != ADDRESS or any(taint.live(ADDRESS) for taint in dangerous)):
                raise NoFix(ADVICE[place])
            if part.node is None or all(part.node is not known.node for known in parts):
                parts.append(part)
        if not parts:
            raise NoFix("The page is put together in several places. Escape each value where it is added.")
        module = self.need_import("html", plan)
        for part in parts:
            if part.node is None:
                raise NoFix("The page is put together in another function. Escape the value there, where it is added.")
            if isinstance(part.node, ast.Call) and self.flow.name_of(part.node.func, Env()).endswith("json.dumps"):
                raise NoFix("This is JSON, not HTML. Return it with jsonify(), so that no browser reads it as a page.")
            text = self.text(part.node)
            certain = all(taint.is_text for taint in part.taints)
            wrapped = text if certain else f"str({text})"
            plan.main.append(self.replace(part.node, f"{module}.escape({wrapped})"))
        return plan

    def _constant_template(self, hit: Hit) -> FixPlan:
        """Keep the template fixed and hand the value over as a variable."""
        call = hit.node
        assert isinstance(call, ast.Call) and hit.arg is not None
        used = {keyword.arg: ast.dump(keyword.value) for keyword in call.keywords if keyword.arg}
        text, added = "", []
        nodes: list[ast.expr] = []
        for part in self._parts(hit):
            if part.text is not None:
                text += part.text
                continue
            if part.node is None:
                raise NoFix("The template is put together in another function. Keep it constant there.")
            nodes.append(part.node)
            value = self.text(part.node)
            name = value if value.isidentifier() else "content"
            suffix = 2
            base = name
            while name in used and used[name] != ast.dump(part.node):
                name, suffix = f"{base}{suffix}", suffix + 1
            if name not in used:
                used[name] = ast.dump(part.node)
                added.append(f"{name}={value}")
            text += "{{ " + name + " }}"
        plan = FixPlan()
        origin = self._assignment(hit)
        self._still_valid(hit, nodes)
        literal = self.literal(text, self.quote_of(origin or hit.arg))
        extra = "".join(f", {item}" for item in added)
        if origin is not None and self._single_use(hit):
            line, column = self.source.span(hit.arg)[2:]
            plan.main = [self.replace(origin, literal), self.insert(line, column, extra)]
        else:
            plan.main = [self.replace(hit.arg, literal + extra)]
        plan.note = "The template is now constant, so the value can no longer add template code. Flask escapes it."
        return plan

    def argv_no_shell(self, hit: Hit) -> FixPlan:
        call = hit.node
        assert isinstance(call, ast.Call) and hit.arg is not None
        name = self.flow.name_of(call.func, Env())
        parts = self._parts(hit)
        command = ""
        nodes: list[tuple[ast.expr, bool]] = []  # the value, and whether it is certainly text
        for part in parts:
            if part.text is not None:
                if _SHELL_SYNTAX & set(part.text):
                    raise NoFix("The command uses shell features such as pipes or wildcards, so it cannot run without a shell.")
                command += part.text
            else:
                command += f"\0{len(nodes)}\0"
                node = self._unwrapped(part.node, {"shlex.quote", "pipes.quote"})
                quoted = node is not part.node  # quote() accepts only text
                nodes.append((node, quoted or bool(part.taints) and all(taint.is_text for taint in part.taints)))
        if _SHELL_VARIABLE.search(command):
            raise NoFix("The command uses a variable of the shell, so it cannot run without one.")
        try:
            words = shlex.split(command)
        except ValueError:
            raise NoFix("The quotes in the command do not match.") from None
        self._require_program(words)
        elements = []
        for word in words:
            pieces = []
            for index, piece in enumerate(word.split("\0")):
                if index % 2:
                    node, is_text = nodes[int(piece)]
                    text = self.text(node)
                    alone = word == f"\0{piece}\0"
                    pieces.append(("expr", text if is_text or not alone else f"str({text})"))
                else:
                    pieces.append(("text", piece))
            elements.append(self.template(pieces, '"'))
        argv = "[" + ", ".join(elements) + "]"

        plan = FixPlan(note=hit.rule.autofix.note)
        self._still_valid(hit, [node for node, _ in nodes])
        origin = self._assignment(hit)
        in_place = origin is not None and self._single_use(hit)
        first = self.text(hit.arg) if in_place else argv
        if in_place:
            plan.main.append(self.replace(origin, argv))
        target: ast.AST = call
        if name.startswith("subprocess.") and not name.endswith("output") or name.endswith(".check_output"):
            others = [self.text(argument) for argument in call.args[1:]]
            others += [
                f"{keyword.arg}={self.text(keyword.value)}" if keyword.arg else f"**{self.text(keyword.value)}"
                for keyword in call.keywords
                if keyword.arg not in {"shell", "args", "executable"}  # executable= names the shell here
            ]
            new = f"{self.text(call.func)}({', '.join([first, *others])})"
        else:
            if name.endswith("output"):
                raise NoFix(
                    "getoutput() mixes normal output and errors and cuts the last line break. Decide what you need, "
                    "then use subprocess.run([...], capture_output=True, text=True)."
                )
            module = self.need_import("subprocess", plan)
            parent = self.parent(call)
            if name == "os.popen":
                outer = self.parent(parent) if parent is not None else None
                if not (isinstance(parent, ast.Attribute) and parent.attr == "read" and isinstance(outer, ast.Call)):
                    raise NoFix("Replace os.popen() with subprocess.run([...], capture_output=True, text=True).")
                target = outer
                new = f"{module}.run({first}, stdout={module}.PIPE, text=True).stdout"
            elif isinstance(parent, ast.Expr):
                new = f"{module}.run({first})"
            else:
                new = f"{module}.run({first}).returncode"
        plan.main.append(self.replace(target, new))
        return plan

    @staticmethod
    def _require_program(words: list[str]) -> None:
        """Without a shell the first word has to be a program, and nothing may start a shell again."""
        if not words or "\0" in words[0]:
            raise NoFix("The value chooses which program runs. Pick the program from a fixed list instead.")
        if "=" in words[0]:
            raise NoFix("The command sets an environment variable first. Pass it with env= and give the program as a list.")
        program = program_name(words[0])
        if program in _SHELL_BUILTINS:
            raise NoFix(f"{program} is a command of the shell, not a program. Use the Python function for it instead.")
        start = shell_text_index([None if "\0" in word else word for word in words])
        if start is not None and any("\0" in word for word in words[start:]):
            raise NoFix(f"{program} hands its text to a shell again, so a list does not help. Quote the value with shlex.quote().")

    def safe_path(self, hit: Hit) -> FixPlan:
        rule = hit.rule.id
        value = hit.value
        parts = self._parts(hit)
        dangerous = [index for index, part in enumerate(parts) if any(t.live(rule) for t in part.taints)]
        if not dangerous or dangerous[0] == 0:
            raise NoFix("The whole path comes from the input, so no base folder is known. Choose one and check against it.")
        head, tail = parts[: dangerous[0]], parts[dangerous[0] :]
        joined = self._is_join(value)
        if joined:
            base = self._path_of(head)
            name = self._path_of(tail)
        else:
            base, name = self._split_folder(head, tail)
        if hit.sink_name.removesuffix("()").rsplit(".", 1)[-1] == "send_file":
            return self._send_from_directory(hit, base, name, [p.node for p in parts if p.node is not None])
        plan = FixPlan(note=hit.rule.autofix.note)
        new = f"{self.need_safe_join(plan)}({base}, {name})"
        origin = value.origin
        editable = origin is not None and self._is_expression_here(origin)
        target = origin if editable else hit.arg
        assert target is not None
        if isinstance(target, ast.BinOp) and isinstance(target.op, ast.Div):
            new = f"{self._path_class()}({new})"
        elif hit.sink is not None and hit.sink.on_receiver:
            new = f"{self._path_class()}({new})"
        plan.main.append(self.replace(target, new))
        return plan

    def _send_from_directory(self, hit: Hit, base: str, name: str, nodes: list[ast.expr]) -> FixPlan:
        """Flask looks for relative folders next to the application, so its own function is the right one."""
        call = hit.node
        assert isinstance(call, ast.Call) and hit.arg is not None
        if hit.arg not in call.args:
            raise NoFix("Use send_from_directory() from Flask. It refuses paths that leave the folder.")
        self._still_valid(hit, nodes)
        plan = FixPlan(note="send_from_directory() answers 404 when the path would leave the folder.")
        if isinstance(call.func, ast.Attribute):
            function = f"{self.text(call.func.value)}.send_from_directory"
        else:
            function = "send_from_directory"
            if self.flow.imports.names.get(function) != "flask.send_from_directory":
                if self._taken(function):
                    raise NoFix("Use send_from_directory() from Flask. It refuses paths that leave the folder.")
                self._add_setup(f"from flask import {function}", plan)
        plan.main = [self.replace(call.func, function), self.replace(hit.arg, f"{base}, {name}")]
        return plan

    def _is_expression_here(self, origin: ast.expr) -> bool:
        return self.parent(origin) is not None

    def _path_class(self) -> str:
        for name, full in self.flow.imports.names.items():
            if full == "pathlib.Path":
                return name
            if full == "pathlib":
                return f"{name}.Path"
        raise NoFix("Build the path with pathlib and check it with is_relative_to().")

    def _is_join(self, value: Value) -> bool:
        origin = value.origin
        if isinstance(origin, ast.BinOp):
            return isinstance(origin.op, ast.Div)
        if isinstance(origin, ast.Call):
            return self.flow.name_of(origin.func, Env()).rsplit(".", 1)[-1] in {"join", "joinpath", "Path", "PurePath"}
        return False

    def _path_of(self, parts: tuple[Part, ...]) -> str:
        texts = [self.text(part.node) if part.node is not None else self.literal(part.text or "") for part in parts]
        if len(texts) == 1:
            return texts[0]
        return f"os.path.join({', '.join(texts)})"

    def _split_folder(self, head: tuple[Part, ...], tail: tuple[Part, ...]) -> tuple[str, str]:
        """Split ``"uploads/user_" + name`` into the folder and the file name."""
        pieces: list[tuple[str, str]] = []
        for part in head:
            constant = part.text is not None and not isinstance(part.node, (ast.Name, ast.Attribute))
            pieces.append(("text", part.text or "") if constant else ("expr", self.text(part.node)))
        name: list[tuple[str, str]] = []
        if pieces[-1][0] == "text":
            text = pieces.pop()[1]
            cut = max(text.rfind("/"), text.rfind("\\"))
            if cut < 0 and pieces:
                raise NoFix("The base folder and the file name cannot be told apart.")
            folder, prefix = (text[:cut], text[cut + 1 :]) if cut >= 0 else (".", text)
            if cut == 0 and not pieces:
                folder = "/"
            pieces.append(("text", folder))
            name.append(("text", prefix))
        for part in tail:
            name.append(("text", part.text) if part.text is not None else ("expr", self.text(part.node)))
        return self.template(self._joined(pieces), '"'), self.template(self._joined(name), '"')

    def safe_loader(self, hit: Hit) -> FixPlan:
        call = hit.node
        assert isinstance(call, ast.Call) and hit.arg is not None
        plan = FixPlan()
        name = self.flow.name_of(call.func, Env())
        module, _, function = name.rpartition(".")
        argument = self.text(hit.arg)
        if module.rsplit(".", 1)[-1] == "yaml":
            safe = "safe_load_all" if function.endswith("_all") else "safe_load"
            owner = self.text(call.func.value) if isinstance(call.func, ast.Attribute) else self.need_import("yaml", plan)
            plan.main = [self.replace(call, f"{owner}.{safe}({argument})")]
            plan.note = "safe_load() builds only plain values such as text, numbers, lists and dictionaries."
            return plan
        if len(call.args) != 1 or call.keywords:
            raise NoFix("The call has extra arguments that JSON does not support.")
        json_module = self.need_import("json", plan)
        plan.main = [self.replace(call, f"{json_module}.{function}({argument})")]
        plan.warning = (
            f"The data has to be JSON from now on. Whoever writes it must use json.{function.replace('load', 'dump')}() too, "
            "and data saved before cannot be read any more."
        )
        return plan

    def literal_eval(self, hit: Hit) -> FixPlan:
        assert isinstance(hit.node, ast.Call) and hit.arg is not None
        if len(hit.node.args) + len(hit.node.keywords) != 1:
            raise NoFix("The call gives eval() its own names, so it calculates with them. Allow only the operations you need.")
        plan = FixPlan(warning=hit.rule.autofix.note)
        module = self.need_import("ast", plan)
        plan.main = [self.replace(hit.node, f"{module}.literal_eval({self.text(hit.arg)})")]
        return plan

    def strong_hash(self, hit: Hit) -> FixPlan:
        call = hit.node
        assert isinstance(call, ast.Call)
        plan = FixPlan(note=hit.rule.autofix.note)
        plan.warning = "The result is different and longer. MD5 or SHA-1 values that are already stored will not match any more."
        if self.flow.name_of(call.func, Env()).endswith(".new"):
            if not call.args:
                raise NoFix("The name of the hash function is not a plain text value.")
            plan.main = [self.replace(call.args[0], self.literal("sha256", self.quote_of(call.args[0])))]
        elif isinstance(call.func, ast.Attribute):
            plan.main = [self.replace(call.func, f"{self.text(call.func.value)}.sha256")]
        else:
            module = self.need_import("hashlib", plan)
            plan.main = [self.replace(call.func, f"{module}.sha256")]
        return plan

    def env_secret(self, hit: Hit) -> FixPlan:
        constant, form = hit.arg, hit.extra.get("form")
        assert isinstance(constant, ast.Constant)
        own_name = str(hit.extra.get("name") or "")
        if form in {"text", "wrapped"} or not self._variable(own_name):
            raise NoFix("Move this value to an environment variable or a secrets manager.")
        plan = FixPlan()
        if form == "fallback":
            call = hit.node
            assert isinstance(call, ast.Call)
            key = self.text(call.args[0])
            module = self.need_import("os", plan)
            plan.main = [self.replace(call, f"{module}.environ[{key}]")]
            plan.note = "Without the fallback, the program stops with a clear error when the variable is not set."
            return plan
        secret = str(hit.extra["secret"])
        others = {self._variable(name) for name, value in self.secrets if value != secret}
        others |= {name for name, value in self._assigned.items() if value != secret}
        name = unique_name(self._variable(own_name), self._surroundings(constant), self._variables_in_use(), others)
        self._assigned[name] = secret
        module = self.need_import("os", plan)
        new = f'{module}.environ["{name}"]'
        if isinstance(constant.value, bytes):
            new += ".encode()"
        plan.main = [self.replace(constant, new)]
        plan.note = f"Set the environment variable {name} before you start the program. {hit.rule.autofix.note}"
        return plan

    @staticmethod
    def _variable(name: str) -> str:
        return re.sub(r"[^A-Z0-9_]", "", normalise(name).upper())

    def _variables_in_use(self) -> set[str]:
        """Environment variables this file reads already."""
        if self._used_variables is None:
            self._used_variables = set()
            for node in ast.walk(self.tree):
                key: ast.AST | None = None
                if isinstance(node, ast.Subscript):
                    if self.flow.name_of(node.value, Env()).endswith("environ"):
                        key = node.slice
                elif isinstance(node, ast.Call) and node.args:
                    if self.flow.name_of(node.func, Env()).endswith(("environ.get", "getenv", "environ.setdefault")):
                        key = node.args[0]
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    self._used_variables.add(key.value)
        return self._used_variables

    def _surroundings(self, node: ast.AST) -> list[str]:
        """Names around a value, the nearest first.

        The first entry is the way through dictionaries, ``SETTINGS_MAIL`` for
        ``settings = {"mail": {"password": ...}}``, or "" when there is none.
        """
        keys: list[str] = []
        outside: list[str] = []
        in_dictionary = False
        child, current = node, self.parent(node)
        while current is not None:
            if isinstance(current, ast.Dict):
                key = next((k for k, v in zip(current.keys, current.values) if v is child), None)
                if in_dictionary and isinstance(key, ast.Constant):
                    keys.insert(0, self._variable(str(key.value)))
                in_dictionary = True
            elif isinstance(current, (ast.Assign, ast.AnnAssign)) and child is not node:
                target = current.targets[0] if isinstance(current, ast.Assign) else current.target
                label = target.id if isinstance(target, ast.Name) else target.attr if isinstance(target, ast.Attribute) else ""
                if label:
                    (keys if in_dictionary else outside).insert(0, self._variable(label))
            elif isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                outside.append(self._variable(current.name))
            child, current = current, self.parent(current)
        return ["_".join(key for key in keys if key), *outside]

    def set_argument(self, hit: Hit) -> FixPlan:
        assert isinstance(hit.node, ast.Call) and hit.sink is not None
        for test in hit.sink.when:
            if test.arg is not None and isinstance(test.equals, bool) and test.arg < len(hit.node.args):
                value = hit.node.args[test.arg]
                if isinstance(value, ast.Constant):
                    return FixPlan(main=[self.replace(value, str(not test.equals))])
            for keyword in hit.node.keywords:
                if keyword.arg == test.kw and isinstance(keyword.value, ast.Constant):
                    return FixPlan(main=[self.replace(keyword.value, str(not test.equals))])
        raise NoFix("The argument is not a plain True or False.")

    def check_range(self, hit: Hit) -> FixPlan:
        """Limit a size, or refuse a position outside the list."""
        assert isinstance(hit.node, ast.AST) and isinstance(hit.arg, ast.expr) and hit.sink is not None
        if hit.sink.syntax != "index":
            if self._taken("min"):
                raise NoFix("The name min already means something else in this file.")
            return FixPlan(
                main=[self.replace(hit.arg, f"min({self.text(hit.arg)}, {SIZE_LIMIT})")],
                warning=f"Numbers above {SIZE_LIMIT} are cut to {SIZE_LIMIT} from now on. Choose the limit that fits your program.",
            )
        assert isinstance(hit.node, ast.Subscript)
        if not hit.extra.get("list") or not isinstance(hit.arg, ast.Name) or not isinstance(hit.node.value, (ast.Name, ast.Attribute)):
            raise NoFix("Store the number in a variable and check it before this line: 0 <= number < len(items).")
        stmt: ast.AST | None = hit.node
        while stmt is not None and not isinstance(stmt, ast.stmt):
            if isinstance(stmt, (ast.IfExp, ast.BoolOp, ast.Lambda, ast.comprehension, ast.ListComp, ast.GeneratorExp, ast.DictComp, ast.SetComp)):
                raise NoFix("The number is used inside a larger expression. Check it before this line.")
            stmt = self.parent(stmt)
        if not isinstance(stmt, (ast.Return, ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Expr)):
            raise NoFix("Check the number before this line: 0 <= number < len(items).")
        line, column = self.source.span(stmt)[:2]
        indent = self.source.line(line)[:column]
        if indent.strip():
            raise NoFix("Put this statement on a line of its own first.")
        name, items = self.text(hit.arg), self.text(hit.node.value)
        check = f"{indent}if not 0 <= {name} < len({items}):\n{indent}    raise IndexError(\"{name} is out of range\")\n"
        return FixPlan(
            main=[self.insert(line, 0, check)],
            warning="A negative number is refused from now on. Before, it counted from the end of the list.",
        )

    def secure_random(self, hit: Hit) -> FixPlan:
        call = hit.node
        assert isinstance(call, ast.Call)
        seeded = any(
            isinstance(node, ast.Call) and self.flow.name_of(node.func, Env()) == "random.seed" for node in ast.walk(self.tree)
        )
        if seeded:
            raise NoFix("random.seed() makes the values repeatable. If this value must be secret, remove the seed and use the secrets module.")
        plan = FixPlan()
        function = self.flow.name_of(call.func, Env()).rsplit(".", 1)[-1]
        module = self.need_import("secrets", plan)
        new = f"{module}.choice" if function == "choice" else f"{module}.SystemRandom().{function}"
        plan.main = [self.replace(call.func, new)]
        return plan
