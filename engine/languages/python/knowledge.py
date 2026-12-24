"""What the engine knows about common Python functions.

Dangerous functions and sanitizers live in the rule files. This table only says
how a value travels: which functions pass data through and which return
something harmless.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

# The result carries whatever the arguments carried.
PASS_THROUGH = frozenset(
    """
    str repr ascii bytes bytearray list tuple set frozenset dict sorted reversed iter next enumerate zip
    map filter format vars copy.copy copy.deepcopy typing.cast cast
    os.path.normpath os.path.abspath os.path.realpath os.path.expanduser os.path.expandvars
    os.path.dirname os.path.splitext os.path.split os.fspath os.fsdecode os.fsencode
    pathlib.Path pathlib.PurePath pathlib.PurePosixPath Path PurePath
    json.loads json.dumps base64.b64decode base64.b64encode base64.urlsafe_b64decode
    base64.urlsafe_b64encode base64.b32decode base64.b16decode base64.decodebytes
    binascii.unhexlify binascii.hexlify binascii.a2b_base64 bytes.fromhex
    urllib.parse.unquote urllib.parse.unquote_plus urllib.parse.urlparse urllib.parse.urlsplit
    urllib.parse.parse_qs urllib.parse.parse_qsl urllib.parse.urljoin unquote unquote_plus urlparse
    textwrap.dedent textwrap.indent textwrap.shorten io.BytesIO io.StringIO BytesIO StringIO
    shlex.split codecs.decode codecs.encode zlib.decompress gzip.decompress bz2.decompress
    ast.literal_eval literal_eval eval pickle.loads yaml.load yaml.safe_load html.unescape re.escape re.split re.findall
    max min abs sum round itertools.chain functools.partial string.Template sqlalchemy.text
    """.split()
)

# Saved by the program itself, so loading it again is harmless.
OWN_DATA = frozenset("pickle.dumps marshal.dumps dill.dumps cloudpickle.dumps _pickle.dumps cPickle.dumps".split())

# Turns a path into its real, absolute form. A containment check only means
# something after this.
NORMALIZERS = frozenset(["os.path.normpath", "os.path.abspath", "os.path.realpath"])
NORMALIZING_METHODS = frozenset(["resolve", "absolute"])
LISTING_METHODS = frozenset(["iterdir", "glob", "rglob"])
PATH_TYPES = frozenset(["pathlib.Path", "pathlib.PurePath", "pathlib.PurePosixPath", "Path", "PurePath"])

# Text that escapes everything joined to it: Markup("<b>{}</b>").format(name) is safe.
SELF_ESCAPING = frozenset(["markupsafe.Markup", "flask.Markup", "Markup"])

# The result is a number or a yes/no answer.
NUMBERS = frozenset(["int", "float", "complex", "round", "abs", "decimal.Decimal", "Decimal", "ord"])
HARMLESS = frozenset(
    """
    len bool isinstance issubclass callable hasattr id hash ord type range print super object
    any all divmod slice property staticmethod classmethod setattr delattr globals locals
    os.getpid os.getcwd os.cpu_count os.path.exists os.path.isfile os.path.isdir os.path.getsize
    os.path.getmtime os.path.isabs os.path.islink os.path.commonpath os.path.commonprefix os.stat
    os.listdir os.scandir os.walk os.access os.urandom os.path.relpath glob.glob glob.iglob
    os.makedirs os.mkdir os.chdir os.chmod
    sys.exit exit quit abort flask.abort jsonify flask.jsonify url_for flask.url_for redirect
    flask.redirect render_template flask.render_template send_from_directory
    flask.send_from_directory flash flask.flash django.shortcuts.render django.shortcuts.redirect
    django.http.JsonResponse JsonResponse fastapi.responses.JSONResponse JSONResponse
    render_to_string django.template.loader.render_to_string
    sqlalchemy.select sqlalchemy.insert sqlalchemy.update sqlalchemy.delete
    re.compile Exception ValueError TypeError KeyError RuntimeError PermissionError
    """.split()
)
# Objects that keep the name of their class, so that client.get(url) is known to be a web request.
OBJECTS = frozenset(
    [f"requests.{name}" for name in ("Session", "session", "sessions.Session")]
    + ["httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession"]
    + [f"lxml.etree.{name}" for name in ("XMLParser", "ETCompatXMLParser", "HTMLParser")]
    + ["tarfile.open", "tarfile.TarFile.open", "tarfile.TarFile", "zipfile.ZipFile", "libarchive.file_reader"]
)
# An lxml parser made without saying what to do with entities. Whether it is safe depends on the version.
DEFAULT_PARSER = "an lxml parser with default settings"
# Different ways to get the same kind of object.
SAME_OBJECT = {"tarfile.TarFile": "tarfile.open", "tarfile.TarFile.open": "tarfile.open"}
HARMLESS_MODULES = frozenset(
    "time datetime math uuid secrets random hashlib hmac tempfile logging platform statistics string "
    "calendar decimal fractions threading operator enum dataclasses typing abc".split()
)

# Methods that answer a question about the text instead of returning it.
HARMLESS_METHODS = frozenset(
    """
    isdigit isalnum isalpha isdecimal isnumeric isidentifier islower isupper isspace isprintable
    isascii istitle startswith endswith find rfind index rindex count exists is_file is_dir
    is_absolute is_relative_to match fullmatch search hexdigest digest fileno tell close commit
    rollback cursor
    """.split()
)

# Methods that put their argument into the object they are called on.
MUTATORS = frozenset("append extend add insert update appendleft extendleft setdefault write writelines".split())

# These end the current path of the program.
STOPPERS = frozenset(
    "sys.exit exit quit os._exit abort flask.abort os.abort werkzeug.exceptions.abort self.fail pytest.fail".split()
)

# Calls that raise an error when the text is not valid, so the text is safe afterwards.
VALIDATORS = frozenset(
    """
    int float ipaddress.ip_address ipaddress.ip_network ipaddress.IPv4Address ipaddress.IPv6Address
    uuid.UUID UUID decimal.Decimal datetime.date.fromisoformat datetime.datetime.fromisoformat
    """.split()
)

SHELLS = frozenset("sh bash dash zsh ksh csh ash cmd powershell pwsh".split())
_SHELL_FLAG = re.compile(r"-[a-z]*c|/[ck]|-(command|c)", re.IGNORECASE)
# These read their arguments with a shell again, ssh and rsh with the one on the other computer.
_SHELL_RUNNERS = frozenset("ssh rsh remsh plink watch parallel".split())
_COMMAND_OPTION = frozenset("su runuser script flock".split())
_WRAPPERS = frozenset("sudo doas env nohup nice time setsid stdbuf sshpass".split())


def program_name(word: object) -> str:
    """``/usr/bin/bash`` and ``bash.exe`` are both ``bash``."""
    if not isinstance(word, str):
        return ""
    return word.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")


def shell_text_index(words: Sequence[object]) -> int | None:
    """Where a shell starts to read an argument list: 2 for ["sh", "-c", text], 1 for ["ssh", ...].

    ``words`` holds text for constant arguments and None for the others.
    """
    names = [program_name(word) for word in words]
    for index, name in enumerate(names):
        direct = index == 0 or names[0] in _WRAPPERS
        if name in _SHELL_RUNNERS and direct:
            return index + 1
        if name in _COMMAND_OPTION and direct:
            options = [place for place, word in enumerate(words) if place > index and word in ("-c", "--command")]
            if options:
                return options[0] + 1
        if name in SHELLS:
            for place in range(index + 1, len(words)):
                word = words[place]
                if not isinstance(word, str) or not word.startswith(("-", "/")):
                    break  # sh script.sh value: the value stays one plain argument
                if _SHELL_FLAG.fullmatch(word):
                    return place + 1
    return None


# type= of a click option that click itself turns into a number or a date.
OPTION_NUMBERS = frozenset("int float bool INT FLOAT BOOL UUID IntRange FloatRange DateTime".split())
NUMERIC_TYPES = frozenset(["int", "float", "bool", "complex", "UUID", "uuid.UUID", "Decimal", "date", "datetime"])

BUILTINS = frozenset(dir(__builtins__)) if not isinstance(__builtins__, dict) else frozenset(__builtins__)
