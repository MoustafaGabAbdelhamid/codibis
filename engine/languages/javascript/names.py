"""Facts about JavaScript, Node.js and the browser that do not belong into a rule file."""

from __future__ import annotations

import re

LOCAL = "local:"  # marks a function of the scanned file, so that its own md5() is not taken for a library
GLOBAL_OBJECTS = ("window.", "globalThis.", "self.", "global.")
# Parts of a request that hold many values. Sending one of them as a whole gives JSON, not HTML.
OBJECTS = frozenset(
    "query body params headers cookies signedCookies files queryStringParameters pathParameters searchParams".split()
)
ELEMENT_LOOKUPS = frozenset(["getElementById", "querySelector"])

# Babel and TypeScript write these functions into the file for { ...options }.
IMPORT_HELPERS = frozenset(
    "__importDefault __importStar __toESM _interopRequireDefault _interopRequireWildcard _interopDefault _interopNamespace".split()
)
MERGE_HELPERS = frozenset("_extends __assign _objectSpread _objectSpread2".split())
# The result is the same text, or still contains it.
THROUGH = frozenset(
    """String decodeURIComponent decodeURI unescape atob btoa JSON.parse JSON.stringify Object.assign Object.keys
    Object.values Object.entries Object.fromEntries Array.from Array.of structuredClone Promise.resolve Promise.all
    Buffer.from URL URLSearchParams url.parse querystring.parse querystring.unescape qs.parse util.format url.format path.extname path.dirname
    path.parse Array Object""".split()
)
WINDOWS_COMMAND = re.compile(r"\s*(where|cmd|tasklist|taskkill|wmic|powershell|netstat -\w*o\w*)(\.exe)?\s", re.IGNORECASE)
DECODERS = frozenset("decodeURIComponent decodeURI unescape querystring.unescape".split())
OBJECT_RESULTS = frozenset(
    "JSON.parse Object.assign Object.fromEntries URL URLSearchParams url.parse querystring.parse qs.parse path.parse".split()
)
PATH_CALLS = frozenset(["path.join", "path.resolve", "path.normalize", "path.posix.join", "path.win32.join"])
TEXT_METHODS = frozenset(
    """toString trim trimStart trimEnd toLowerCase toUpperCase slice substring substr split padStart padEnd repeat
    normalize at charAt valueOf get getAll reverse sort flat keys values entries shift pop splice json text
    toLocaleLowerCase toLocaleUpperCase""".split()
)
SAME_TEXT = frozenset("toString trim trimStart trimEnd toLowerCase toUpperCase normalize".split())
# Yes/no answers, numbers and other results that cannot carry an attack.
HARMLESS_METHODS = frozenset(
    """includes startsWith endsWith indexOf lastIndexOf test has hasOwnProperty isArray charCodeAt codePointAt
    localeCompare search every some findIndex getTime toFixed""".split()
)
# Reading files, the network or a database: what comes back is not what went in.
OUTSIDE_WORLD = re.compile(r"^(fs|http|https|axios|got|fetch|\$\.(ajax|get|post)|console|crypto|bcrypt|bcryptjs|jwt|jsonwebtoken)(\.|$)")
ITERATORS = frozenset("map forEach filter find flatMap some every findIndex sort findLast".split())
GROWERS = frozenset(["push", "unshift"])
PROMISES = frozenset(["then", "tap"])
# const run = promisify(exec) is still exec.
PROMISIFY = frozenset("util.promisify promisify pify promise.promisify promise.denodeify Promise.promisify Promise.denodeify bluebird.promisify q.denodeify Q.denodeify".split())
RESPONSE_CHAIN = frozenset("status type contentType set header cookie append attachment vary links location".split())
CONTENT_TYPE_CALLS = frozenset("type contentType set header setHeader writeHead".split())
PLAIN_CONTENT = re.compile(r"(?i)^(text/(plain|csv|css|javascript)|application/|image/|json$|\.?txt$|text$|csv$)")
ROUTE_METHODS = frozenset("get post put patch delete del all use options head".split())
ROUTER = re.compile(r"(?i)(app|router|routes?|server|api|express)(\(\))?$|\.route\(\)")
SERVERS = frozenset(["http.createServer", "https.createServer"])
STOPPERS = frozenset(["process.exit", "process.abort"])
ERROR_NAME = re.compile(r"(?i)^(_|e|ex|err|error|exception)$")
CALLBACK_NAME = re.compile(r"(?i)^(cb|callback|done|next|handler|on[A-Z]\w*)$")
CHECKER = re.compile(r"(?i)(valid|allowed|safe|permitted|whitelist|allowlist|verif|check|sanit|legal|trusted|islocal|isrelative|isinternal)")
CLEANER = re.compile(r"(?i)(escap|encod|sanit|clean|safe|purif|quote|strip|valid)")
HOST_PARTS = frozenset(["hostname", "host", "origin"])  # of a web address
QUERY_PARTS = frozenset(["query", "search", "searchParams", "hash"])
ASKED_ADDRESS = frozenset("req.url req.originalUrl req.path ctx.url ctx.originalUrl ctx.path event.path".split())
# Nuxt and Nitro make these functions of h3 available without an import.
H3_INPUT = frozenset("getQuery readBody readRawBody readFormData getRouterParam getRouterParams getHeader getRequestHeader".split())
HANDED_OVER = re.compile(r"(^|\.)(args|arguments|params)\[\d\]$|\.(req|request|res|response)$")  # var req = args[0]
BODY_READER = re.compile(r"(?i)(body|json|form|multipart|payload|querystring)")  # await readBody(req)
REQUEST_ADDRESS = frozenset(["parseurl", "parseurl.original"])  # url.parse(req.url)
NO_DOUBLE_SLASH = re.compile(r"\^?\(?(\\?/|\[[/\\]+\]){1,2}(\+|\{2,?\})?\)?")
ADDRESSES = frozenset(["URL", "url.parse"])  # what they give back is an address again
# "'" + name.replace(/'/g, "'\\''") + "'" is one word for a shell.
CLOSED_QUOTES = frozenset(["", "''", "'\\''", "'\"'\"'"])

_SAME_MODULE = {
    "fs-extra": "fs",
    "graceful-fs": "fs",
    "mz/fs": "fs.promises",
    "pathe": "path",
    "upath": "path",
    "fast-url-parser": "url",
}
# Fastify, Koa, h3 and Nuxt keep the request of Node.js inside their own object.
_NODE_REQUEST = re.compile(r"^(req\.raw|ctx\.req|(event|ctx)\.node\.req)\b")
_DEFAULT_EXPORT = re.compile(r"\.default(?=\.|$)")  # TypeScript writes fs_1.default.readFile
_PREFIXED_LOCATION = re.compile(r"^(document|top|parent)\.location\b")


def canonical(name: str) -> str:
    """``window.location.hash`` and ``document.location.hash`` are both ``location.hash``."""
    for prefix in GLOBAL_OBJECTS:
        if name.startswith(prefix):
            name = name[len(prefix) :]
            break
    name = _DEFAULT_EXPORT.sub("", name)
    return _NODE_REQUEST.sub("req", _PREFIXED_LOCATION.sub("location", name))


def module_name(text: str) -> str:
    """``node:fs/promises`` becomes ``fs.promises``."""
    text = _SAME_MODULE.get(text, text.removeprefix("node:"))
    return text if text.startswith((".", "@")) else text.replace("/", ".")
