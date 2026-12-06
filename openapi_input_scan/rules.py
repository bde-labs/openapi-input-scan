"""Checks 2 to 4: code-position characters, path templates and servers."""

import ipaddress
import re
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple

from .model import Finding
from .pointers import MISSING, Tokens, esc, fragment_tokens, lookup, render
from .structure import METHODS, Item

BAD = re.compile(r"\*/|/\*|\$\{|#\{|[\"'`\\]|[\x00-\x1f\x7f-\x9f" + chr(0x2028) + chr(0x2029) + chr(0xD800) + "-" + chr(0xDFFF) + "]")
RESPONSE_KEY = re.compile(r"[1-5][0-9][0-9]|[1-5]XX|default")
MEDIA_KEY = re.compile(r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+*-]+(\s*;.*)?")
TEMPLATE = re.compile(r"\{([^{}]*)\}")
URL_START = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)")
CODE_FIELDS = {
    "pathkey": ("path key", "GHSA-3fhm-p725-h3g3, GHSA-p2mm-64f6-gmpp"),
    "paramname": ("parameter name", "GHSA-58x9-vjvp-6mx8, GHSA-x9xr-53qx-9qcf, GHSA-q8v2-3j4h-xg2p"),
    "mediakey": ("media-type key", "GHSA-p32v-8v8j-j534"),
    "responsekey": ("response key", "GHSA-6xmv-cjr5-w3q8"),
    "propname": ("schema property name", "GHSA-gpcc-36pq-8qxr"),
    "opid": ("operationId", "OAS 3.1.1 §4.8.10"),
    "tagname": ("tag name", "OAS 3.1.1 §4.8.22"),
}
TEXT_FIELDS = {
    "summary": ("summary", "GHSA-h667-4jj2-cgv4"),
    "description": ("description", "GHSA-xwcw-j52r-34x4"),
    "paramdesc": ("parameter description", "GHSA-xwcw-j52r-34x4"),
}
PATH_SRC = "OAS 3.1.1 §3.5, §4.8.8"


def make(where: Tokens, rule: str, severity: str, message: str, source: str) -> Finding:
    return Finding(render(where), rule, severity, "%s [%s]" % (message, source))


def show(token: str) -> str:
    if len(token) == 1 and (ord(token) < 32 or ord(token) >= 127):
        return "U+%04X" % ord(token)
    return "<%s>" % token


def check_code_positions(items: Iterable[Item]) -> List[Finding]:
    found: List[Finding] = []
    for kind, value, where in items:
        if kind in CODE_FIELDS:
            label, source = CODE_FIELDS[kind]
            reasons: List[str] = []
            bad = list(dict.fromkeys(m.group(0) for m in BAD.finditer(value)))
            if bad:
                reasons.append("contains " + " ".join(show(token) for token in bad[:5]))
            if kind == "responsekey" and not RESPONSE_KEY.fullmatch(value):
                reasons.append("is not an HTTP status code, a range such as 4XX, or default")
            if kind == "mediakey" and not MEDIA_KEY.fullmatch(value):
                reasons.append("is not a type/subtype media type")
            if reasons:
                found.append(make(where, "code-position-chars", "error", "%s %s; a generator that copies it into code can be made to run attacker code" % (label, "; ".join(reasons)), source))
        elif kind in TEXT_FIELDS and isinstance(value, str):
            label, source = TEXT_FIELDS[kind]
            bad = list(dict.fromkeys(m.group(0) for m in BAD.finditer(value)))
            if bad:
                found.append(make(where, "code-position-chars", "warning", "%s contains %s; generators copy it into a comment or docstring" % (label, " ".join(show(token) for token in bad[:5])), source))
    return found


class Param(NamedTuple):
    name: str
    location: str
    obj: Dict[str, Any]
    use: Tokens   # where the list entry sits
    home: Tokens  # where the parameter object lives after following a `$ref`


def deref(doc: Any, obj: Any, at: Tokens) -> Optional[Tuple[Dict[str, Any], Tokens]]:
    """Follow internal `$ref` objects (at most 8 hops); None if the target is missing or outside the document."""
    for _ in range(9):
        if not isinstance(obj, dict):
            return None
        ref = obj.get("$ref")
        if not isinstance(ref, str):
            return obj, at
        target = fragment_tokens(ref) if ref.startswith("#") else None
        if target is None:
            return None
        obj, at = lookup(doc, target), target
        if obj is MISSING:
            return None
    return None


def params_of(doc: Any, owner: Dict[str, Any], at: Tokens) -> List[Param]:
    out: List[Param] = []
    entries = owner.get("parameters")
    if isinstance(entries, list):
        for index, entry in enumerate(entries):
            use = at + ("parameters", str(index))
            got = deref(doc, entry, use)
            if got is not None and isinstance(got[0].get("name"), str) and isinstance(got[0].get("in"), str):
                out.append(Param(got[0]["name"], got[0]["in"], got[0], use, got[1]))
    return out


def is_free_string(doc: Any, param: Param) -> bool:
    got = deref(doc, param.obj.get("schema"), param.home + ("schema",))
    if got is None:
        return False
    kind = got[0].get("type")
    is_string = kind == "string" or (isinstance(kind, list) and "string" in kind)
    return is_string and not any(key in got[0] for key in ("pattern", "enum", "const", "format"))


def check_paths(doc: Any) -> List[Finding]:
    found: List[Finding] = []
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return found
    first: Dict[str, str] = {}
    seen_use: Set[Tokens] = set()
    seen_free: Set[Tokens] = set()
    for key, item in paths.items():
        if key.startswith("x-"):
            continue
        at: Tokens = ("paths", key)
        names = TEMPLATE.findall(key)
        if not key.startswith("/"):
            found.append(make(at, "path-template", "error", "path key does not start with /", PATH_SRC))
        shape = TEMPLATE.sub("{}", key)
        if shape in first and first[shape] != key:
            found.append(make(at, "path-template", "error", "path differs from %s only in template names" % esc(first[shape]), PATH_SRC))
        first.setdefault(shape, key)
        if not isinstance(item, dict):
            continue
        if "$ref" in item and not any(isinstance(item.get(method), dict) for method in METHODS):
            continue
        shared = params_of(doc, item, at)
        operations = [(method, item[method]) for method in METHODS if isinstance(item.get(method), dict)]
        scopes: List[Tuple[Tokens, List[Param]]] = []
        if operations:
            for method, operation in operations:
                mine = {(p.name, p.location): p for p in shared}
                mine.update({(p.name, p.location): p for p in params_of(doc, operation, at + (method,))})
                scopes.append((at + (method,), list(mine.values())))
        else:
            scopes.append((at, shared))
        every: List[Param] = list(shared)
        for where, params in scopes:
            every.extend(p for p in params if p not in every)
            declared = {p.name for p in params if p.location == "path"}
            for name in names:
                if name not in declared:
                    found.append(make(where, "path-template", "error", "template {%s} has no in: path parameter at the path or operation level" % esc(name), PATH_SRC))
        for param in every:
            if param.location != "path":
                continue
            if param.use not in seen_use:
                seen_use.add(param.use)
                if param.name not in names:
                    found.append(make(param.use, "path-template", "error", "in: path parameter %s is not in the path template" % esc(param.name), PATH_SRC))
                if param.obj.get("required") is not True:
                    found.append(make(param.use, "path-template", "error", "in: path parameter %s is not required: true" % esc(param.name), PATH_SRC))
            if param.home not in seen_free and is_free_string(doc, param):
                seen_free.add(param.home)
                found.append(make(param.home, "free-path-param", "warning", "path parameter %s is a free string (no pattern, enum, const or format); a caller can send .. or %%2E%%2E" % esc(param.name), "CVE-2026-32871, GHSA-99xm-8q53-5c8p"))
    return found


def host_of(authority: str) -> str:
    hostport = authority.rsplit("@", 1)[-1]
    if hostport.startswith("["):
        return hostport[1:].split("]", 1)[0].lower()
    return re.sub(r":[0-9]*$", "", hostport).lower()


def check_server(server: Dict[str, Any], at: Tokens) -> List[Finding]:
    found: List[Finding] = []
    url = server.get("url")
    if not isinstance(url, str):
        return found
    variables = server.get("variables") if isinstance(server.get("variables"), dict) else {}

    def fill(match: "re.Match[str]") -> str:
        var = variables.get(match.group(1))
        default = var.get("default") if isinstance(var, dict) else None
        return default if isinstance(default, str) else match.group(0)

    start = URL_START.match(TEMPLATE.sub(fill, url))
    if start:
        host = host_of(start.group(2))
        if start.group(1).lower() == "http" and host != "localhost":
            found.append(make(at + ("url",), "server-http", "warning", "server url uses http: and the host is not localhost", "OAS 3.1.1 §4.8.5"))
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None and (address.is_private or address.is_loopback or address.is_link_local):
            found.append(make(at + ("url",), "server-internal", "warning", "this document points generated clients at an internal address", "OAS 3.1.1 §4.8.5"))
    raw = URL_START.match(url)
    in_host = set(TEMPLATE.findall(raw.group(2))) if raw else set()
    for name, var in variables.items():
        if not isinstance(var, dict):
            continue
        where = at + ("variables", name)
        enum = var.get("enum")
        if not isinstance(var.get("default"), str):
            found.append(make(where, "server-variable", "warning", "server variable %s has no default" % esc(name), "OAS 3.1.1 §4.8.6"))
        if isinstance(enum, list) and not enum:
            found.append(make(where, "server-variable", "warning", "server variable %s has an empty enum" % esc(name), "OAS 3.1.1 §4.8.6"))
        elif isinstance(enum, list) and isinstance(var.get("default"), str) and var["default"] not in enum:
            found.append(make(where, "server-variable", "warning", "server variable %s has a default that is not in its enum" % esc(name), "OAS 3.1.1 §4.8.6"))
        if name in in_host and not (isinstance(enum, list) and enum):
            found.append(make(where, "server-variable", "warning", "server variable %s sits in the host part with no enum, so the host can be set to anything" % esc(name), "OAS 3.1.1 §4.8.6"))
    return found


def check_servers(doc: Any, items: Iterable[Item]) -> List[Finding]:
    found: List[Finding] = []
    servers = doc.get("servers")
    if not (isinstance(servers, list) and servers):
        found.append(make((), "server-missing", "info", "no servers; the default is a server at /", "OAS 3.1.1 §4.8.1"))
    for kind, value, where in items:
        if kind == "server":
            found.extend(check_server(value, where))
    return found
