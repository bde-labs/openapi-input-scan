"""Check 1: `$ref` values. The tool never follows a reference outside the document; it only reports it."""

import re
from typing import Any, Dict, List, NamedTuple, Optional, Set, Tuple

from .model import Finding
from .pointers import MISSING, Tokens, esc, fragment_tokens, lookup, percent_decode, render

SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
SEPARATORS = re.compile(r"[/\\]")
SRC_EXTERNAL = "GHSA-x6w4-f264-3vvr, GHSA-c3cj-3p6p-j822, GHSA-rwrf-2pqf-9j8j"


class Ref(NamedTuple):
    where: Tokens  # the object that holds the `$ref` key
    value: str


def collect(doc: Any) -> List[Ref]:
    found: List[Ref] = []
    stack: List[Tuple[Tokens, Any]] = [((), doc)]
    while stack:
        tokens, obj = stack.pop()
        if isinstance(obj, dict):
            for key, value in obj.items():
                if key == "$ref" and isinstance(value, str):
                    found.append(Ref(tokens, value))
                if isinstance(value, (dict, list)):
                    stack.append((tokens + (key,), value))
        elif isinstance(obj, list):
            for index, value in enumerate(obj):
                if isinstance(value, (dict, list)):
                    stack.append((tokens + (str(index),), value))
    return found


def classify_external(value: str) -> Tuple[str, str]:
    """(severity, reason) for a `$ref` that does not start with `#`."""
    path = value.split("#", 1)[0]
    decoded = percent_decode(path)
    if SCHEME.match(value) or value.startswith("//"):
        return "error", "is a URL; a tool that follows it fetches whatever it names"
    if path[:1] in ("/", "\\") or decoded[:1] in ("/", "\\"):
        return "error", "is an absolute path; a tool that follows it reads any file it names"
    if ".." in SEPARATORS.split(path) or ".." in SEPARATORS.split(decoded):
        return "error", "has a .. segment; a tool that follows it leaves the document folder"
    return "warning", "is a relative file reference; the tool that bundles it decides what it may read"


def components(nodes: List[Tokens], edges: Dict[Tokens, Set[Tokens]]) -> List[List[Tokens]]:
    """Strongly connected components (Tarjan), iterative so deep documents cannot overflow the stack."""
    index: Dict[Tokens, int] = {}
    low: Dict[Tokens, int] = {}
    on_stack: Set[Tokens] = set()
    stack: List[Tokens] = []
    result: List[List[Tokens]] = []
    for start in nodes:
        if start in index:
            continue
        index[start] = low[start] = len(index)
        stack.append(start)
        on_stack.add(start)
        work = [(start, iter(sorted(edges.get(start, ()))))]
        while work:
            node, neighbours = work[-1]
            descended = False
            for other in neighbours:
                if other not in index:
                    index[other] = low[other] = len(index)
                    stack.append(other)
                    on_stack.add(other)
                    work.append((other, iter(sorted(edges.get(other, ())))))
                    descended = True
                    break
                if other in on_stack:
                    low[node] = min(low[node], index[other])
            if descended:
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[node])
            if low[node] == index[node]:
                group: List[Tokens] = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    group.append(member)
                    if member == node:
                        break
                result.append(group)
    return result


def reference_edges(doc: Any, targets: Set[Tokens]) -> Dict[Tokens, Set[Tokens]]:
    """For each target T, the targets named by `$ref`s anywhere inside T (T and everything below it)."""
    own: Dict[Tokens, Set[Tokens]] = {}
    parent: Dict[Tokens, Optional[Tokens]] = {}
    stack: List[Tuple[Tokens, Any, Optional[Tokens]]] = [((), doc, None)]
    while stack:
        tokens, obj, member = stack.pop()
        if tokens in targets:
            parent[tokens] = member
            own[tokens] = set()
            member = tokens
        if isinstance(obj, dict):
            ref = obj.get("$ref")
            if member is not None and isinstance(ref, str) and ref.startswith("#"):
                target = fragment_tokens(ref)
                if target is not None and target in targets:
                    own[member].add(target)
            for key, value in obj.items():
                if isinstance(value, (dict, list)):
                    stack.append((tokens + (key,), value, member))
        elif isinstance(obj, list):
            for index, value in enumerate(obj):
                if isinstance(value, (dict, list)):
                    stack.append((tokens + (str(index),), value, member))
    for inner in sorted(parent, key=len, reverse=True):
        outer = parent[inner]
        if outer is not None:
            own[outer] |= own[inner]
    return own


def shorten(value: str) -> str:
    return esc(value[:60]) + ("..." if len(value) > 60 else "")


def check_refs(doc: Any) -> List[Finding]:
    found: List[Finding] = []
    targets: Set[Tokens] = set()
    for ref in collect(doc):
        where = render(ref.where + ("$ref",))
        if not ref.value.startswith("#"):
            severity, why = classify_external(ref.value)
            found.append(Finding(where, "external-ref", severity, "$ref `%s` %s [%s]" % (shorten(ref.value), why, SRC_EXTERNAL)))
            continue
        target = fragment_tokens(ref.value)
        if target is None:
            found.append(Finding(where, "dangling-ref", "error", "$ref `%s` is not a JSON pointer fragment [OAS 3.1.1 §4.8.23]" % shorten(ref.value)))
        elif lookup(doc, target) is MISSING:
            found.append(Finding(where, "dangling-ref", "error", "$ref `%s` points at nothing in this document [OAS 3.1.1 §4.8.23]" % shorten(ref.value)))
        else:
            targets.add(target)
    if targets:
        edges = reference_edges(doc, targets)
        for group in components(sorted(targets), edges):
            if len(group) > 1 or group[0] in edges.get(group[0], ()):
                names = sorted(render(member) for member in group)
                shown = ", ".join(names[:5]) + (", ..." if len(names) > 5 else "")
                found.append(Finding(names[0], "ref-cycle", "warning", "%d reference target(s) form a cycle: %s; tooling must detect and handle cycles [OAS 3.1.1 §5.5]" % (len(group), shown)))
    return found
