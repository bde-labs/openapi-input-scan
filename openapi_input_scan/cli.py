"""Command line: python3 -B -m openapi_input_scan SPEC.json [--json]"""

import json
import re
from typing import Any, Callable, List, NamedTuple, Optional, TextIO

from . import refs, rules, structure
from .model import Finding, InputError

USAGE = "expected SPEC.json [--json]"
MAX_BYTES = 1048576
VERSION = re.compile(r"3\.[01]\.[0-9]+(-[0-9A-Za-z.-]+)?")
SEVERITIES = ("error", "warning", "info")


class Options(NamedTuple):
    path: str
    as_json: bool


def read_file(path: str) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read(MAX_BYTES + 1)
    except OSError:
        raise InputError("cannot read %s" % path)


def parse_args(argv: List[str]) -> Options:
    paths = [arg for arg in argv if arg != "--json"]
    if len(paths) != 1 or argv.count("--json") > 1 or not paths[0] or paths[0].startswith("-"):
        raise InputError(USAGE)
    return Options(paths[0], "--json" in argv)


def load(path: str, data: bytes) -> Any:
    if len(data) > MAX_BYTES:
        raise InputError("%s is over %d bytes" % (path, MAX_BYTES))
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise InputError("%s is not a JSON document (convert YAML to JSON first)" % path)
    version = doc.get("openapi") if isinstance(doc, dict) else None
    if not (isinstance(version, str) and VERSION.fullmatch(version)):
        raise InputError("%s has no openapi field with a 3.0.x or 3.1.x version" % path)
    return doc


def scan(doc: Any) -> List[Finding]:
    items = list(structure.walk(doc))
    found = refs.check_refs(doc) + rules.check_code_positions(items) + rules.check_paths(doc) + rules.check_servers(doc, items)
    return sorted(set(found))


def render(findings: List[Finding], as_json: bool) -> str:
    counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in SEVERITIES}
    if as_json:
        return json.dumps({"findings": [f._asdict() for f in findings], "summary": counts}, indent=2) + "\n"
    lines = ["%s %s %s: %s" % (f.pointer, f.rule, f.severity, f.message) for f in findings]
    lines.append("summary errors=%d warnings=%d infos=%d" % (counts["error"], counts["warning"], counts["info"]))
    return "\n".join(lines) + "\n"


def main(argv: List[str], out: TextIO, err: TextIO, loader: Optional[Callable[[str], bytes]] = None) -> int:
    """Return the exit code. `loader` maps a path to bytes; tests pass in-memory files."""
    try:
        opts = parse_args(argv)
        findings = scan(load(opts.path, (loader or read_file)(opts.path)))
    except InputError as exc:
        err.write("error: %s\n" % exc)
        return 2
    out.write(render(findings, opts.as_json))
    return 1 if any(f.severity == "error" for f in findings) else 0


def main_cli() -> int:
    import sys
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    return main(sys.argv[1:], sys.stdout, sys.stderr)
