import io
import json
import os
import sys
import unittest
from typing import Any, Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.dont_write_bytecode = True

from openapi_input_scan import cli  # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")


def sample(name: str) -> Dict[str, Any]:
    with open(os.path.join(SAMPLES, name), "r", encoding="utf-8") as handle:
        return json.load(handle)


def run(argv: List[str], blob: Optional[bytes] = None) -> Tuple[int, str, str]:
    """Run the CLI in-process; the document comes from memory when `blob` is given."""
    out, err = io.StringIO(), io.StringIO()
    loader = (lambda path: blob) if blob is not None else None
    code = cli.main(argv, out, err, loader)
    return code, out.getvalue(), err.getvalue()


def scan(doc: Any, extra: Optional[List[str]] = None) -> Tuple[int, str, str]:
    return run((extra or []) + ["doc.json"], json.dumps(doc).encode("utf-8"))


def ids(out: str) -> List[str]:
    """Each finding as `pointer rule severity`."""
    return [" ".join(line.split(" ", 3)[:3]).rstrip(":") for line in out.splitlines() if not line.startswith("summary ")]


def clean() -> Dict[str, Any]:
    return sample("clean.json")


def with_responses(responses: Dict[str, Any]) -> Dict[str, Any]:
    doc = clean()
    doc["paths"]["/pets"]["get"]["responses"] = responses
    return doc


def with_schema(name: str, schema: Dict[str, Any]) -> Dict[str, Any]:
    doc = clean()
    doc["components"]["schemas"][name] = schema
    return doc


class OpenApiInputScanTest(unittest.TestCase):
    def test_clean_sample_exits_0(self) -> None:
        code, out, err = run([os.path.join(SAMPLES, "clean.json")])
        self.assertEqual((code, out, err), (0, "summary errors=0 warnings=0 infos=0\n", ""))

    def test_external_refs_exit_1(self) -> None:
        for ref in ("https://x.test/a.json", "file:///x.json", "../x.json", "/abs.json", "%2e%2E/x.json", "..\\x.json"):
            code, out, _ = scan(with_schema("S", {"$ref": ref}))
            self.assertEqual((code, ids(out)), (1, ["/components/schemas/S/$ref external-ref error"]), ref)
        code, out, _ = scan(with_schema("S", {"$ref": "parts/s.json"}))
        self.assertEqual((code, ids(out)), (0, ["/components/schemas/S/$ref external-ref warning"]))
        self.assertIn("GHSA-x6w4-f264-3vvr", out)

    def test_ref_cycle_is_warning(self) -> None:
        doc = clean()
        doc["components"]["schemas"]["A"] = {"properties": {"b": {"$ref": "#/components/schemas/B"}}}
        doc["components"]["schemas"]["B"] = {"properties": {"a": {"$ref": "#/components/schemas/A"}}}
        code, out, _ = scan(doc)
        self.assertEqual((code, ids(out)), (0, ["/components/schemas/A ref-cycle warning"]))
        self.assertIn("/components/schemas/B", out)
        code, out, _ = scan(with_schema("Self", {"items": {"$ref": "#/components/schemas/Self"}}))
        self.assertEqual((code, ids(out)), (0, ["/components/schemas/Self ref-cycle warning"]))
        code, out, _ = scan(with_schema("Root", {"$ref": "#"}))
        self.assertEqual(ids(out), ["(root) ref-cycle warning"])

    def test_dangling_ref_exits_1(self) -> None:
        for ref in ("#/components/schemas/Nope", "#nope", "#/components/schemas/Pet/properties/zzz"):
            code, out, _ = scan(with_schema("S", {"$ref": ref}))
            self.assertEqual((code, ids(out)), (1, ["/components/schemas/S/$ref dangling-ref error"]), ref)
        self.assertEqual(scan(with_schema("S", {"$ref": "#/components/schemas/Pet/properties/name"}))[0], 0)

    def test_path_key_quote_cites_advisory(self) -> None:
        doc = clean()
        doc["paths"]["/pets/MARKER'"] = {"get": {"responses": {"200": {"description": "ok"}}}}
        code, out, _ = scan(doc)
        self.assertEqual((code, ids(out)), (1, ["/paths/~1pets~1MARKER' code-position-chars error"]))
        self.assertIn("GHSA-p2mm-64f6-gmpp", out)

    def test_header_parameter_name_quote(self) -> None:
        doc = clean()
        doc["paths"]["/pets"]["get"]["parameters"].append({"name": "X-MARKER\"", "in": "header", "schema": {"type": "string"}})
        code, out, _ = scan(doc)
        self.assertEqual((code, ids(out)), (1, ["/paths/~1pets/get/parameters/1/name code-position-chars error"]))

    def test_media_type_key_quote(self) -> None:
        responses = {"200": {"description": "ok", "content": {"text/MARKER\"": {"schema": {"type": "string"}}}}}
        code, out, _ = scan(with_responses(responses))
        self.assertEqual((code, ids(out)), (1, ["/paths/~1pets/get/responses/200/content/text~1MARKER\" code-position-chars error"]))
        self.assertIn("GHSA-p32v-8v8j-j534", out)

    def test_response_key_quote(self) -> None:
        code, out, _ = scan(with_responses({"200'": {"description": "ok"}}))
        self.assertEqual((code, ids(out)), (1, ["/paths/~1pets/get/responses/200' code-position-chars error"]))
        self.assertIn("GHSA-6xmv-cjr5-w3q8", out)

    def test_summary_triple_quote_is_warning(self) -> None:
        doc = clean()
        doc["paths"]["/pets"]["get"]["summary"] = "List \"\"\" MARKER"
        code, out, _ = scan(doc)
        self.assertEqual((code, ids(out)), (0, ["/paths/~1pets/get/summary code-position-chars warning"]))
        self.assertIn("GHSA-h667-4jj2-cgv4", out)

    def test_description_comment_end_is_warning(self) -> None:
        doc = clean()
        doc["paths"]["/pets"]["get"]["parameters"][0]["description"] = "ends */ MARKER"
        code, out, _ = scan(doc)
        self.assertEqual((code, ids(out)), (0, ["/paths/~1pets/get/parameters/0/description code-position-chars warning"]))
        self.assertIn("GHSA-xwcw-j52r-34x4", out)

    def test_template_without_parameter(self) -> None:
        doc = clean()
        doc["paths"]["/users/{id}"] = {"get": {"responses": {"200": {"description": "ok"}}}}
        code, out, _ = scan(doc)
        self.assertEqual((code, ids(out)), (1, ["/paths/~1users~1{id}/get path-template error"]))
        doc["paths"]["/users/{id}"] = {"$ref": "other.json"}
        self.assertEqual(scan(doc)[0], 0)

    def test_templates_differing_only_in_names(self) -> None:
        doc = clean()
        param = {"name": "name", "in": "path", "required": True, "schema": {"type": "integer"}}
        doc["paths"]["/pets/{name}"] = {"parameters": [param], "get": {"responses": {"200": {"description": "ok"}}}}
        code, out, _ = scan(doc)
        self.assertEqual((code, ids(out)), (1, ["/paths/~1pets~1{name} path-template error"]))
        self.assertIn("differs from /pets/{petId}", out)

    def test_free_path_param(self) -> None:
        def pet(schema: Dict[str, Any]) -> Dict[str, Any]:
            doc = clean()
            doc["paths"]["/pets/{petId}"]["parameters"][0]["schema"] = schema
            return doc
        free = scan(pet({"type": "string"}))
        self.assertEqual((free[0], ids(free[1])), (0, ["/paths/~1pets~1{petId}/parameters/0 free-path-param warning"]))
        self.assertIn("CVE-2026-32871", free[1])
        for schema in ({"type": "string", "pattern": "^[0-9]+$"}, {"type": "string", "enum": ["a"]}, {"type": "string", "format": "uuid"}, {"const": "a"}, {"type": "integer"}):
            self.assertEqual(scan(pet(schema))[1], "summary errors=0 warnings=0 infos=0\n", str(schema))

    def test_private_server_address(self) -> None:
        doc = clean()
        doc["servers"] = [{"url": "http://10.0.0.5/api"}, {"url": "https://[fe80::1]/x"}, {"url": "http://localhost:8080"}, {"url": "https://api.example.test"}]
        code, out, _ = scan(doc)
        self.assertEqual((code, ids(out)), (0, ["/servers/0/url server-http warning", "/servers/0/url server-internal warning", "/servers/1/url server-internal warning"]))
        self.assertIn("internal address", out)

    def test_host_variable_without_enum(self) -> None:
        doc = clean()
        doc["servers"] = [{"url": "https://{host}.example.test", "variables": {"host": {"default": "api"}}}]
        code, out, _ = scan(doc)
        self.assertEqual((code, ids(out)), (0, ["/servers/0/variables/host server-variable warning"]))
        doc["servers"][0]["variables"]["host"]["enum"] = ["api"]
        self.assertEqual(scan(doc)[1], "summary errors=0 warnings=0 infos=0\n")

    def test_yaml_exits_2(self) -> None:
        code, out, err = run(["doc.yaml"], b"openapi: 3.0.3\ninfo:\n  title: x\n")
        self.assertEqual((code, out, err), (2, "", "error: doc.yaml is not a JSON document (convert YAML to JSON first)\n"))

    def test_shape_rules_for_response_and_media_keys(self) -> None:
        responses = {"2XX": {"description": "ok"}, "default": {"description": "d"}, "600": {"description": "x"}, "ok": {"description": "x"}, "x-ext": {"a": 1},
                     "404": {"description": "n", "content": {"application/*": {}, "nonsense": {}, "*/*": {}}}}
        code, out, _ = scan(with_responses(responses))
        self.assertEqual(code, 1)
        self.assertEqual(ids(out), [
            "/paths/~1pets/get/responses/404/content/*~1* code-position-chars error",
            "/paths/~1pets/get/responses/404/content/application~1* code-position-chars error",
            "/paths/~1pets/get/responses/404/content/nonsense code-position-chars error",
            "/paths/~1pets/get/responses/600 code-position-chars error",
            "/paths/~1pets/get/responses/ok code-position-chars error"])

    def test_schema_property_operation_id_and_tag_names(self) -> None:
        doc = with_schema("S", {"properties": {"a`b": {"type": "string"}, "ok": {"allOf": [{"properties": {"c\\d": {}}}]}}})
        doc["paths"]["/pets"]["get"]["operationId"] = "x${y}"
        doc["tags"].append({"name": "t#{z}"})
        code, out, _ = scan(doc)
        self.assertEqual((code, ids(out)), (1, [
            "/components/schemas/S/properties/a`b code-position-chars error",
            "/components/schemas/S/properties/ok/allOf/0/properties/c\\d code-position-chars error",
            "/paths/~1pets/get/operationId code-position-chars error",
            "/tags/1/name code-position-chars error"]))

    def test_server_variable_rules_and_missing_servers(self) -> None:
        doc = clean()
        doc["servers"] = [{"url": "https://api.example.test/{s}", "variables": {"s": {"default": "b", "enum": ["a"]}, "t": {"enum": []}}}]
        code, out, _ = scan(doc)
        self.assertEqual((code, ids(out)), (0, ["/servers/0/variables/s server-variable warning", "/servers/0/variables/t server-variable warning", "/servers/0/variables/t server-variable warning"]))
        del doc["servers"]
        code, out, _ = scan(doc)
        self.assertEqual((code, ids(out), out.endswith("infos=1\n")), (0, ["(root) server-missing info"], True))

    def test_bad_arguments_and_versions(self) -> None:
        usage = "error: expected SPEC.json [--json]\n"
        for argv in ([], ["a.json", "b.json"], ["--json"], ["--json", "--json", "a.json"], ["--x", "a.json"], [""]):
            self.assertEqual(run(argv, b"{}"), (2, "", usage), str(argv))
        self.assertEqual(run(["missing-file.json"])[0:2], (2, ""))
        for text in ('{"openapi": "2.0"}', '{"openapi": "3.2.0"}', '{"openapi": 3}', '[]', '{}', '"x"', "\xff"):
            code, out, err = run(["d.json"], text.encode("latin-1"))
            self.assertEqual((code, out, err.count("\n")), (2, "", 1), text)
        self.assertEqual(run(["d.json"], b"[" * 100000)[0], 2)
        self.assertEqual(run(["d.json"], b" " * 1048577)[2], "error: d.json is over 1048576 bytes\n")

    def test_json_output(self) -> None:
        code, out, _ = scan(with_schema("S", {"$ref": "../x.json"}), ["--json"])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["summary"], {"error": 1, "warning": 0, "info": 0})
        self.assertEqual(sorted(data["findings"][0]), ["message", "pointer", "rule", "severity"])
        self.assertEqual(data["findings"][0]["rule"], "external-ref")

    def test_output_is_one_escaped_line_per_finding(self) -> None:
        doc = clean()
        doc["paths"]["/pets"]["get"]["responses"] = {"200\n" + chr(27) + "[31m": {"description": "ok"}, chr(0xD800): {"description": "x"}}
        doc["paths"]["/my pets/{id}"] = {"get": {"responses": {}}}
        code, out, _ = scan(doc)
        self.assertEqual(code, 1)
        self.assertNotIn("\x1b", out)
        lines = out.splitlines()
        self.assertEqual(len(lines), 4)
        self.assertTrue(any(line.startswith("/paths/~1pets/get/responses/200<U+000A><U+001B>[31m code-position-chars error") for line in lines))
        self.assertTrue(any("/paths/~1my%20pets~1{id}/get path-template error" in line for line in lines))

    def test_committed_broken_samples(self) -> None:
        expected = {"injection.json": (1, 10), "refs.json": (1, 8), "paths.json": (1, 7), "servers.json": (0, 6)}
        for name, (want_code, count) in expected.items():
            code, out, err = run([os.path.join(SAMPLES, name)])
            self.assertEqual((code, len(out.splitlines()) - 1, err), (want_code, count, ""), name)
