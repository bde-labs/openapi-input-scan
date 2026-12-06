# openapi-input-scan

Scan OpenAPI documents for unsafe input before code generation.

[![Checks](https://github.com/bde-labs/openapi-input-scan/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/openapi-input-scan/actions/workflows/checks.yml) ![Python](https://img.shields.io/badge/python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![License](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

From a checkout containing the included samples:

```sh
uvx --from git+https://github.com/bde-labs/openapi-input-scan openapi-input-scan samples/clean.json
pipx install git+https://github.com/bde-labs/openapi-input-scan
openapi-input-scan samples/clean.json
python3 -B -m openapi_input_scan samples/clean.json
```

Example output:

```text
summary errors=0 warnings=0 infos=0
```


An offline pre-flight scan of one OpenAPI document (JSON) before you give it to a code generator or to a tool that turns an API into agent tools. It lists text that could break out of generated code, `$ref` values that would make a tool fetch files or URLs, and path parameters a caller could abuse. It only reads the one file: it never follows a `$ref`, writes a file or uses the network.

```
python3 -B -m openapi_input_scan SPEC.json [--json]
```

Accepts OpenAPI 3.0.x and 3.1.x JSON. YAML is not read (the standard library has no YAML parser): convert it to JSON first. Output is one line per finding, `<json-pointer> <rule-id> <severity>: <message> [source]`, then a summary line; `(root)` is the whole document. Exit 1 if any finding is an `error`, 0 otherwise, 2 for unusable input.

## Rules and sources

- `external-ref`, `dangling-ref`, `ref-cycle`: GHSA-x6w4-f264-3vvr, GHSA-c3cj-3p6p-j822, GHSA-rwrf-2pqf-9j8j; OAS 3.1.1 §4.8.23 and §5.5. Cycles are warnings because recursive schemas are normal; OAS §5.5 says only that tooling "must detect and handle cycles".
- `code-position-chars`: path keys (GHSA-3fhm-p725-h3g3, GHSA-p2mm-64f6-gmpp), parameter names (GHSA-58x9-vjvp-6mx8, GHSA-x9xr-53qx-9qcf, GHSA-q8v2-3j4h-xg2p), media-type keys (GHSA-p32v-8v8j-j534), response keys (GHSA-6xmv-cjr5-w3q8), schema property names (GHSA-gpcc-36pq-8qxr), `summary` (GHSA-h667-4jj2-cgv4) and `description` (GHSA-xwcw-j52r-34x4). `*/*` and `type/*` media keys are reported on purpose: they contain `*/` or `/*`.
- `path-template`, `free-path-param`, `server-*`: OAS 3.1.1 §3.5, §4.8.5, §4.8.6, §4.8.8; CVE-2026-32871 and GHSA-99xm-8q53-5c8p.

## What a clean scan does not mean

A clean scan does not make a generator safe: generators must still escape everything they copy into code. The rules are a dated list from the November 2026 advisories, not a complete standard. Other generators, OpenAPI 3.2 and OpenAPI-to-MCP bridges were not reviewed. The OpenAPI Specification is Apache-2.0 (https://spec.openapis.org/oas/v3.1.1.html). All samples are invented and every payload in them is an inert marker string.

## Contributing

Report problems in [issues](https://github.com/bde-labs/openapi-input-scan/issues) or discuss ideas in [discussions](https://github.com/bde-labs/openapi-input-scan/discussions).
