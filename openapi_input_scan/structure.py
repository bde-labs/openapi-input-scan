"""Walk the parts of an OpenAPI document that generators copy into code or that tools read as structure."""

from typing import Any, Iterator, List, Tuple

from .pointers import Tokens

Item = Tuple[str, Any, Tokens]
METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
OBJECTS = {"root", "info", "tag", "components", "pathitem", "operation", "parameter", "requestbody", "response", "header", "media", "schema", "server"}
SINGLE_SCHEMAS = ("items", "additionalProperties", "not", "if", "then", "else", "contains", "propertyNames", "unevaluatedProperties", "unevaluatedItems")
LIST_SCHEMAS = ("allOf", "anyOf", "oneOf", "prefixItems")


def children(kind: str, obj: Any, at: Tokens) -> List[Item]:
    """Items directly below one object. String kinds (pathkey, paramname, ...) carry the text itself."""
    out: List[Item] = []

    def sub(key: str, child: str) -> None:
        value = obj.get(key)
        if isinstance(value, dict):
            out.append((child, value, at + (key,)))

    def each(key: str, child: str) -> None:
        value = obj.get(key)
        if isinstance(value, list):
            for index, entry in enumerate(value):
                if isinstance(entry, dict):
                    out.append((child, entry, at + (key, str(index))))

    def mapping(key: str, name_kind: str, child: str, skip_extensions: bool) -> None:
        value = obj.get(key)
        if isinstance(value, dict):
            for name, entry in value.items():
                if skip_extensions and name.startswith("x-"):
                    continue
                if name_kind:
                    out.append((name_kind, name, at + (key, name)))
                if isinstance(entry, dict):
                    out.append((child, entry, at + (key, name)))

    def text(description_kind: str = "description") -> None:
        for field, kind_name in (("summary", "summary"), ("description", description_kind)):
            value = obj.get(field)
            if isinstance(value, str):
                out.append((kind_name, value, at + (field,)))

    def name_of(field: str, kind_name: str) -> None:
        value = obj.get(field)
        if isinstance(value, str):
            out.append((kind_name, value, at + (field,)))

    if kind == "root":
        sub("info", "info")
        each("tags", "tag")
        mapping("paths", "pathkey", "pathitem", True)
        mapping("webhooks", "", "pathitem", False)
        sub("components", "components")
        each("servers", "server")
    elif kind == "info":
        text()
    elif kind == "tag":
        name_of("name", "tagname")
        text()
    elif kind == "components":
        mapping("schemas", "", "schema", False)
        mapping("parameters", "", "parameter", False)
        mapping("requestBodies", "", "requestbody", False)
        mapping("responses", "", "response", False)
        mapping("headers", "", "header", False)
        mapping("pathItems", "", "pathitem", False)
    elif kind == "pathitem":
        text()
        each("parameters", "parameter")
        for method in METHODS:
            sub(method, "operation")
        each("servers", "server")
    elif kind == "operation":
        text()
        name_of("operationId", "opid")
        tag_names = obj.get("tags")
        if isinstance(tag_names, list):
            for index, entry in enumerate(tag_names):
                if isinstance(entry, str):
                    out.append(("tagname", entry, at + ("tags", str(index))))
        each("parameters", "parameter")
        sub("requestBody", "requestbody")
        mapping("responses", "responsekey", "response", True)
        each("servers", "server")
    elif kind == "parameter":
        name_of("name", "paramname")
        text("paramdesc")
        sub("schema", "schema")
        mapping("content", "mediakey", "media", False)
    elif kind == "requestbody":
        text()
        mapping("content", "mediakey", "media", False)
    elif kind == "response":
        text()
        mapping("content", "mediakey", "media", False)
        mapping("headers", "", "header", False)
    elif kind == "header":
        text()
        sub("schema", "schema")
        mapping("content", "mediakey", "media", False)
    elif kind == "media":
        sub("schema", "schema")
    elif kind == "schema":
        text()
        mapping("properties", "propname", "schema", False)
        mapping("patternProperties", "", "schema", False)
        mapping("$defs", "", "schema", False)
        mapping("definitions", "", "schema", False)
        for key in SINGLE_SCHEMAS:
            sub(key, "schema")
        for key in LIST_SCHEMAS:
            each(key, "schema")
    return out


def walk(doc: Any) -> Iterator[Item]:
    stack: List[Item] = [("root", doc, ())]
    while stack:
        item = stack.pop()
        yield item
        for child in children(*item):
            if child[0] in OBJECTS:
                stack.append(child)
            else:
                yield child
