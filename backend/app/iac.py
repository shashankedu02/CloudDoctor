"""Find the IAM policies written inside infrastructure-as-code files, without running anything.

Supported:
  * CloudFormation templates (JSON or YAML, including the short forms !Ref, !Sub, !GetAtt ...);
  * Terraform (.tf): `jsonencode({...})`, heredoc JSON, plain JSON strings, and `data "aws_iam_policy_document"`.

The files are only READ. Nothing is evaluated, no module or variable is resolved and no cloud call is made. Where a
value cannot be known from the file alone (a CloudFormation `!Ref`, a Terraform reference or function call) it is replaced
by a visible placeholder such as `<Ref Bucket>` and the result says how many values were replaced. Anything that cannot be
analysed at all is returned as a `NotAnalysed` entry with a reason. It is never skipped silently.

Limits are in docs/IAC.md: input size, nesting depth and a node budget keep a hostile file from hanging the tool.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

from .analyzer.locate import statement_lines
from .analyzer.parser import PolicyValidationError, parse_policy

MAX_BYTES = 1_000_000
MAX_DEPTH = 40
MAX_NODES = 200_000
PLACEHOLDER_CHARS = 40


class IacError(ValueError):
    """The file cannot be read as the format its name suggests."""


@dataclass
class Found:
    document: dict[str, Any]
    origin: str  # for example "Resources.AppRole.Properties.Policies[0]" or "aws_iam_role.app assume_role_policy"
    line: int
    lines: list[int]  # first line of each statement, in order
    unresolved: int = 0


@dataclass
class NotAnalysed:
    origin: str
    line: int
    reason: str


@dataclass
class Extraction:
    kind: str
    found: list[Found] = field(default_factory=list)
    not_analysed: list[NotAnalysed] = field(default_factory=list)


class _Budget:
    def __init__(self) -> None:
        self.nodes = 0

    def tick(self) -> None:
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise IacError("file is too large or too deeply shared to analyse safely")


def _placeholder(label: str) -> str:
    return f"<{label[:PLACEHOLDER_CHARS]}>"


# ------------------------------------------------------------------------------------------------ CloudFormation


class _CfnLoader(yaml.SafeLoader):
    """YAML loader that keeps CloudFormation short-form tags as {"Fn::X": value} instead of failing on them."""


def _short_form(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        value: Any = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)
    return {"Ref" if suffix == "Ref" else f"Fn::{suffix}": value}


_CfnLoader.add_multi_constructor("!", _short_form)

# Resource type -> the property paths that hold a policy document. "[]" means "each item of this list".
CFN_POLICY_PROPERTIES: dict[str, tuple[tuple[str, ...], ...]] = {
    "AWS::IAM::Policy": (("PolicyDocument",),),
    "AWS::IAM::ManagedPolicy": (("PolicyDocument",),),
    "AWS::IAM::Role": (("AssumeRolePolicyDocument",), ("Policies", "[]", "PolicyDocument")),
    "AWS::IAM::User": (("Policies", "[]", "PolicyDocument"),),
    "AWS::IAM::Group": (("Policies", "[]", "PolicyDocument"),),
    "AWS::S3::BucketPolicy": (("PolicyDocument",),),
    "AWS::SQS::QueuePolicy": (("PolicyDocument",),),
    "AWS::SNS::TopicPolicy": (("PolicyDocument",),),
    "AWS::KMS::Key": (("KeyPolicy",),),
    "AWS::SecretsManager::ResourcePolicy": (("ResourcePolicy",),),
    "AWS::ECR::Repository": (("RepositoryPolicyText",),),
}


def _is_intrinsic(value: Any) -> bool:
    if not (isinstance(value, dict) and len(value) == 1):
        return False
    key = next(iter(value))
    return isinstance(key, str) and (key == "Ref" or key.startswith("Fn::"))


def _resolve(value: Any, budget: _Budget, counter: list[int], depth: int = 0) -> Any:
    """Replace CloudFormation functions by text where that is certain, or by a visible placeholder."""
    budget.tick()
    if depth > MAX_DEPTH:
        raise IacError("file is nested too deeply to analyse safely")
    if isinstance(value, dict):
        if len(value) == 1:
            ((key, inner),) = value.items()
            if key == "Fn::Sub":
                template = inner[0] if isinstance(inner, list) and inner else inner
                if isinstance(template, str):
                    counter[0] += "${" in template
                    return template
            if key == "Fn::Join" and isinstance(inner, list) and len(inner) == 2 and isinstance(inner[1], list):
                parts = [_resolve(p, budget, counter, depth + 1) for p in inner[1]]
                if isinstance(inner[0], str) and all(isinstance(p, str) for p in parts):
                    return inner[0].join(parts)
            if key == "Ref" or key.startswith("Fn::"):
                counter[0] += 1
                detail = inner if isinstance(inner, str) else ""
                return _placeholder(f"{key} {detail}".strip())
        return {k: _resolve(v, budget, counter, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve(v, budget, counter, depth + 1) for v in value]
    return value


def _node_key(node: yaml.MappingNode, key: str) -> yaml.Node | None:
    for k, v in node.value:
        if isinstance(k, yaml.ScalarNode) and k.value == key:
            return v
    return None


def _statement_lines_from_node(doc_node: yaml.Node | None) -> list[int]:
    if not isinstance(doc_node, yaml.MappingNode):
        return []
    statements = _node_key(doc_node, "Statement")
    if isinstance(statements, yaml.SequenceNode):
        return [item.start_mark.line + 1 for item in statements.value]
    if isinstance(statements, yaml.MappingNode):
        return [statements.start_mark.line + 1]
    return []


def _walk_path(data: Any, node: yaml.Node | None, path: tuple[str, ...], origin: str):
    """Yield (origin, value, node) for every value reached by `path`, expanding "[]" over list items."""
    if not path:
        yield origin, data, node
        return
    head, rest = path[0], path[1:]
    if head == "[]":
        if isinstance(data, list):
            items = node.value if isinstance(node, yaml.SequenceNode) else [None] * len(data)
            for i, (item, item_node) in enumerate(zip(data, items, strict=False)):
                yield from _walk_path(item, item_node, rest, f"{origin}[{i}]")
        return
    if isinstance(data, dict) and head in data:
        child = _node_key(node, head) if isinstance(node, yaml.MappingNode) else None
        yield from _walk_path(data[head], child, rest, f"{origin}.{head}")


def looks_like_cloudformation(text: str) -> bool:
    return bool(re.search(r"\bResources\b", text)) and bool(re.search(r"\bType\b\s*[\"']?\s*:\s*[\"']?AWS::", text))


def extract_cloudformation(text: str) -> Extraction | None:
    """Return None when the text is not a CloudFormation template (so the caller can try other readings)."""
    if len(text.encode("utf-8", "ignore")) > MAX_BYTES:
        raise IacError(f"file is larger than {MAX_BYTES // 1000} KB")
    # JSON is read by the YAML parser too, which gives line numbers; a raw tab is only legal as JSON whitespace.
    loader = None
    try:
        loader = _CfnLoader(text.replace("\t", " "))  # the reader rejects control characters here, so keep this inside the try
        root = loader.get_single_node()
        if root is None:
            return None
        data = loader.construct_document(root)
    except yaml.YAMLError as exc:
        raise IacError(f"cannot parse as YAML or JSON: {exc.__class__.__name__}") from exc
    except RecursionError as exc:  # the YAML composer recurses on nesting, before MAX_DEPTH can be checked
        raise IacError("document is nested too deeply to read") from exc
    finally:
        if loader is not None:
            loader.dispose()
    if not isinstance(data, dict) or not isinstance(data.get("Resources"), dict):
        return None
    resources = data["Resources"]
    if not any(isinstance(r, dict) and isinstance(r.get("Type"), str) and r["Type"].startswith(("AWS::", "Custom::")) for r in resources.values()):
        return None

    out = Extraction("cloudformation")
    budget = _Budget()
    resources_node = _node_key(root, "Resources") if isinstance(root, yaml.MappingNode) else None
    for logical_id, resource in resources.items():
        if not isinstance(resource, dict):
            continue
        rtype = resource.get("Type")
        res_node = _node_key(resources_node, str(logical_id)) if isinstance(resources_node, yaml.MappingNode) else None
        props = resource.get("Properties")
        props_node = _node_key(res_node, "Properties") if isinstance(res_node, yaml.MappingNode) else None
        if not isinstance(props, dict):
            continue
        base = f"Resources.{logical_id}.Properties"
        arns = props.get("ManagedPolicyArns")
        if isinstance(arns, list):
            names = [a for a in arns if isinstance(a, str)]
            if names:
                line = (_node_key(props_node, "ManagedPolicyArns") or props_node or res_node).start_mark.line + 1 if props_node else 1
                out.not_analysed.append(NotAnalysed(f"{base}.ManagedPolicyArns", line, f"attaches managed policies {', '.join(names)}; their content is not in this file"))
        for path in CFN_POLICY_PROPERTIES.get(str(rtype), ()):
            for origin, doc, doc_node in _walk_path(props, props_node, path, base):
                line = doc_node.start_mark.line + 1 if doc_node is not None else 1
                _add_cfn_document(out, doc, doc_node, origin, line, budget)
    return out


def _add_cfn_document(out: Extraction, doc: Any, doc_node: yaml.Node | None, origin: str, line: int, budget: _Budget) -> None:
    if isinstance(doc, str):  # RepositoryPolicyText and similar may be a JSON string
        try:
            doc = json.loads(doc)
        except (json.JSONDecodeError, RecursionError):
            out.not_analysed.append(NotAnalysed(origin, line, "the policy is a string that is not valid JSON"))
            return
        doc_node = None
    if not isinstance(doc, dict):
        out.not_analysed.append(NotAnalysed(origin, line, "the policy document is not written inline in this file"))
        return
    if _is_intrinsic(doc):
        out.not_analysed.append(NotAnalysed(origin, line, f"the policy document is built with {next(iter(doc))}, which is not resolved"))
        return
    counter = [0]
    try:
        resolved = _resolve(doc, budget, counter)
        parse_policy(resolved)
    except PolicyValidationError as exc:
        out.not_analysed.append(NotAnalysed(origin, line, f"not a valid policy: {exc}"))
        return
    lines = _statement_lines_from_node(doc_node) or [line]
    out.found.append(Found(resolved, origin, line, lines, counter[0]))


# ------------------------------------------------------------------------------------------------ Terraform (HCL)


class HclError(IacError):
    def __init__(self, line: int, message: str) -> None:
        super().__init__(f"line {line}: {message}")
        self.line = line


@dataclass
class _Expr:
    text: str


class _LList(list):
    """A list that remembers the line each item started on."""

    item_lines: list[int]


@dataclass
class _Block:
    kind: str
    labels: list[str]
    body: _Body
    line: int


@dataclass
class _Body:
    attrs: dict[str, tuple[Any, int]] = field(default_factory=dict)
    blocks: list[_Block] = field(default_factory=list)


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")
_NUMBER = re.compile(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?")
_HEREDOC = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n")


class _Hcl:
    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0
        self.nodes = 0
        self.heredoc_line = 1

    # -- helpers
    def line(self, pos: int | None = None) -> int:
        return self.s.count("\n", 0, self.i if pos is None else pos) + 1

    def err(self, message: str, pos: int | None = None) -> HclError:
        return HclError(self.line(pos), message)

    def tick(self) -> None:
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise IacError("file is too large or too complex to analyse safely")

    def skip(self, newlines: bool = True) -> None:
        s = self.s
        while self.i < len(s):
            c = s[self.i]
            if c in " \t\r" or (newlines and c == "\n"):
                self.i += 1
            elif c == "#" or s.startswith("//", self.i):
                while self.i < len(s) and s[self.i] != "\n":
                    self.i += 1
            elif s.startswith("/*", self.i):
                end = s.find("*/", self.i + 2)
                if end < 0:
                    raise self.err("unterminated /* comment")
                self.i = end + 2
            else:
                break

    # -- values
    def string(self) -> str:
        """A double-quoted string. Interpolations `${...}` are kept as written (they are not resolved)."""
        assert self.s[self.i] == '"'
        self.i += 1
        out: list[str] = []
        s = self.s
        while self.i < len(s):
            c = s[self.i]
            if c == '"':
                self.i += 1
                return "".join(out)
            if c == "\\":
                nxt = s[self.i + 1 : self.i + 2]
                out.append({"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}.get(nxt, "\\" + nxt))
                self.i += 2
            elif s.startswith("${", self.i) or s.startswith("%{", self.i):
                start = self.i
                self._skip_interpolation()
                out.append(s[start : self.i])
            elif c == "\n":
                raise self.err("string runs past the end of the line")
            else:
                out.append(c)
                self.i += 1
        raise self.err("unterminated string")

    def _skip_interpolation(self) -> None:
        depth = 0
        s = self.s
        while self.i < len(s):
            c = s[self.i]
            if c == '"':
                self.string()
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    self.i += 1
                    return
            self.i += 1
        raise self.err("unterminated ${ interpolation")

    def heredoc(self) -> str:
        m = _HEREDOC.match(self.s, self.i)
        assert m
        indent, ident = m.group(1) == "-", m.group(2)
        start = m.end()
        self.i = start
        body: list[str] = []
        while self.i < len(self.s):
            end = self.s.find("\n", self.i)
            end = len(self.s) if end < 0 else end
            raw = self.s[self.i : end]
            self.i = min(end + 1, len(self.s))
            if raw.strip() == ident:
                text = "\n".join(body)
                if indent:
                    lines = text.split("\n")
                    pad = min((len(x) - len(x.lstrip()) for x in lines if x.strip()), default=0)
                    text = "\n".join(x[pad:] for x in lines)
                self.heredoc_line = self.line(start - 1) + 1
                return text
            body.append(raw)
        raise self.err(f"heredoc {ident} is never closed")

    def value(self, depth: int = 0) -> Any:
        self.tick()
        if depth > MAX_DEPTH:
            raise self.err("nested too deeply")
        self.skip(newlines=False)
        s = self.s
        if self.i >= len(s):
            raise self.err("expected a value")
        c = s[self.i]
        if c == '"':
            return self.string()
        wrapped = re.compile(r"jsonencode\s*\(").match(s, self.i)
        if wrapped:  # jsonencode(x) is the JSON form of x, so x is read as the policy itself
            self.i = wrapped.end()
            inner = self.value(depth + 1)
            self.skip()
            if self.s[self.i : self.i + 1] != ")":
                raise self.err("expected ) after jsonencode(...)")
            self.i += 1
            return inner
        if s.startswith("<<", self.i) and _HEREDOC.match(s, self.i):
            return _Heredoc(self.heredoc(), self.heredoc_line)
        if c == "[":
            return self.list_(depth)
        if c == "{":
            return self.object_(depth)
        for word, val in (("true", True), ("false", False), ("null", None)):
            if s.startswith(word, self.i) and not re.match(r"[A-Za-z0-9_.\-]", s[self.i + len(word) : self.i + len(word) + 1] or " "):
                self.i += len(word)
                return val
        m = _NUMBER.match(s, self.i)
        if m and not re.match(r"[A-Za-z_.]", s[m.end() : m.end() + 1] or " "):
            self.i = m.end()
            return float(m.group()) if "." in m.group() or "e" in m.group().lower() else int(m.group())
        return self.expression()

    def expression(self) -> _Expr:
        """Anything else (a reference, a function call, an operator): captured as text up to the end of the value."""
        s = self.s
        start = self.i
        depth = 0
        while self.i < len(s):
            c = s[self.i]
            if c == '"':
                self.string()
                continue
            if s.startswith("<<", self.i) and _HEREDOC.match(s, self.i):
                self.heredoc()
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and c in ",\n":
                break
            self.i += 1
        text = " ".join(s[start : self.i].split())
        if not text:
            raise self.err("expected a value")
        return _Expr(text)

    def list_(self, depth: int) -> _LList:
        self.i += 1
        items = _LList()
        items.item_lines = []
        while True:
            self.skip()
            if self.i >= len(self.s):
                raise self.err("unterminated [ list")
            if self.s[self.i] == "]":
                self.i += 1
                return items
            items.item_lines.append(self.line())
            items.append(self.value(depth + 1))
            self.skip()
            if self.s[self.i : self.i + 1] == ",":
                self.i += 1

    def object_(self, depth: int) -> dict[str, Any]:
        self.i += 1
        out: dict[str, Any] = {}
        while True:
            self.skip()
            if self.i >= len(self.s):
                raise self.err("unterminated { object")
            c = self.s[self.i]
            if c == "}":
                self.i += 1
                return out
            if c == '"':
                key = self.string()
            elif c == "(":
                key = self.expression().text
            else:
                m = _IDENT.match(self.s, self.i)
                if not m:
                    raise self.err(f"unexpected {c!r} in object")
                key = m.group()
                self.i = m.end()
            self.skip(newlines=False)
            if self.s[self.i : self.i + 1] not in ("=", ":"):
                raise self.err("expected = or : after an object key")
            self.i += 1
            out[key] = self.value(depth + 1)
            self.skip(newlines=False)
            if self.s[self.i : self.i + 1] == ",":
                self.i += 1

    # -- bodies and blocks
    def body(self, depth: int, until_brace: bool) -> _Body:
        if depth > MAX_DEPTH:
            raise self.err("blocks are nested too deeply")
        body = _Body()
        while True:
            self.skip()
            if self.i >= len(self.s):
                if until_brace:
                    raise self.err("unterminated block")
                return body
            if self.s[self.i] == "}":
                if not until_brace:
                    raise self.err("unexpected }")
                self.i += 1
                return body
            self.tick()
            start_line = self.line()
            m = _IDENT.match(self.s, self.i)
            if not m:
                raise self.err(f"unexpected {self.s[self.i]!r}")
            name = m.group()
            self.i = m.end()
            self.skip(newlines=False)
            if self.s[self.i : self.i + 1] == "=" and self.s[self.i : self.i + 2] != "==":
                self.i += 1
                body.attrs[name] = (self.value(), start_line)
                continue
            labels: list[str] = []
            while True:
                self.skip(newlines=False)
                c = self.s[self.i : self.i + 1]
                if c == '"':
                    labels.append(self.string())
                elif c == "{":
                    self.i += 1
                    break
                else:
                    lm = _IDENT.match(self.s, self.i)
                    if not lm:
                        raise self.err(f"expected a block body after {name}")
                    labels.append(lm.group())
                    self.i = lm.end()
            body.blocks.append(_Block(name, labels, self.body(depth + 1, True), start_line))


@dataclass
class _Heredoc:
    text: str
    line: int  # line of the first body line


TF_POLICY_ATTRS = ("policy", "assume_role_policy", "key_policy")


def _to_json_value(value: Any, counter: list[int]) -> Any:
    if isinstance(value, _Expr):
        counter[0] += 1
        return _placeholder(f"expr {value.text}")
    if isinstance(value, _Heredoc):
        return value.text
    if isinstance(value, str):
        counter[0] += "${" in value
        return value
    if isinstance(value, list):
        return [_to_json_value(v, counter) for v in value]
    if isinstance(value, dict):
        return {k: _to_json_value(v, counter) for k, v in value.items()}
    return value


def _hcl_policy_value(out: Extraction, value: Any, line: int, origin: str, data_blocks: set[str]) -> None:
    counter = [0]
    if isinstance(value, _Expr):
        ref = re.fullmatch(r"data\.aws_iam_policy_document\.([A-Za-z0-9_\-]+)\.json", value.text)
        if ref and ref.group(1) in data_blocks:
            return  # that data block is analysed on its own
        out.not_analysed.append(NotAnalysed(origin, line, f"the policy is the expression `{value.text[:60]}`, which is not resolved"))
        return
    if not isinstance(value, (dict, str, _Heredoc)):
        out.not_analysed.append(NotAnalysed(origin, line, "the policy value is not a JSON document"))
        return
    stmt_lines: list[int] = []
    if isinstance(value, dict):
        # The value of `jsonencode({...})` was parsed as an object; its Statement list knows its lines.
        doc: Any = _to_json_value(value, counter)
        stmts = value.get("Statement")
        stmt_lines = list(getattr(stmts, "item_lines", [])) if isinstance(stmts, _LList) else []
        if isinstance(stmts, dict):
            stmt_lines = [line]
    else:
        text = value.text if isinstance(value, _Heredoc) else value
        base = value.line if isinstance(value, _Heredoc) else line
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            out.not_analysed.append(NotAnalysed(origin, line, f"the policy text is not plain JSON ({exc.msg}); template directives are not evaluated"))
            return
        except RecursionError:
            out.not_analysed.append(NotAnalysed(origin, line, "the policy text is nested too deeply to read"))
            return
        counter[0] += text.count("${")
        stmt_lines = [n + base - 1 for n in statement_lines(text)]
    try:
        parse_policy(doc)
    except PolicyValidationError as exc:
        out.not_analysed.append(NotAnalysed(origin, line, f"not a valid policy: {exc}"))
        return
    count = len(doc["Statement"]) if isinstance(doc["Statement"], list) else 1
    if len(stmt_lines) != count:
        stmt_lines = [line] * count
    out.found.append(Found(doc, origin, line, stmt_lines, counter[0]))


def _strings(value: Any, counter: list[int]) -> list[str]:
    value = _to_json_value(value, counter)
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v if isinstance(v, str) else json.dumps(v) for v in value]
    return [str(value)]


def _statement_from_block(block: _Block, counter: list[int]) -> dict[str, Any]:
    attrs = {k: v for k, (v, _) in block.body.attrs.items()}
    stmt: dict[str, Any] = {}
    if "sid" in attrs:
        stmt["Sid"] = _to_json_value(attrs["sid"], counter)
    effect = _to_json_value(attrs.get("effect", "Allow"), counter)
    stmt["Effect"] = effect
    for src, dst in (("actions", "Action"), ("not_actions", "NotAction"), ("resources", "Resource"), ("not_resources", "NotResource")):
        if src in attrs:
            stmt[dst] = _strings(attrs[src], counter)
    for kind, dst in (("principals", "Principal"), ("not_principals", "NotPrincipal")):
        merged: dict[str, list[str]] = {}
        for sub in (b for b in block.body.blocks if b.kind == kind):
            sub_attrs = {k: v for k, (v, _) in sub.body.attrs.items()}
            ptype = _to_json_value(sub_attrs.get("type", "AWS"), counter)
            merged.setdefault(str(ptype), []).extend(_strings(sub_attrs.get("identifiers", []), counter))
        if merged:
            stmt[dst] = "*" if set(merged) == {"*"} else merged
    conditions: dict[str, dict[str, list[str]]] = {}
    for sub in (b for b in block.body.blocks if b.kind == "condition"):
        sub_attrs = {k: v for k, (v, _) in sub.body.attrs.items()}
        test = str(_to_json_value(sub_attrs.get("test", ""), counter))
        variable = str(_to_json_value(sub_attrs.get("variable", ""), counter))
        conditions.setdefault(test, {})[variable] = _strings(sub_attrs.get("values", []), counter)
    if conditions:
        stmt["Condition"] = conditions
    return stmt


def _walk_attrs(body: _Body, found: list[tuple[str, Any, int]]) -> None:
    for name in TF_POLICY_ATTRS:
        if name in body.attrs:
            found.append((name, *body.attrs[name]))
    for block in body.blocks:
        _walk_attrs(block.body, found)


def extract_terraform(text: str) -> Extraction:
    if len(text.encode("utf-8", "ignore")) > MAX_BYTES:
        raise IacError(f"file is larger than {MAX_BYTES // 1000} KB")
    parser = _Hcl(text)
    top = parser.body(0, False)
    out = Extraction("terraform")
    docs = {b.labels[1] for b in top.blocks if b.kind == "data" and len(b.labels) == 2 and b.labels[0] == "aws_iam_policy_document"}
    for block in top.blocks:
        if block.kind == "resource" and len(block.labels) == 2 and block.labels[0].startswith("aws_"):
            rtype, rname = block.labels
            attrs: list[tuple[str, Any, int]] = []
            _walk_attrs(block.body, attrs)
            for attr, value, line in attrs:
                _hcl_policy_value(out, value, line, f"{rtype}.{rname} {attr}", docs)
        elif block.kind == "data" and len(block.labels) == 2 and block.labels[0] == "aws_iam_policy_document":
            _data_document(out, block)
    return out


def _data_document(out: Extraction, block: _Block) -> None:
    origin = f"data.aws_iam_policy_document.{block.labels[1]}"
    for extra in ("source_policy_documents", "override_policy_documents", "source_json", "override_json"):
        if extra in block.body.attrs:
            out.not_analysed.append(NotAnalysed(origin, block.line, f"uses {extra}, so the merged policy is not analysed"))
            return
    counter = [0]
    statements = [b for b in block.body.blocks if b.kind == "statement"]
    dynamic = [b for b in block.body.blocks if b.kind == "dynamic"]
    if dynamic:
        out.not_analysed.append(NotAnalysed(origin, dynamic[0].line, "contains a dynamic block, which is not expanded"))
        return
    if not statements:
        out.not_analysed.append(NotAnalysed(origin, block.line, "has no statement blocks"))
        return
    inner_dynamic = [b for s in statements for b in s.body.blocks if b.kind == "dynamic"]
    if inner_dynamic:
        out.not_analysed.append(NotAnalysed(origin, inner_dynamic[0].line, "contains a dynamic block, which is not expanded"))
        return
    doc = {"Version": "2012-10-17", "Statement": [_statement_from_block(s, counter) for s in statements]}
    try:
        parse_policy(doc)
    except PolicyValidationError as exc:
        out.not_analysed.append(NotAnalysed(origin, block.line, f"not a valid policy: {exc}"))
        return
    out.found.append(Found(doc, origin, block.line, [s.line for s in statements], counter[0]))


# ------------------------------------------------------------------------------------------------ entry point


def extract(path: str, text: str) -> Extraction | None:
    """Pick the reader from the file name. None means "not an infrastructure file; treat it as a plain policy"."""
    lower = path.lower()
    if lower.endswith(".tf"):
        return extract_terraform(text)
    if lower.endswith((".yaml", ".yml", ".template", ".json")):
        if lower.endswith(".json") and not looks_like_cloudformation(text):
            return None
        return extract_cloudformation(text)
    return None
