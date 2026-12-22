"""Sigma rule evaluation against extracted Windows Event Log fields.

Scope, stated precisely so nobody assumes more than this actually does:
supports named `detection` blocks (dict = AND across fields, list of dicts =
OR), field modifiers `|contains`/`|startswith`/`|endswith`/`|re`, value lists
(OR), and a `condition` string combining block names with `and`/`or`/`not`/
parentheses plus the `1 of x*` / `any of x*` / `all of x*` quantifier forms.

Not supported: aggregation functions (`count()`, `near`, timeframes),
field-to-field comparisons, or the full Sigma correlation-rule spec. A Sigma
rule using those constructs will simply never match here -- this is a real,
useful subset, not the complete language.

Rules are stored in db.models.SigmaRule and managed from the Management
page. Compiled/parsed rule set is cached in memory (same pattern as
core/exclusion_engine.py and core/yara_engine.py) and invalidated on any
rule CRUD.
"""
import ast
import fnmatch
import re
import threading
from typing import Any, Dict, List, Optional

from core.utils import compile_untrusted_regex

_lock = threading.Lock()
_cache: Optional[List["CompiledSigmaRule"]] = None
_generation = 0

_SUPPORTED_MATCH_MODIFIERS = {"contains", "startswith", "endswith", "re"}
_MAX_SIGMA_REGEX_LEN = 500


def invalidate():
    global _cache, _generation
    with _lock:
        _cache = None
        _generation += 1


def _compile_field_spec(field: str, rule_value: Any):
    """Parse a Sigma field key (supporting chained modifiers such as
    `CommandLine|contains|all`) and pre-compile any `|re` patterns once."""
    parts = str(field).split("|")
    base_field = parts[0]
    raw_mods = [p.strip().lower() for p in parts[1:] if p.strip()]
    require_all = "all" in raw_mods
    match_mod = None
    for m in raw_mods:
        if m in _SUPPORTED_MATCH_MODIFIERS:
            match_mod = m

    raw_values = rule_value if isinstance(rule_value, list) else [rule_value]
    if match_mod == "re":
        compiled_values = []
        for v in raw_values:
            s = str(v)
            compiled_values.append(compile_untrusted_regex(s, max_len=_MAX_SIGMA_REGEX_LEN))
    else:
        compiled_values = [str(v).lower() for v in raw_values]

    return (base_field, match_mod, require_all, compiled_values)


def _compile_block(block: Any):
    """Pre-compile a detection block (dict or list of dicts) into a fast
    internal representation with pre-compiled regexes and parsed modifiers."""
    if isinstance(block, list):
        return ("or_list", [_compile_block(b) for b in block])
    if isinstance(block, dict):
        return ("and_dict", [_compile_field_spec(k, v) for k, v in block.items()])
    return ("invalid", None)


def _compiled_value_matches(event_value: Any, match_mod: Optional[str], require_all: bool, compiled_values: List[Any]) -> bool:
    if event_value is None or not compiled_values:
        return False
    ev = str(event_value)
    ev_lower = ev.lower()

    def _single_match(v: Any) -> bool:
        if match_mod == "re":
            return v is not None and bool(v.search(ev))
        if match_mod == "contains":
            return v in ev_lower
        if match_mod == "startswith":
            return ev_lower.startswith(v)
        if match_mod == "endswith":
            return ev_lower.endswith(v)
        return ev_lower == v

    if require_all:
        return all(_single_match(v) for v in compiled_values)
    return any(_single_match(v) for v in compiled_values)


def _compiled_block_matches(compiled_block: Any, event_fields: Dict[str, Any]) -> bool:
    kind, payload = compiled_block
    if kind == "or_list":
        return any(_compiled_block_matches(b, event_fields) for b in payload)
    if kind == "and_dict":
        for base_field, match_mod, require_all, compiled_values in payload:
            if not _compiled_value_matches(event_fields.get(base_field), match_mod, require_all, compiled_values):
                return False
        return True
    return False


def _is_safe_bool_expr(node: ast.AST) -> bool:
    """Restricts the compiled condition AST to boolean logic only (BoolOp,
    Not, bare Name, bare bool Constant)."""
    if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
        return all(_is_safe_bool_expr(v) for v in node.values)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _is_safe_bool_expr(node.operand)
    if isinstance(node, ast.Name):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return True
    return False


def _eval_bool_ast(node: ast.AST, env: Dict[str, bool]) -> bool:
    """Recursively evaluate a validated boolean AST without calling eval()."""
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            return all(_eval_bool_ast(v, env) for v in node.values)
        if isinstance(node.op, ast.Or):
            return any(_eval_bool_ast(v, env) for v in node.values)
        return False
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return not _eval_bool_ast(node.operand, env)
    if isinstance(node, ast.Name):
        return bool(env.get(node.id, False))
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return False


class CompiledSigmaRule:
    def __init__(self, rule_id: str, name: str, detection: Dict[str, Any]):
        self.rule_id = rule_id
        self.name = name
        self.detection = detection
        self.condition = str(detection.get("condition") or "").strip()
        self.block_names = [k for k in detection.keys() if k != "condition"]
        # Map arbitrary block names (including hyphenated ones like
        # `selection-1`) to guaranteed-valid, non-colliding Python identifiers.
        self._name_to_id = {bname: f"__sigma_blk_{idx}__" for idx, bname in enumerate(self.block_names)}
        self._compiled_blocks = {
            self._name_to_id[bname]: _compile_block(detection[bname])
            for bname in self.block_names
        }
        self._condition_ast = self._parse_condition_ast()

    def _resolve_quantifiers(self, expr: str) -> str:
        def repl(pattern: str, all_of: bool) -> str:
            if pattern == "them":
                matched = list(self.block_names)
            else:
                matched = [b for b in self.block_names if fnmatch.fnmatch(b, pattern)]
            if not matched:
                return "False"
            joiner = " and " if all_of else " or "
            return "(" + joiner.join(self._name_to_id[b] for b in matched) + ")"

        expr = re.sub(
            r"\b(?:1|any)\s+of\s+([A-Za-z0-9_*-]+)",
            lambda m: repl(m.group(1), False),
            expr,
        )
        expr = re.sub(
            r"\ball\s+of\s+([A-Za-z0-9_*-]+)",
            lambda m: repl(m.group(1), True),
            expr,
        )
        return expr

    def _parse_condition_ast(self) -> Optional[ast.AST]:
        if not self.block_names or not self.condition:
            return None
        expr = self._resolve_quantifiers(self.condition)
        sorted_names = sorted(self.block_names, key=len, reverse=True)
        block_re = re.compile(
            r"(?<![A-Za-z0-9_-])(?:" + "|".join(re.escape(b) for b in sorted_names) + r")(?![A-Za-z0-9_-])"
        )
        expr = block_re.sub(lambda m: self._name_to_id[m.group(0)], expr)
        try:
            tree = ast.parse(expr, mode="eval")
        except SyntaxError:
            return None
        if not _is_safe_bool_expr(tree.body):
            return None
        return tree.body

    def evaluate(self, event_fields: Dict[str, Any]) -> bool:
        if not self.block_names:
            return False

        if not self.condition:
            # Sigma default with no explicit condition: match if the single
            # block present matches.
            if len(self.block_names) == 1:
                only_id = self._name_to_id[self.block_names[0]]
                return _compiled_block_matches(self._compiled_blocks[only_id], event_fields)
            return False

        if self._condition_ast is None:
            return False

        block_results = {
            safe_id: _compiled_block_matches(cblock, event_fields)
            for safe_id, cblock in self._compiled_blocks.items()
        }
        return _eval_bool_ast(self._condition_ast, block_results)


def _load_active_rules() -> List[CompiledSigmaRule]:
    import yaml
    from core.utils import get_all_tools_dirs
    from db.database import get_session
    from db.models import SigmaRule

    compiled: List[CompiledSigmaRule] = []
    seen_titles = set()
    with get_session() as session:
        rows = session.query(SigmaRule).filter(SigmaRule.is_active == True).all()  # noqa: E712
        for row in rows:
            try:
                parsed = yaml.safe_load(row.rule_yaml)
                detection = parsed.get("detection") if isinstance(parsed, dict) else None
                if not isinstance(detection, dict):
                    continue
                compiled.append(CompiledSigmaRule(row.rule_id, row.name, detection))
                seen_titles.add((row.name or "").strip().lower())
            except Exception:
                continue

    # Also auto-load bundled offline Sigma rule packs from tools/sigma_rules/
    # (e.g. sigmahq_windows_core.yml) so Sigma detection works out-of-the-box
    # even before an admin manually imports them into the DB.
    for sdir in get_all_tools_dirs("sigma_rules"):
        for yml_path in sorted(sdir.rglob("*")):
            if yml_path.suffix.lower() not in (".yml", ".yaml") or not yml_path.is_file():
                continue
            try:
                text = yml_path.read_text(encoding="utf-8", errors="replace")
                for idx, doc in enumerate(yaml.safe_load_all(text)):
                    if not isinstance(doc, dict):
                        continue
                    detection = doc.get("detection")
                    if not isinstance(detection, dict):
                        continue
                    title = str(doc.get("title") or f"{yml_path.stem}_{idx}").strip()
                    tkey = title.lower()
                    if tkey in seen_titles:
                        continue
                    seen_titles.add(tkey)
                    rid = str(doc.get("id") or f"pack:{yml_path.stem}:{idx}")
                    compiled.append(CompiledSigmaRule(rid, title, detection))
            except Exception:
                continue

    return compiled


def get_compiled_rules() -> List[CompiledSigmaRule]:
    global _cache
    with _lock:
        if _cache is not None:
            return _cache
        gen = _generation
    loaded = _load_active_rules()
    with _lock:
        if _cache is None and _generation == gen:
            _cache = loaded
            return _cache
        if _cache is not None:
            return _cache
    return loaded


def evaluate_event(event_fields: Dict[str, Any]) -> List[Dict[str, str]]:
    matches = []
    for rule in get_compiled_rules():
        try:
            if rule.evaluate(event_fields):
                matches.append({"rule_id": rule.rule_id, "rule_name": rule.name})
        except Exception:
            continue
    return matches


def test_rule(rule_yaml: str, sample_fields: Dict[str, Any]) -> Dict[str, Any]:
    """Dry-run for the Management page's 'test before saving' action."""
    import yaml
    try:
        parsed = yaml.safe_load(rule_yaml)
    except yaml.YAMLError as e:
        return {"matches": False, "error": f"Invalid YAML: {e}"}
    detection = parsed.get("detection") if isinstance(parsed, dict) else None
    if not isinstance(detection, dict):
        return {"matches": False, "error": "No 'detection' block found in rule YAML."}
    rule = CompiledSigmaRule("test", "test", detection)
    return {"matches": rule.evaluate(sample_fields)}
