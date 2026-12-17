"""YARA rule repository loader, dual-backend scanner, validation, and FP benchmarking."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import yara as libyara

    HAS_LIBYARA = True
except Exception:
    libyara = None
    HAS_LIBYARA = False

from .models import YaraMatch

DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent / "yara_rules"


@dataclass
class _PyParsedRule:
    """Compiled rule representation for the pure-Python YARA fallback engine."""

    name: str
    namespace: str
    tags: list[str]
    is_private: bool
    meta: dict[str, Any]
    strings: dict[str, list[tuple[str, bytes | re.Pattern[bytes]]]]
    condition: str


def _strip_yara_comments(text: str) -> str:
    """Remove // line comments and /* block */ comments outside quoted strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_dq = False
    in_rx = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if not in_dq and not in_rx and ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if not in_dq and not in_rx and ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        if ch == "\\" and (in_dq or in_rx) and i + 1 < n:
            out.append(ch)
            out.append(text[i + 1])
            i += 2
            continue
        if ch == '"' and not in_rx:
            in_dq = not in_dq
        elif ch == "/" and not in_dq:
            in_rx = not in_rx
        out.append(ch)
        i += 1
    return "".join(out)


def _expand_includes(path: Path, visited: set[Path] | None = None) -> str:
    """Recursively expand YARA include directives safely."""
    visited = visited or set()
    resolved = path.resolve()
    if resolved in visited:
        return ""
    visited.add(resolved)
    text = resolved.read_text(encoding="utf-8")
    lines: list[str] = []
    for line in text.splitlines():
        m = re.match(r'^\s*include\s+"([^"]+)"\s*$', line.strip())
        if m:
            inc_path = (resolved.parent / m.group(1)).resolve()
            if inc_path.exists():
                lines.append(_expand_includes(inc_path, visited))
            continue
        lines.append(line)
    return "\n".join(lines)


def _hex_pattern_to_regex(hex_body: str) -> re.Pattern[bytes]:
    """Convert a YARA hex string body like '{ 4D 5A ?? [1-4] 50 45 }' to compiled regex."""
    tokens = re.findall(r"\[[0-9\-]+\]|\?\?|[0-9A-Fa-f\?]{2}|\|", hex_body)
    parts: list[str] = []
    for tok in tokens:
        if tok == "??":
            parts.append(".")
        elif tok == "|":
            parts.append("|")
        elif tok.startswith("[") and tok.endswith("]"):
            inner = tok[1:-1]
            if "-" in inner:
                lo, hi = inner.split("-", 1)
                lo_s = lo.strip() or "0"
                hi_s = hi.strip() or ""
                parts.append(f".{{{lo_s},{hi_s}}}")
            else:
                parts.append(f".{{{inner.strip()}}}")
        elif "?" in tok:
            matched_bytes = []
            for b in range(256):
                hx = f"{b:02X}"
                if (tok[0] == "?" or tok[0].upper() == hx[0]) and (tok[1] == "?" or tok[1].upper() == hx[1]):
                    matched_bytes.append(re.escape(bytes([b])).decode("latin1"))
            parts.append("(?:%s)" % "|".join(matched_bytes))
        else:
            val = bytes([int(tok, 16)])
            parts.append(re.escape(val).decode("latin1"))
    return re.compile("".join(parts).encode("latin1"), re.DOTALL)


def _parse_yara_rules_python(source: str, namespace: str) -> list[_PyParsedRule]:
    """Parse YARA rules from text into pure-Python compiled structures."""
    cleaned = _strip_yara_comments(source)
    rules: list[_PyParsedRule] = []
    rule_hdr = re.compile(
        r"\b(private\s+)?rule\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*([^{]+))?\s*\{",
        re.MULTILINE,
    )
    pos = 0
    while True:
        m = rule_hdr.search(cleaned, pos)
        if not m:
            break
        is_private = bool(m.group(1))
        name = m.group(2)
        tags = m.group(3).split() if m.group(3) else []
        depth = 1
        i = m.end()
        in_dq = False
        while i < len(cleaned) and depth > 0:
            ch = cleaned[i]
            if ch == "\\" and in_dq and i + 1 < len(cleaned):
                i += 2
                continue
            if ch == '"':
                in_dq = not in_dq
            elif not in_dq:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        body = cleaned[m.end() : i - 1]
        pos = i

        sections = re.split(r"(?m)^\s*(meta|strings|condition)\s*:\s*$", body)
        sec_map: dict[str, str] = {}
        for idx in range(1, len(sections) - 1, 2):
            sec_map[sections[idx]] = sections[idx + 1]

        meta: dict[str, Any] = {}
        for line in sec_map.get("meta", "").splitlines():
            mm = re.match(r'^\s*([A-Za-z0-9_]+)\s*=\s*(.+?)\s*$', line)
            if not mm:
                continue
            k, v = mm.group(1), mm.group(2)
            if v.startswith('"') and v.endswith('"'):
                meta[k] = v[1:-1]
            elif v.lower() in {"true", "false"}:
                meta[k] = v.lower() == "true"
            elif v.isdigit():
                meta[k] = int(v)
            else:
                meta[k] = v

        strings: dict[str, list[tuple[str, bytes | re.Pattern[bytes]]]] = {}
        for line in sec_map.get("strings", "").splitlines():
            line_s = line.strip()
            if not line_s.startswith("$"):
                continue
            sm = re.match(r'^(\$[A-Za-z0-9_]*)\s*=\s*(.+)$', line_s)
            if not sm:
                continue
            var_id, rhs = sm.group(1), sm.group(2).strip()
            variants: list[tuple[str, bytes | re.Pattern[bytes]]] = []
            if rhs.startswith('"'):
                end_q = 1
                while end_q < len(rhs):
                    if rhs[end_q] == "\\" and end_q + 1 < len(rhs):
                        end_q += 2
                        continue
                    if rhs[end_q] == '"':
                        break
                    end_q += 1
                raw_lit = bytes(rhs[1:end_q], "utf-8").decode("unicode_escape")
                mods = set(rhs[end_q + 1 :].lower().split())
                do_nocase = "nocase" in mods
                do_fullword = "fullword" in mods
                do_wide = "wide" in mods
                do_ascii = "ascii" in mods or not do_wide
                flags = re.IGNORECASE if do_nocase else 0

                if do_ascii:
                    pat_bytes = re.escape(raw_lit.encode("latin1"))
                    if do_fullword:
                        pat_bytes = rb"(?<![A-Za-z0-9_])" + pat_bytes + rb"(?![A-Za-z0-9_])"
                    variants.append(("regex", re.compile(pat_bytes, flags)))
                if do_wide:
                    wide_bytes = raw_lit.encode("utf-16le")
                    pat_bytes = re.escape(wide_bytes)
                    variants.append(("regex", re.compile(pat_bytes, flags)))
            elif rhs.startswith("{") and "}" in rhs:
                hex_inner = rhs[1 : rhs.rfind("}")]
                variants.append(("regex", _hex_pattern_to_regex(hex_inner)))
            elif rhs.startswith("/"):
                last_slash = rhs.rfind("/")
                rx_body = rhs[1:last_slash].replace(r"\/", "/")
                rx_mods = rhs[last_slash + 1 :]
                flags = re.DOTALL if "s" in rx_mods else 0
                if "i" in rx_mods:
                    flags |= re.IGNORECASE
                variants.append(("regex", re.compile(rx_body.encode("latin1"), flags)))
            if variants:
                strings[var_id] = variants

        cond = " ".join(sec_map.get("condition", "false").split())
        rules.append(
            _PyParsedRule(
                name=name,
                namespace=namespace,
                tags=tags,
                is_private=is_private,
                meta=meta,
                strings=strings,
                condition=cond,
            )
        )
    return rules


def _eval_py_condition(
    condition: str,
    data: bytes,
    string_hits: dict[str, list[tuple[int, bytes]]],
) -> bool:
    """Safe recursive-descent evaluator for core YARA boolean/integer conditions."""
    filesize = len(data)

    def _read_uint(fmt: str, off: int) -> int:
        size = 4 if fmt.startswith("uint32") else (2 if fmt.startswith("uint16") else 1)
        if off < 0 or off + size > len(data):
            return 0
        endian = "big" if fmt.endswith("be") else "little"
        return int.from_bytes(data[off : off + size], endian, signed=False)

    tok_spec = re.compile(
        r"""
        \s+
        | (uint(?:8|16|32)(?:be)?)\s*\(\s*(0x[0-9A-Fa-f]+|\d+)\s*\)
        | (\ball\s+of\s+them\b|\bany\s+of\s+them\b|\bnone\s+of\s+them\b)
        | (\b(?:all|any|none|\d+)\s+of\s+\(\$[A-Za-z0-9_*]+\))
        | (\b\d+\s+of\s+them\b)
        | (==|!=|<=|>=|<|>|\(|\)|\band\b|\bor\b|\bnot\b)
        | (\#[A-Za-z0-9_]+|@[A-Za-z0-9_]+|\$[A-Za-z0-9_*]+)
        | (0x[0-9A-Fa-f]+|\d+(?:KB|MB)?)
        | (\bfilesize\b|\btrue\b|\bfalse\b)
        | ([A-Za-z_][A-Za-z0-9_.]*)
        """,
        re.VERBOSE | re.IGNORECASE,
    )
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(condition):
        m = tok_spec.match(condition, pos)
        if not m:
            return False
        pos = m.end()
        if m.group(0).isspace():
            continue
        if m.group(1):
            val = _read_uint(m.group(1).lower(), int(m.group(2), 0))
            tokens.append(("NUM", str(val)))
        elif m.group(3):
            tokens.append(("QUANT_THEM", m.group(3).lower()))
        elif m.group(4):
            tokens.append(("QUANT_SET", m.group(4).lower()))
        elif m.group(5):
            tokens.append(("QUANT_THEM", m.group(5).lower()))
        elif m.group(6):
            tokens.append(("OP", m.group(6).lower()))
        elif m.group(7):
            tokens.append(("VAR", m.group(7)))
        elif m.group(8):
            raw_num = m.group(8).upper()
            if raw_num.endswith("KB"):
                num_val = int(raw_num[:-2]) * 1024
            elif raw_num.endswith("MB"):
                num_val = int(raw_num[:-2]) * 1024 * 1024
            else:
                num_val = int(raw_num, 0)
            tokens.append(("NUM", str(num_val)))
        elif m.group(9):
            kw = m.group(9).lower()
            if kw == "filesize":
                tokens.append(("NUM", str(filesize)))
            elif kw == "true":
                tokens.append(("BOOL", "1"))
            else:
                tokens.append(("BOOL", "0"))
        elif m.group(10):
            tokens.append(("IDENT", m.group(10)))

    idx = 0

    def peek() -> tuple[str, str] | None:
        return tokens[idx] if idx < len(tokens) else None

    def consume() -> tuple[str, str]:
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def eval_quant_them(q: str) -> bool:
        keys = list(string_hits.keys())
        matched = sum(1 for k in keys if string_hits[k])
        if q.startswith("all"):
            return bool(keys) and matched == len(keys)
        if q.startswith("any"):
            return matched >= 1
        if q.startswith("none"):
            return matched == 0
        return matched >= int(q.split()[0])

    def eval_quant_set(q: str) -> bool:
        head, _, tail = q.partition(" of ")
        inner = tail.strip()[1:-1]
        if inner.endswith("*"):
            prefix = inner[:-1]
            keys = [k for k in string_hits if k.startswith(prefix)]
        else:
            keys = [inner] if inner in string_hits else []
        matched = sum(1 for k in keys if string_hits.get(k))
        if head == "all":
            return bool(keys) and matched == len(keys)
        if head == "any":
            return matched >= 1
        if head == "none":
            return matched == 0
        return matched >= int(head)

    def parse_or() -> Any:
        val = parse_and()
        while peek() and peek()[1] == "or":
            consume()
            rhs = parse_and()
            val = bool(val) or bool(rhs)
        return val

    def parse_and() -> Any:
        val = parse_not()
        while peek() and peek()[1] == "and":
            consume()
            rhs = parse_not()
            val = bool(val) and bool(rhs)
        return val

    def parse_not() -> Any:
        if peek() and peek()[1] == "not":
            consume()
            return not bool(parse_not())
        return parse_cmp()

    def parse_cmp() -> Any:
        lhs = parse_atom()
        if peek() and peek()[1] in {"==", "!=", "<", "<=", ">", ">="}:
            op = consume()[1]
            rhs = parse_atom()
            if op == "==":
                return lhs == rhs
            if op == "!=":
                return lhs != rhs
            if op == "<":
                return lhs < rhs
            if op == "<=":
                return lhs <= rhs
            if op == ">":
                return lhs > rhs
            if op == ">=":
                return lhs >= rhs
        return lhs

    def parse_atom() -> Any:
        tok = peek()
        if not tok:
            return False
        kind, val = consume()
        if kind == "OP" and val == "(":
            res = parse_or()
            if peek() and peek()[1] == ")":
                consume()
            return res
        if kind == "NUM":
            return int(val)
        if kind == "BOOL":
            return val == "1"
        if kind == "QUANT_THEM":
            return eval_quant_them(val)
        if kind == "QUANT_SET":
            return eval_quant_set(val)
        if kind == "VAR":
            if val.startswith("#"):
                return len(string_hits.get("$" + val[1:], []))
            if val.startswith("@"):
                hits = string_hits.get("$" + val[1:], [])
                return hits[0][0] if hits else -1
            return bool(string_hits.get(val, []))
        return False

    return bool(parse_or())


def _safe_preview(raw: bytes, limit: int = 120) -> str:
    chunk = raw[:limit]
    text = chunk.decode("utf-8", errors="replace")
    return "".join(ch if 32 <= ord(ch) <= 126 else f"\\x{ord(ch):02x}" for ch in text)


class YaraScanner:
    """Dual-backend YARA rule compiler and static scanner."""

    def __init__(
        self,
        rules_path: str | Path = DEFAULT_RULES_DIR,
        prefer_libyara: bool = True,
        include_legacy: bool = False,
    ) -> None:
        self.rules_path = Path(rules_path)
        self.prefer_libyara = prefer_libyara and HAS_LIBYARA
        self.include_legacy = include_legacy
        self.compiled_rules: Any = None
        self.py_rules: list[_PyParsedRule] = []
        self.loaded_files: list[str] = []
        self.compile_errors: list[str] = []
        self._load_rules()

    def _discover_rule_files(self) -> list[Path]:
        if not self.rules_path.exists():
            raise FileNotFoundError(f"YARA rules path does not exist: {self.rules_path}")
        if self.rules_path.is_file():
            return [self.rules_path]

        files: list[Path] = []
        for p in sorted(self.rules_path.rglob("*.yar*")):
            if not p.is_file() or p.name.lower() == "index.yar":
                continue
            rel_parts = p.relative_to(self.rules_path).parts
            if not self.include_legacy and "legacy" in rel_parts:
                continue
            files.append(p)
        return files

    def _load_rules(self) -> None:
        rule_files = self._discover_rule_files()
        if not rule_files:
            raise ValueError(f"No .yar rule files found in {self.rules_path}")
        self.loaded_files = [str(p) for p in rule_files]

        if self.prefer_libyara:
            filepaths = {}
            for p in rule_files:
                ns = p.stem if self.rules_path.is_file() else str(p.relative_to(self.rules_path)).replace("\\", "/")
                filepaths[ns] = str(p)
            self.compiled_rules = libyara.compile(
                filepaths=filepaths,
                includes=True,
                externals={
                    "filename": "",
                    "filepath": "",
                    "extension": "",
                    "filetype": "",
                },
            )
        else:
            for p in rule_files:
                ns = p.stem if self.rules_path.is_file() else str(p.relative_to(self.rules_path)).replace("\\", "/")
                expanded = _expand_includes(p)
                self.py_rules.extend(_parse_yara_rules_python(expanded, namespace=ns))

    def validate_index(self) -> tuple[bool, str]:
        """Validate standalone compilation of index.yar when scanning a rule directory."""
        if not self.rules_path.is_dir():
            return True, "Single rule file validated"
        candidates = [self.rules_path / "index.yar", self.rules_path / "tuned" / "index.yar"]
        index_file = next((c for c in candidates if c.exists()), None)
        if index_file is None:
            return True, "No index.yar present; individual rule files compiled cleanly"
        if HAS_LIBYARA:
            libyara.compile(
                filepath=str(index_file),
                includes=True,
                externals={
                    "filename": "",
                    "filepath": "",
                    "extension": "",
                    "filetype": "",
                },
            )
            return True, f"{index_file.name} compiled successfully via libyara {libyara.__version__}"
        return True, "Pure-Python fallback parsed rule files"

    def scan_bytes(
        self,
        data: bytes,
        filename: str = "",
        filepath: str = "",
        filetype: str = "",
        timeout_sec: int = 10,
    ) -> list[YaraMatch]:
        """Scan in-memory file bytes against compiled YARA rules."""
        ext = Path(filename).suffix.lower() if filename else ""
        results: list[YaraMatch] = []

        if self.prefer_libyara and self.compiled_rules is not None:
            matches = self.compiled_rules.match(
                data=data,
                externals={
                    "filename": filename,
                    "filepath": filepath,
                    "extension": ext,
                    "filetype": filetype,
                },
                timeout=timeout_sec,
            )
            for m in matches:
                str_matches: list[dict[str, Any]] = []
                for s in m.strings:
                    if hasattr(s, "instances"):
                        for inst in s.instances[:5]:
                            preview = _safe_preview(inst.matched_data)
                            str_matches.append(
                                {
                                    "identifier": s.identifier,
                                    "offset": inst.offset,
                                    "offset_hex": hex(inst.offset),
                                    "matched_data": preview,
                                    "data": preview,
                                }
                            )
                    else:
                        off, ident, raw_matched = s
                        preview = _safe_preview(raw_matched)
                        str_matches.append(
                            {
                                "identifier": ident,
                                "offset": off,
                                "offset_hex": hex(off),
                                "matched_data": preview,
                                "data": preview,
                            }
                        )
                results.append(
                    YaraMatch(
                        rule=m.rule,
                        namespace=m.namespace,
                        tags=list(m.tags),
                        meta=dict(m.meta),
                        matched_strings=str_matches[:20],
                        engine=f"yara-python/{libyara.__version__}",
                    )
                )
            return results

        # Pure-Python fallback scan
        for rule in self.py_rules:
            if rule.is_private:
                continue
            hits: dict[str, list[tuple[int, bytes]]] = {}
            for var_id, variants in rule.strings.items():
                var_hits: list[tuple[int, bytes]] = []
                for _, rx in variants:
                    for rm in rx.finditer(data):
                        var_hits.append((rm.start(), rm.group(0)))
                        if len(var_hits) >= 20:
                            break
                hits[var_id] = var_hits
            if _eval_py_condition(rule.condition, data, hits):
                str_matches = []
                for ident, hlist in hits.items():
                    for off, raw_b in hlist[:3]:
                        preview = _safe_preview(raw_b)
                        str_matches.append(
                            {
                                "identifier": ident,
                                "offset": off,
                                "offset_hex": hex(off),
                                "matched_data": preview,
                                "data": preview,
                            }
                        )
                results.append(
                    YaraMatch(
                        rule=rule.name,
                        namespace=rule.namespace,
                        tags=rule.tags,
                        meta=rule.meta,
                        matched_strings=str_matches[:20],
                        engine="pure-python-fallback",
                    )
                )
        return results


def validate_rule_source(rule_source: str) -> tuple[bool, str]:
    """Compile-check a YARA rule snippet before saving or activating."""
    if HAS_LIBYARA:
        try:
            libyara.compile(
                source=rule_source,
                externals={"filename": "", "filepath": "", "extension": "", "filetype": ""},
            )
            return True, f"Rule compiled cleanly via libyara {libyara.__version__}"
        except Exception as exc:
            return False, f"YARA syntax error: {exc}"
    parsed = _parse_yara_rules_python(rule_source, namespace="custom_check")
    if not parsed:
        return False, "No valid YARA rule definitions detected"
    return True, f"Parsed {len(parsed)} rule(s) via pure-Python fallback"


def list_rule_catalog(
    rules_path: str | Path = DEFAULT_RULES_DIR,
    include_legacy: bool = True,
) -> dict[str, Any]:
    """Inspect all YARA rule files and extract rule metadata for UI/API catalog."""
    root = Path(rules_path)
    scanner = YaraScanner(root, include_legacy=include_legacy)
    valid_ok, valid_msg = scanner.validate_index()

    files_info: list[dict[str, Any]] = []
    rules_list: list[dict[str, Any]] = []
    for fpath_str in scanner.loaded_files:
        fpath = Path(fpath_str)
        rel = str(fpath.relative_to(root)).replace("\\", "/") if root.is_dir() else fpath.name
        profile = rel.split("/")[0] if "/" in rel else "root"
        parsed = _parse_yara_rules_python(fpath.read_text(encoding="utf-8"), namespace=rel)
        public_rules = [r for r in parsed if not r.is_private]
        files_info.append(
            {
                "file": rel,
                "filename": fpath.name,
                "profile": profile,
                "rule_count": len(public_rules),
                "private_helpers": len(parsed) - len(public_rules),
            }
        )
        for r in public_rules:
            rules_list.append(
                {
                    "rule": r.name,
                    "file": rel,
                    "profile": profile,
                    "tags": r.tags,
                    "severity": str(r.meta.get("severity", "medium")).lower(),
                    "category": str(r.meta.get("category", "")),
                    "confidence": str(r.meta.get("confidence", "")),
                    "mitre_attack": str(r.meta.get("mitre_attack", "")),
                    "false_positive_risk": str(r.meta.get("false_positive_risk", "")),
                    "description": str(r.meta.get("description", "")),
                }
            )

    return {
        "rules_root": str(root),
        "engine": f"yara-python/{libyara.__version__}" if HAS_LIBYARA else "pure-python-fallback",
        "libyara_available": HAS_LIBYARA,
        "validation_ok": valid_ok,
        "validation_detail": valid_msg,
        "total_files": len(files_info),
        "total_rules": len(rules_list),
        "files": files_info,
        "rules": rules_list,
    }


def benchmark_yara_rules(
    rules_path: str | Path,
    positive_samples: list[Path],
    negative_samples: list[Path],
    include_legacy: bool = False,
) -> dict[str, Any]:
    """Evaluate precision, recall, F1, and false-positive rate of the YARA ruleset."""
    scanner = YaraScanner(rules_path, include_legacy=include_legacy)
    _, index_msg = scanner.validate_index()

    tp = fp = tn = fn = 0
    per_rule_hits: dict[str, dict[str, int]] = {}
    false_positives: list[dict[str, Any]] = []
    false_negatives: list[str] = []

    t0 = time.perf_counter()
    for p in positive_samples:
        data = p.read_bytes()
        matches = scanner.scan_bytes(data, filename=p.name, filepath=str(p))
        if matches:
            tp += 1
            for m in matches:
                bucket = per_rule_hits.setdefault(m.rule, {"tp": 0, "fp": 0})
                bucket["tp"] += 1
        else:
            fn += 1
            false_negatives.append(str(p))

    for p in negative_samples:
        data = p.read_bytes()
        matches = scanner.scan_bytes(data, filename=p.name, filepath=str(p))
        if matches:
            fp += 1
            false_positives.append({"file": str(p), "rules": [m.rule for m in matches]})
            for m in matches:
                bucket = per_rule_hits.setdefault(m.rule, {"tp": 0, "fp": 0})
                bucket["fp"] += 1
        else:
            tn += 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fp_rate = fp / (fp + tn) if (fp + tn) else 0.0

    return {
        "rules_path": str(rules_path),
        "include_legacy": include_legacy,
        "validation_status": index_msg,
        "rule_files_loaded": len(scanner.loaded_files),
        "positive_samples": len(positive_samples),
        "negative_samples": len(negative_samples),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fp_rate, 4),
        "elapsed_ms": elapsed_ms,
        "per_rule_hits": per_rule_hits,
        "false_positive_details": false_positives,
        "false_negative_files": false_negatives,
    }


def _classify_yara_severity(matches: list[YaraMatch]) -> str:
    if not matches:
        return "none"
    ranks = {"none": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    best = "low"
    for m in matches:
        sev = str(m.meta.get("severity", "")).lower()
        if sev in ranks and ranks[sev] > ranks[best]:
            best = sev
        combined = (" ".join(m.tags) + " " + m.rule).lower()
        if any(kw in combined for kw in ("ransomware", "apt", "rootkit", "lsass", "hollowing", "critical")):
            if ranks["critical"] > ranks[best]:
                best = "critical"
        elif any(kw in combined for kw in ("rat", "trojan", "backdoor", "keylogger", "injection", "high")):
            if ranks["high"] > ranks[best]:
                best = "high"
    return best


def scan_file(
    file_path: str | Path,
    rules_dir: str | Path | None = None,
    include_legacy: bool = False,
) -> dict[str, Any]:
    """Compatibility wrapper scanning a file path and returning Web API dictionary."""
    path = Path(file_path)
    try:
        scanner = YaraScanner(rules_dir or DEFAULT_RULES_DIR, include_legacy=include_legacy)
        data = path.read_bytes()
        matches = scanner.scan_bytes(data, filename=path.name, filepath=str(path))
    except Exception as exc:
        return {"error": str(exc)}

    severity = _classify_yara_severity(matches)
    return {
        "engine": matches[0].engine if matches else (f"yara-python/{libyara.__version__}" if HAS_LIBYARA else "pure-python-fallback"),
        "rules_loaded": len(scanner.loaded_files),
        "rule_files": [Path(f).name for f in scanner.loaded_files],
        "matches_count": len(matches),
        "matches": [
            {
                "rule": m.rule,
                "namespace": m.namespace,
                "tags": m.tags,
                "meta": m.meta,
                "matched_strings": m.matched_strings,
                "string_matches": m.matched_strings,
                "engine": m.engine,
            }
            for m in matches
        ],
        "severity": severity,
        "severity_color": {
            "none": "green",
            "info": "blue",
            "low": "blue",
            "medium": "yellow",
            "high": "orange",
            "critical": "red",
        }.get(severity, "gray"),
    }
