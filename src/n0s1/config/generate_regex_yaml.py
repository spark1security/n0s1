"""Generate n0s1's regex.yaml from regex.toml (betterleaks format).

regex.toml is never loaded by n0s1. It mirrors betterleaks' config/betterleaks.toml
plus an `example` per rule. This script converts it into the gitleaks-style
regex.yaml that the scanner reads.

Usage (from this directory):
    python3 generate_regex_yaml.py [regex.toml] [regex.yaml]

What it does:
  * Global `prefilter` / `filter` lists  -> `allowlist.paths` / `regexes` / `stopwords`
    (merged with the entries already in the previous regex.yaml).
  * Per-rule `allowlists` are carried over from the previous regex.yaml by rule id
    (betterleaks moved them into CEL `filter` scripts that n0s1 cannot run).
  * A simple `entropy(finding["secret"]) < N` filter also becomes `entropy: N`.
  * All other betterleaks fields are copied through unchanged, for future versions of
    n0s1 that evaluate them: per rule `filter`, `validate`, `analyze`, `revoke`,
    `components`, `confidence`, ... and top-level `prefilter`, `filter`, `minVersion`.
    The current scanner ignores them. Multi-line scripts are written as YAML `|` blocks.
  * Go-only regex syntax is translated to Python `re` (the `regex` field only; scripts
    are copied verbatim).
  * Skipped: helper rules (`skipReport = true`), rules without `regex`, and DROP_RULES.
  * BROAD_RULES are moved to the end: the scanner reports only the first matching
    rule, so broad rules must not shadow specific ones.
"""
import os
import re
import sys
from datetime import date

import yaml

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib

HERE = os.path.dirname(os.path.abspath(__file__))

# Matches almost any "secret/key = <30-64 alnum>" without its companion components.
DROP_RULES = {"alibaba-sts-access-key-secret"}

# Kept, but placed last (in this order) so they never shadow a specific rule.
BROAD_RULES = ["generic-api-key", "generic-password", "generic-credential-uri"]

# Go RE2 syntax that Python's `re` does not support.
GO_TO_PYTHON = [
    (r"\z", r"\Z"),
    ("[[:alnum:]]", "[A-Za-z0-9]"),
]

FIELDS_FROM_PREVIOUS = ("allowlists",)

_ENTROPY_RE = re.compile(r'entropy\(finding\["secret"\]\)\s*<=?\s*([0-9.]+)')


def _split_cel_list(text, call):
    """Items of the list literal passed to `call`, honoring `raw` and "quoted" strings."""
    i = text.find(call)
    if i < 0:
        return []
    i = text.index("[", i + len(call)) + 1  # the list after the call's first argument
    items, depth = [], 1
    while i < len(text) and depth:
        c = text[i]
        if c == "`":
            j = text.index("`", i + 1)
            items.append(text[i + 1:j])
            i = j + 1
        elif c == '"':
            j = i + 1
            while text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            items.append(text[i + 1:j].encode().decode("unicode_escape"))
            i = j + 1
        else:
            depth += c == "["
            depth -= c == "]"
            i += 1
    return items


def to_python_regex(regex):
    for go, py in GO_TO_PYTHON:
        regex = regex.replace(go, py)
    return regex


def merge_unique(*lists):
    out = []
    for lst in lists:
        for item in lst or []:
            if item not in out:
                out.append(item)
    return out


def build_global_allowlist(toml_cfg, previous):
    prev = (previous or {}).get("allowlist", {}) or {}
    flt = toml_cfg.get("filter", "")
    return {
        "description": "global allow lists",
        "paths": merge_unique(_split_cel_list(toml_cfg.get("prefilter", ""), 'attributes["path"]'),
                              prev.get("paths")),
        "regexes": merge_unique(_split_cel_list(flt, 'matchesAny(finding["secret"]'), prev.get("regexes")),
        "stopwords": merge_unique(_split_cel_list(flt, 'containsAny(finding["secret"]'), prev.get("stopwords")),
    }


def convert_rule(rule, previous_rules):
    out = {"id": rule["id"], "description": rule["description"], "regex": to_python_regex(rule["regex"])}
    m = _ENTROPY_RE.search(rule.get("filter", ""))
    if m:
        out["entropy"] = float(m.group(1))
    if rule.get("keywords"):
        out["keywords"] = list(rule["keywords"])
    if "path" in rule:
        out["path"] = rule["path"]
    out["example"] = rule["example"]
    prev = previous_rules.get(rule["id"], {})
    for field in FIELDS_FROM_PREVIOUS:
        if field in prev:
            out[field] = prev[field]
    # Everything else betterleaks defines (scripts, components, confidence, ...), in TOML order.
    for key, value in rule.items():
        if key not in out:
            out[key] = value
    return out


class _Dumper(yaml.SafeDumper):
    """Write multi-line strings (the CEL/Expr scripts) as readable `|` literal blocks."""


def _str_representer(dumper, value):
    style = "|" if "\n" in value else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style=style)


_Dumper.add_representer(str, _str_representer)


def dangling_components(rules):
    """Component references to rules that are not in the output (e.g. skipped helpers)."""
    ids = {r["id"] for r in rules}
    return sorted({(r["id"], c["id"]) for r in rules for c in r.get("components", []) if c["id"] not in ids})


def generate(toml_path, previous_yaml_path):
    with open(toml_path, "rb") as f:
        cfg = tomllib.load(f)
    previous = {}
    if previous_yaml_path and os.path.exists(previous_yaml_path):
        with open(previous_yaml_path, encoding="utf-8") as f:
            previous = yaml.safe_load(f) or {}
    previous_rules = {r["id"]: r for r in previous.get("rules", [])}

    kept, broad, skipped = [], {}, []
    for rule in cfg["rules"]:
        rid = rule["id"]
        if rule.get("skipReport") or "regex" not in rule or rid in DROP_RULES:
            skipped.append(rid)
            continue
        if "example" not in rule:
            raise ValueError(f"[{rid}] has no example; add one to regex.toml first")
        converted = convert_rule(rule, previous_rules)
        if rid in BROAD_RULES:
            broad[rid] = converted
        else:
            kept.append(converted)
    kept += [broad[r] for r in BROAD_RULES if r in broad]

    title = cfg.get("title", "")
    if not title.startswith("n0s1"):
        title = f"n0s1 config {date.today():%Y%m%d} v001"
    data = {"title": title, "allowlist": build_global_allowlist(cfg, previous)}
    # Top-level betterleaks settings (minVersion, prefilter, filter, ...), copied verbatim.
    for key, value in cfg.items():
        if key not in ("title", "rules"):
            data[key] = value
    data["rules"] = kept
    return data, skipped


def main():
    toml_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "regex.toml")
    yaml_path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "regex.yaml")
    data, skipped = generate(toml_path, yaml_path)
    header = (
        f"# Generated from {os.path.basename(toml_path)} by generate_regex_yaml.py. Do not edit by hand:\n"
        f"# change regex.toml (or the script) and regenerate.\n"
    )
    with open(yaml_path, "w", encoding="utf-8") as f:
        f.write(header)
        yaml.dump(data, f, Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=10000)
    print(f"Wrote {yaml_path}: {len(data['rules'])} rules, {len(skipped)} skipped")
    missing = dangling_components(data["rules"])
    if missing:
        print(f"Note: {len(missing)} component reference(s) point to rules not in the output "
              f"(skipped helpers); validators that need them will lack that input:")
        for rid, cid in missing:
            print(f"  {rid} -> {cid}")


if __name__ == "__main__":
    main()
