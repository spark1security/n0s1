import os
import re
import yaml
import sys

try:
    from n0s1.scanner import _normalize_regex
except ImportError:
    # Running as a script from the source tree: make "n0s1" importable.
    sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
    from n0s1.scanner import _normalize_regex


def compile_like_scanner(regex):
    """Compile a rule regex the way the scanner does (_normalize_regex + _safe_re_search).

    Inline modifiers are moved to the start; if it still fails, "(?i)" is stripped
    and re.IGNORECASE is used instead. Raises re.error if neither works.
    """
    regex = _normalize_regex(regex)
    try:
        return re.compile(regex)
    except re.error:
        return re.compile(regex.replace("(?i)", ""), re.IGNORECASE)


def load_yaml(path):
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_toml(path):
    # Prefer a TOML 1.0 parser: the legacy "toml" package fails on regex.toml
    # (multi-line literal strings in betterleaks' CEL filters).
    try:
        import tomllib  # Python 3.11+
    except ModuleNotFoundError:
        try:
            import tomli as tomllib
        except ModuleNotFoundError:
            tomllib = None

    if tomllib is not None:
        with open(path, "rb") as f:
            return tomllib.load(f)

    import toml
    with open(path, "r", encoding="utf-8") as f:
        return toml.load(f)


def load_rules(path):
    extension = os.path.splitext(path)[1].lower()
    if extension == ".toml":
        return load_toml(path)
    if extension in (".yaml", ".yml"):
        return load_yaml(path)
    raise ValueError(f"Unsupported file type [{extension}]: expected .yaml, .yml or .toml")


def test_rules(data):
    errors = []

    for rule in data.get("rules", []):
        rule_id = rule.get("id")
        regex = rule.get("regex")
        example = rule.get("example")

        if not regex or not example:
            errors.append(f"[{rule_id}] Missing regex or example")
            continue

        try:
            pattern = compile_like_scanner(regex)
        except re.error as e:
            errors.append(f"[{rule_id}] Invalid regex: {e}")
            continue

        if not pattern.search(example):
            errors.append(
                f"[{rule_id}] Example does NOT match regex\n"
                f"  Regex: {regex}\n"
                f"  Example: {example}"
            )
        else:
            print(f"[OK] {rule_id}")

    return errors


def main():

    if len(sys.argv) < 2:
        path ="regex.yaml"
    else:
        path = sys.argv[1]

    data = load_rules(path)
    total_rules = len(data.get("rules", []))

    errors = test_rules(data)

    if errors:
        message = f"\n❌ Total of [{len(errors)}]/[{total_rules}] errors found!\n"
        print(message)
        for err in errors:
            print(err)
            print("-" * 60)
        print(message)
        sys.exit(1)
    else:
        print("\n✅ All regex examples matched successfully!")


if __name__ == "__main__":
    main()