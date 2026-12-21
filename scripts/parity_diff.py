#!/usr/bin/env python3
"""TextFSM parity differential vs the Python reference (plan A7).

Reads fixtures/parity/cases.json, runs each template+input through
Python `textfsm` IF it is importable, normalizes representation
differences ([] vs [""], empty-string list entries dropped), and
diffs field-by-field against the expected tables (which the Rust
subset is tested against in tests/m3.rs).

textfsm is an OPTIONAL test dependency: it is not bundled and this
script never installs anything. If it is unavailable the parity
differential is reported OWED (exit 2), never silently passed.
"""
import io, json, pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Builtin templates mirror src/textfsm.rs builtin_template().
BUILTIN = {}
import re
src = (ROOT / "src/textfsm.rs").read_text()
for m in re.finditer(r'"(\w+)" => "((?:[^"\\]|\\.)*)"', src):
    BUILTIN[m.group(1)] = json.loads('"' + m.group(2) + '"')

def normalize(v):
    if isinstance(v, list):
        return [normalize(x) for x in v if x != ""]
    if isinstance(v, dict):
        return {k: normalize(x) for k, x in v.items()}
    return v

def main():
    try:
        import textfsm
    except ImportError:
        print("PARITY DIFFERENTIAL OWED: python textfsm not importable; "
              "corpus expected tables still enforced by cargo test (tests/m3.rs)")
        return 2
    corpus = json.loads((ROOT / "fixtures/parity/cases.json").read_text())
    passed = failed = 0
    for case in corpus["cases"]:
        tpl = case.get("template") or BUILTIN[case["builtin"]]
        fsm = textfsm.TextFSM(io.StringIO(tpl))
        rows = [dict(zip(fsm.header, r)) for r in fsm.ParseText(case["input"])]
        got, want = normalize(rows), normalize(case["expected"])
        if got == want:
            passed += 1; print(f"PASS parity {case['name']}")
        else:
            failed += 1; print(f"FAIL parity {case['name']}\n  python={got}\n  expected={want}")
    print(f"parity differential: {passed}/{passed+failed} vs python textfsm")
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
