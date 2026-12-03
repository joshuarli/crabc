#!/usr/bin/env python3
"""Summarize the retained calibrated native roster without interpreting timed rows."""
import json
from pathlib import Path
from statistics import mean
import sys

data = json.loads(Path(sys.argv[1]).read_text())
assert data["attempt"]["source_revision"] == "648fe9a1c9f4793cb22e16a724bbfcfffbe1af1a"
measured = data["measurement"]
groups = {
    "startup": measured["instruction_startup"],
    "constructor": measured["instruction_constructor"],
    **measured["instruction_groups"],
}
observations = {}
for group, block in groups.items():
    for mode in ("loops", "fixed_pairs", "one_shots"):
        for row, detail in block[mode].items():
            assert row not in observations
            observations[row] = group, mode, detail
for row, group in (("startup", "startup"), ("startup_constructor_destructor", "constructor")):
    observations[row] = group, "entry", {"instructions": groups[group]["instructions"]}

def excluded(row):
    if row in {"open_close", "strstr_empty", "strlen_short31_unaligned", "strstr_short31_unaligned"}:
        return "closed row"
    if row.startswith(("allocator", "pthread", "stdio", "resolver", "startup")):
        return "assigned area"
    if row in {"loader_dynamic_tls_growth", "dlopen_graph"}:
        return "loader startup and TLS"
    return ""

print("row\tgroup\tmode\tstatus\tn1\tcandidate\treference\tdelta\tratio\tscope")
for row in sorted(measured["workloads"]):
    if row not in observations:
        print(row, "-\t-\tunavailable\t-\t-\t-\t-\t-", excluded(row), sep="\t")
        continue
    group, mode, detail = observations[row]
    insn = detail["instructions"]
    per_op = insn.get("per_op", {})
    columns = [
        row, group, mode, detail.get("status", "complete"), detail.get("n1", "-"),
        per_op.get("cand", "-"), per_op.get("ref", "-"),
        insn.get("delta_insn", "-"), insn.get("ratio_insn", "-"), excluded(row) or "eligible",
    ]
    print(*columns, sep="\t")
