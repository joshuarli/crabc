import json
import sys
from pathlib import Path

root = Path("/workspace")
sys.path.insert(0, str(root / "compat/perf"))
import x86_64_evidence as evidence

work = root / sys.argv[1]
attempt = evidence.load_json(work / "report.json", "native diagnostic")
for name in sys.argv[2:]:
    params = {"row_name": name} if name.startswith("startup") else {"group": name}
    row = evidence.replay_attempt_startup_instructions(root, attempt, str(work), 1, **params)
    if row is None:
        raise SystemExit(f"{name}: no instruction evidence")
    component_rows = {key: value["status"] for field in ("loops", "one_shots", "fixed_pairs") for key, value in row.get(field, {}).items()}
    print(json.dumps({"component":name, "status":row["status"], "rows":len(component_rows), "over_bound":[key for key, status in component_rows.items() if status != "pass"]}), flush=True)
