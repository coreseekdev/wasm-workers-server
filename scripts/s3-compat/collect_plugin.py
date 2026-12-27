import json
import os


def pytest_collection_modifyitems(config, items):
    out_path = os.environ.get("S3_COMPAT_COLLECT_JSON")
    if not out_path:
        return
    rows = []
    for item in items:
        markers = sorted({m.name for m in item.iter_markers()})
        abs_nodeid = str(item.path) + "::" + item.nodeid.split("::", 1)[1]
        rows.append({"nodeid": abs_nodeid, "markers": markers})
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=1)
