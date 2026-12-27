#!/usr/bin/env python3
"""Run the Ceph s3-tests core S3 compatibility selection against a native wws S3 Wasm instance.

All paths (server project root, temp dir, pytest cache, logs, reports, downloaded files)
stay inside the repository (`.s3-compat-run/`). Nothing uses /tmp.

Usage (from repo root, after submodule init and venv creation):
  .venv-s3-tests/bin/python scripts/s3-compat/run.py
  .venv-s3-tests/bin/python scripts/s3-compat/run.py --filter 'test_bucket_create'
"""

import argparse
import collections
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.request

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "scripts", "s3-compat"))

import core_exclusions  # noqa: E402

WORK_DIR = os.path.join(REPO_ROOT, ".s3-compat-run")
REPORT_DIR = os.path.join(WORK_DIR, "reports")
PROJECT_ROOT = os.path.join(WORK_DIR, "project")
PYTEST_TMP = os.path.join(WORK_DIR, "tmp")
PYTEST_CACHE = os.path.join(WORK_DIR, "pytest_cache")
WORK_CWD = os.path.join(WORK_DIR, "work")

SUBMODULE_DIR = os.path.join(REPO_ROOT, "vendor", "s3-tests")
PYTEST_INI = os.path.join(SUBMODULE_DIR, "pytest.ini")
S3TEST_CONF = os.path.join(REPO_ROOT, "scripts", "s3-compat", "s3tests.conf")
VENV_PYTHON = os.path.join(REPO_ROOT, ".venv-s3-tests", "bin", "python")

CORE_TEST_FILES = [
    os.path.join(SUBMODULE_DIR, "s3tests", "functional", "test_s3.py"),
    os.path.join(SUBMODULE_DIR, "s3tests", "functional", "test_headers.py"),
    os.path.join(SUBMODULE_DIR, "s3tests", "functional", "test_utils.py"),
]


def ensure_dirs():
    for d in (WORK_DIR, REPORT_DIR, PYTEST_TMP, PYTEST_CACHE, WORK_CWD):
        os.makedirs(d, exist_ok=True)


def clean_env():
    env = dict(os.environ)
    for k in list(env.keys()):
        if k.lower() in ("http_proxy", "https_proxy", "all_proxy"):
            env.pop(k, None)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"
    env["TMPDIR"] = PYTEST_TMP
    env["S3TEST_CONF"] = S3TEST_CONF
    env["PYTHONPATH"] = os.pathsep.join(
        filter(None, [SUBMODULE_DIR, os.path.join(REPO_ROOT, "scripts", "s3-compat")])
    )
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def http_json(url, method="GET", payload=None, timeout=10):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def start_managed_server(args):
    wws_bin = os.path.abspath(args.wws_bin or os.path.join(REPO_ROOT, "target", "debug", "wws"))
    if shutil.rmtree(PROJECT_ROOT, ignore_errors=True) is not None:
        pass
    shutil.rmtree(PROJECT_ROOT, ignore_errors=True)
    os.makedirs(PROJECT_ROOT, exist_ok=True)
    log_path = os.path.join(WORK_DIR, "wws.log")
    log_f = open(log_path, "w", buffering=1)
    cmd = [
        wws_bin,
        PROJECT_ROOT,
        "--enable-panel",
        "--host",
        "127.0.0.1",
        "--port",
        str(args.port),
        "--admin-port",
        str(args.admin_port),
        "--lab-port",
        str(args.lab_port),
    ]
    proc = subprocess.Popen(cmd, cwd=WORK_CWD, stdout=log_f, stderr=subprocess.STDOUT, env=clean_env())
    admin_base = f"http://127.0.0.1:{args.admin_port}"
    deadline = time.time() + 120
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"managed wws exited early (rc={proc.returncode}); see {log_path}")
        try:
            http_json(f"{admin_base}/_api/v1/manifest", timeout=2)
            break
        except Exception:
            time.sleep(0.5)
    else:
        proc.kill()
        raise RuntimeError(f"managed wws admin port not ready within 120s; see {log_path}")

    res = http_json(
        f"{admin_base}/_api/v1/s3/enable",
        method="POST",
        payload={
            "prefix": "/",
            "access_key": args.ak,
            "secret_key": args.sk,
            "region": "us-east-1",
            "data_dir": "s3-compat",
        },
        timeout=60,
    )
    if not res.get("ok"):
        proc.kill()
        raise RuntimeError(f"enable native S3 failed: {res}")
    print(f"[s3-compat] native S3 Wasm server ready at {res['endpoint']} (pid={proc.pid})", flush=True)
    return proc, log_f


def stop_managed_server(proc, log_f):
    if proc is None:
        return
    try:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=10)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    log_f.close()


def collect_tests(env):
    out_json = os.path.join(REPORT_DIR, "collected_tests.json")
    if os.path.exists(out_json):
        os.remove(out_json)
    cenv = dict(env)
    cenv["S3_COMPAT_COLLECT_JSON"] = out_json
    cmd = [
        VENV_PYTHON,
        "-m",
        "pytest",
        "-c",
        PYTEST_INI,
        "-o",
        f"cache_dir={PYTEST_CACHE}",
        "--collect-only",
        "-q",
        "-p",
        "collect_plugin",
    ] + CORE_TEST_FILES
    r = subprocess.run(cmd, cwd=WORK_CWD, env=cenv, capture_output=True, text=True)
    if r.returncode != 0 or not os.path.exists(out_json):
        raise RuntimeError(f"pytest collection failed (rc={r.returncode}):\n{r.stdout}\n{r.stderr}")
    with open(out_json, encoding="utf-8") as f:
        rows = json.load(f)
    return rows


def classify(rows):
    selected = []
    excluded = []
    for row in rows:
        nodeid = row["nodeid"]
        marks = set(row["markers"])
        reasons = []
        func_name = nodeid.split("::")[-1].split("[")[0]
        restored = func_name in getattr(core_exclusions, "SUPPORTED_EXTENDED_TESTS", frozenset())
        restorable = getattr(core_exclusions, "RESTORABLE_GROUP_RULES", frozenset())
        for marker, reason in core_exclusions.MARKER_RULES:
            rule_id = f"marker:{marker}"
            if marker in marks and not (restored and rule_id in restorable):
                reasons.append({"rule": rule_id, "reason": reason})
        for fname, reason in core_exclusions.EXCLUDED_FILE_RULES:
            if nodeid.startswith(fname + "::") or f"/{fname}::" in nodeid:
                reasons.append({"rule": f"file:{fname}", "reason": reason})
        for pat, reason in core_exclusions.NAME_RULES:
            rule_id = f"name:{pat}"
            if re.search(pat, nodeid, re.IGNORECASE) and not (restored and rule_id in restorable):
                reasons.append({"rule": rule_id, "reason": reason})
        if func_name in core_exclusions.EXACT_ACL_TESTS:
            reasons.append({"rule": "ast:acl_dependent", "reason": core_exclusions.EXACT_REASONS["acl"]})
        if func_name in core_exclusions.EXACT_VERSIONING_TESTS:
            reasons.append({"rule": "ast:versioning_dependent", "reason": core_exclusions.EXACT_REASONS["versioning"]})
        if reasons:
            excluded.append({"nodeid": nodeid, "reasons": reasons})
        else:
            selected.append(nodeid)
    return selected, excluded


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--wws-bin", default=None)
    ap.add_argument("--port", type=int, default=18088)
    ap.add_argument("--admin-port", type=int, default=18081)
    ap.add_argument("--lab-port", type=int, default=18082)
    ap.add_argument("--ak", default="wwsaccesskey12345678")
    ap.add_argument("--sk", default="wwssecretkeyabcdefghijklmnopqrstuvwx1234")
    ap.add_argument("--filter", default=None, help="optional regex to run a subset of the SELECTED core set (dev iteration)")
    ap.add_argument("--no-server", action="store_true", help="do not start/stop managed server; use external server at --port")
    ap.add_argument("--collect-only", action="store_true", help="only write selected/excluded manifests without running pytest")
    args = ap.parse_args()

    ensure_dirs()
    env = clean_env()
    rows = collect_tests(env)
    selected, excluded = classify(rows)
    if args.filter:
        rx = re.compile(args.filter)
        selected = [s for s in selected if rx.search(s)]

    with open(os.path.join(REPORT_DIR, "selected_nodeids.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(selected) + ("\n" if selected else ""))
    with open(os.path.join(REPORT_DIR, "excluded_nodeids.json"), "w", encoding="utf-8") as f:
        json.dump(excluded, f, indent=1, ensure_ascii=False)

    reason_counts = collections.Counter()
    for item in excluded:
        for r in item["reasons"]:
            reason_counts[r["reason"]] += 1

    summary = {
        "total_collected_in_core_files": len(rows),
        "selected_count": len(selected),
        "excluded_count": len(excluded),
        "filter": args.filter,
        "exclusion_policy": "scripts/s3-compat/core_exclusions.py",
        "excluded_groups_by_reason": dict(reason_counts.most_common()),
        "excluded_files_not_in_collection_scope": [
            {"file": fn, "reason": rs} for fn, rs in core_exclusions.EXCLUDED_FILE_RULES
        ],
    }
    with open(os.path.join(REPORT_DIR, "selection_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1, ensure_ascii=False)

    print(f"[s3-compat] collected={len(rows)} selected={len(selected)} excluded_by_policy={len(excluded)}")
    if args.collect_only:
        return 0

    proc = None
    log_f = None
    if not args.no_server:
        proc, log_f = start_managed_server(args)

    log_path = os.path.join(REPORT_DIR, "pytest.log")
    rc = 1
    try:
        cmd = [
            VENV_PYTHON,
            "-m",
            "pytest",
            "-c",
            PYTEST_INI,
            "-o",
            f"cache_dir={PYTEST_CACHE}",
            "--tb=short",
            "-q",
        ] + selected
        with open(log_path, "w", encoding="utf-8") as lf:
            p = subprocess.Popen(cmd, cwd=WORK_CWD, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            assert p.stdout is not None
            for line in p.stdout:
                sys.stdout.write(line)
                sys.stdout.flush()
                lf.write(line)
                lf.flush()
            rc = p.wait()
    finally:
        stop_managed_server(proc, log_f)

    summary["pytest_exit_code"] = rc
    summary["pytest_log"] = os.path.relpath(log_path, REPO_ROOT)
    with open(os.path.join(REPORT_DIR, "selection_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1, ensure_ascii=False)
    print(f"[s3-compat] pytest exit code: {rc}, log: {os.path.relpath(log_path, REPO_ROOT)}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
