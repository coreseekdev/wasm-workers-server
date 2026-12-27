#!/usr/bin/env python3
"""End-to-end test of runtime S3/OSS emulation profiles on ONE S3 Wasm artifact using the official `oss2` SDK and `boto3`.

Starts dedicated `wws` servers inside the repository (`.s3-compat-run/oss-sdk/`), each mounting
`wws-s3.wasm` at root `/` with a different runtime preset via `POST /_api/v1/s3/enable`:
  1. `profile: "oss"` — stock Aliyun `oss2` V1 client (no header injection) + plain presigned URLs.
  2. default `profile: "s3"` — `boto3` S3 client + per-request `x-wws-emulate-profile` switching.

All data, logs and temporary files stay under `<repo>/.s3-compat-run/` (no `/tmp`).

Usage (from repo root, after building wws and s3.wasm and installing oss2 in the venv):
  .venv-s3-tests/bin/python scripts/s3-compat/verify_oss_sdk.py
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
WORK_DIR = os.path.join(REPO_ROOT, ".s3-compat-run", "oss-sdk")
PROJECT_DIR = os.path.join(WORK_DIR, "project")
TMP_DIR = os.path.join(REPO_ROOT, ".s3-compat-run", "tmp")
PORT = int(os.environ.get("OSS_SDK_TEST_PORT", "18098"))
ADMIN_PORT = int(os.environ.get("OSS_SDK_TEST_ADMIN_PORT", "18091"))
LAB_PORT = int(os.environ.get("OSS_SDK_TEST_LAB_PORT", "18092"))
AK = "oss-sdk-ak"
SK = "oss-sdk-secret-key-0123456789"


def clean_env():
    env = dict(os.environ)
    for k in list(env.keys()):
        if k.lower() in ("http_proxy", "https_proxy", "all_proxy"):
            env.pop(k, None)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"
    env["TMPDIR"] = TMP_DIR
    return env


def http_json(url, method="GET", payload=None, timeout=10):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def crc64_xz(data: bytes) -> int:
    poly = 0xC96C5795D7870F42
    crc = 0xFFFFFFFFFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ poly if (crc & 1) else (crc >> 1)
    return crc ^ 0xFFFFFFFFFFFFFFFF


def start_server(tag: str):
    root = os.path.join(WORK_DIR, f"project-{tag}")
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root, exist_ok=True)
    log_f = open(os.path.join(WORK_DIR, f"wws-{tag}.log"), "w", buffering=1)
    wws_bin = os.path.join(REPO_ROOT, "target", "debug", "wws")
    cmd = [
        wws_bin, root, "--enable-panel", "--host", "127.0.0.1",
        "--port", str(PORT), "--admin-port", str(ADMIN_PORT), "--lab-port", str(LAB_PORT),
    ]
    proc = subprocess.Popen(cmd, cwd=WORK_DIR, stdout=log_f, stderr=subprocess.STDOUT, env=clean_env())
    admin = f"http://127.0.0.1:{ADMIN_PORT}"
    deadline = time.time() + 60
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"wws exited early; see {WORK_DIR}/wws-{tag}.log")
        try:
            http_json(f"{admin}/_api/v1/manifest", timeout=2)
            return proc, log_f, admin
        except Exception:
            time.sleep(0.3)
    stop_server(proc, log_f)
    raise RuntimeError("admin port not ready")


def stop_server(proc, log_f):
    if proc.poll() is None:
        try:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
    log_f.close()


def enable_root_s3(admin: str, extra_payload: dict):
    payload = {
        "prefix": "/",
        "access_key": AK,
        "secret_key": SK,
        "data_dir": "s3data",
    }
    payload.update(extra_payload)
    res = http_json(f"{admin}/_api/v1/s3/enable", "POST", payload, timeout=60)
    assert res.get("ok"), res
    return res


def main():
    for d in (WORK_DIR, TMP_DIR):
        os.makedirs(d, exist_ok=True)

    import oss2
    import requests as pyrequests
    from oss2.models import Tagging, TaggingRule

    endpoint = f"http://127.0.0.1:{PORT}"
    passed = []

    def check(name, cond, detail=""):
        if not cond:
            raise AssertionError(f"FAIL {name}: {detail}")
        passed.append(name)
        print(f"PASS {name}", flush=True)

    # Phase 1: server preset OSS on root `/` — same s3.wasm artifact.
    proc, log_f, admin = start_server("oss")
    try:
        enable_root_s3(admin, {"profile": "oss", "region": "oss-cn-hangzhou"})
        session = oss2.Session()
        session.session.trust_env = False
        auth = oss2.Auth(AK, SK)
        b = oss2.Bucket(auth, endpoint, "sdk-bucket", is_path_style=True, session=session, enable_crc=True)

        b.create_bucket()
        check("oss2 create_bucket on OSS profile", bool(b.get_bucket_location()))

        payload = b"hello world"
        put_r = b.put_object("hello.txt", payload, headers={"Content-Type": "text/plain", "x-oss-meta-owner": "alice"})
        check("oss2 put_object x-oss-hash-crc64ecma decimal CRC-64/XZ",
              put_r.headers.get("x-oss-hash-crc64ecma") == str(crc64_xz(payload)), str(dict(put_r.headers)))

        g = b.get_object("hello.txt")
        body = g.read()
        check("oss2 get_object auto CRC verify + x-oss-meta-owner + x-oss-object-type",
              body == payload
              and g.headers.get("x-oss-hash-crc64ecma") == str(crc64_xz(payload))
              and g.headers.get("x-oss-meta-owner") == "alice"
              and g.headers.get("x-oss-object-type") == "Normal",
              f"{body} {dict(g.headers)}")

        hr = b.head_object("hello.txt")
        check("oss2 head_object length", int(hr.content_length) == len(payload), str(dict(hr.headers)))

        r1 = b.get_object("hello.txt", byte_range=(6, 10))
        r1_body = r1.read()
        check("oss2 byte_range (6,10) -> 'world' with whole-object CRC header",
              r1_body == b"world" and r1.headers.get("x-oss-hash-crc64ecma") == str(crc64_xz(payload)), str(r1_body))

        cp = b.copy_object("sdk-bucket", "hello.txt", "copy.txt")
        check("oss2 copy_object via x-oss-copy-source", b.get_object("copy.txt").read() == payload, str(cp.headers))

        rule = TaggingRule()
        rule.add("env", "lab")
        rule.add("owner", "oss-sdk")
        b.put_object_tagging("hello.txt", Tagging(rule))
        gt = b.get_object_tagging("hello.txt")
        got_tags = dict(gt.tag_set.tagging_rule)
        check("oss2 put/get_object_tagging XML round-trip", got_tags == {"env": "lab", "owner": "oss-sdk"}, str(got_tags))

        mpu = b.init_multipart_upload("big.bin")
        p1_data = b"Q" * (5 * 1024 * 1024 + 123)
        p2_data = b"tail-bytes"
        up1 = b.upload_part("big.bin", mpu.upload_id, 1, p1_data)
        up2 = b.upload_part("big.bin", mpu.upload_id, 2, p2_data)
        check("oss2 upload_part CRC64 headers",
              up1.headers.get("x-oss-hash-crc64ecma") == str(crc64_xz(p1_data))
              and up2.headers.get("x-oss-hash-crc64ecma") == str(crc64_xz(p2_data)))
        parts = [oss2.models.PartInfo(1, up1.etag), oss2.models.PartInfo(2, up2.etag)]
        comp = b.complete_multipart_upload("big.bin", mpu.upload_id, parts)
        check("oss2 complete_multipart_upload whole CRC64 header",
              comp.headers.get("x-oss-hash-crc64ecma") == str(crc64_xz(p1_data + p2_data)), str(comp.headers))
        check("oss2 get_object assembled multipart exact match", b.get_object("big.bin").read() == p1_data + p2_data)

        try:
            b.put_object("hello.txt", b"again", headers={"x-oss-forbid-overwrite": "true"})
            raise AssertionError("x-oss-forbid-overwrite should raise")
        except oss2.exceptions.OssError as e:
            check("oss2 x-oss-forbid-overwrite -> 409 FileAlreadyExists", e.status == 409 and e.code == "FileAlreadyExists", f"{e.status} {e.code}")
        try:
            b.put_object("hello.txt", b"again", headers={"If-Match": '"bogus"'})
            raise AssertionError("If-Match on PutObject in OSS mode should fail")
        except oss2.exceptions.OssError as e:
            check("oss2 PutObject If-Match -> 400 NotImplemented", e.status == 400 and e.code == "NotImplemented", f"{e.status} {e.code}")

        http_sess = pyrequests.Session()
        http_sess.trust_env = False
        u_range = b.sign_url("GET", "hello.txt", 60)
        rr = http_sess.get(u_range, headers={"Range": "bytes=99-120"}, timeout=10)
        check("OSS profile unsatisfiable Range -> 200 full body", rr.status_code == 200 and rr.content == payload, f"{rr.status_code}")

        pres = b.sign_url("GET", "hello.txt", 600)
        pr = http_sess.get(pres, timeout=10)
        check("oss2 V1 presigned GET URL via plain requests", pr.status_code == 200 and pr.content == payload, f"{pr.status_code} {pr.text[:200]}")
        expired_url = b.sign_url("GET", "hello.txt", -10)
        pr_exp = http_sess.get(expired_url, timeout=10)
        check("oss2 V1 presigned expired URL -> 403", pr_exp.status_code == 403, str(pr_exp.status_code))
    finally:
        stop_server(proc, log_f)

    # Phase 2: default S3 profile on root `/` with the exact same s3.wasm artifact.
    proc, log_f, admin = start_server("s3")
    try:
        enable_root_s3(admin, {"region": "us-east-1"})
        import boto3
        from botocore.config import Config
        s3 = boto3.client(
            "s3", endpoint_url=endpoint, aws_access_key_id=AK, aws_secret_access_key=SK,
            region_name="us-east-1",
            config=Config(signature_version="s3v4", s3={"addressing_style": "path"}, proxies={}),
        )
        s3.create_bucket(Bucket="sdk-s3-b")
        s3.put_object(Bucket="sdk-s3-b", Key="k", Body=b"abc")
        gh = s3.head_object(Bucket="sdk-s3-b", Key="k")
        check("default S3 profile serves boto3 without OSS headers",
              "x-oss-hash-crc64ecma" not in gh["ResponseMetadata"]["HTTPHeaders"], str(gh["ResponseMetadata"]["HTTPHeaders"]))

        http_sess = pyrequests.Session()
        http_sess.trust_env = False
        # Build an OSS V1 presigned URL against `/` and use x-wws-emulate-profile to switch a request.
        session = oss2.Session()
        session.session.trust_env = False
        b_oss = oss2.Bucket(oss2.Auth(AK, SK), endpoint, "sdk-s3-b", is_path_style=True, session=session)
        # Copy `k` body into bucket via S3 path then fetch with OSS dialect header override using signed S3 request.
        u_s3_pres = s3.generate_presigned_url("get_object", Params={"Bucket": "sdk-s3-b", "Key": "k"}, ExpiresIn=300)
        # Header override on SigV4 presigned URL: switching profile to oss on presigned V4 URL -> V4 signature still checked, OSS vendor headers emitted.
        r_hdr = http_sess.get(u_s3_pres, headers={"x-wws-emulate-profile": "oss"}, timeout=10)
        check("Per-request header switches same instance to OSS headers",
              r_hdr.status_code == 200 and r_hdr.content == b"abc" and r_hdr.headers.get("x-oss-object-type") == "Normal", f"{r_hdr.status_code} {dict(r_hdr.headers)}")
        r_plain = http_sess.get(u_s3_pres, timeout=10)
        check("Same presigned URL without override stays S3 dialect",
              r_plain.status_code == 200 and "x-oss-object-type" not in r_plain.headers, str(dict(r_plain.headers)))

        print(f"\nALL {len(passed)} OFFICIAL oss2 + BOTO3 RUNTIME PROFILE CHECKS PASSED")
    finally:
        stop_server(proc, log_f)


if __name__ == "__main__":
    main()
