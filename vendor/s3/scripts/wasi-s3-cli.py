#!/usr/bin/env python3
"""Pure-WASI CLI test tool for the S3 Wasm worker (s3-wasi.wasm).

Runs the S3 worker directly under the standalone `wasmtime` CLI with WASI stdio
and a preopened `/data` directory (--dir <host_dir>::/data). No wws server,
no browser, and no custom `wws_http` host imports are involved.

Protocol on WASI stdin/stdout (lockstep or batched frames):
  request frame : [u32 LE meta_len][JSON meta][body_len raw bytes]
                  meta = {"method": "PUT", "path": "/s3/b/k?x=1",
                          "headers": [["k","v"], ...], "body_len": N}
  response frame: [u32 LE meta_len][JSON {status, headers, body_len}][body_len raw bytes]
"""

import argparse
import hashlib
import hmac
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
DEFAULT_WASM = os.path.join(REPO_ROOT, "vendor", "s3", "prebuilt", "s3-wasi.wasm")
DEFAULT_AK = "wws-lab"
DEFAULT_SK = "wws-lab-secret"
DEFAULT_REGION = "us-east-1"


def find_wasmtime(explicit=None):
    cand = explicit or os.environ.get("WASMTIME")
    if cand and os.path.exists(cand):
        return cand
    found = shutil.which("wasmtime")
    if found:
        return found
    home_fallback = os.path.expanduser("~/.wasmtime/bin/wasmtime")
    if os.path.exists(home_fallback):
        return home_fallback
    raise SystemExit("wasmtime CLI not found (pass --wasmtime or set WASMTIME)")


def uri_encode_bytes(data: bytes, encode_slash: bool) -> str:
    out = []
    for b in data:
        ch = chr(b)
        if ch.isalnum() and b < 128 or ch in "-_.~":
            out.append(ch)
        elif not encode_slash and ch == "/":
            out.append("/")
        else:
            out.append(f"%{b:02X}")
    return "".join(out)


def canonical_uri(path: str) -> str:
    b = path.encode()
    out = []
    i = 0
    hexd = "0123456789abcdefABCDEF"
    while i < len(b):
        if b[i] == 0x25 and i + 2 < len(b) and chr(b[i + 1]) in hexd and chr(b[i + 2]) in hexd:
            out.append("%" + bytes(b[i + 1:i + 3]).decode().upper())
            i += 3
            continue
        if (48 <= b[i] <= 57) or (65 <= b[i] <= 90) or (97 <= b[i] <= 122) or chr(b[i]) in "-_.~/":
            out.append(chr(b[i]))
        else:
            out.append(f"%{b[i]:02X}")
        i += 1
    return "".join(out) or "/"


def canonical_query(pairs):
    enc = [(uri_encode_bytes(k.encode(), True), uri_encode_bytes(v.encode(), True)) for k, v in pairs]
    enc.sort()
    return "&".join(f"{k}={v}" for k, v in enc)


def hmac256(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def sigv4_headers(method, url_path_with_qs, extra_headers, body, ak, sk, region):
    parsed = urllib.parse.urlsplit(url_path_with_qs)
    raw_path = parsed.path
    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    amz_date = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    date = amz_date[:8]
    payload_hash = hashlib.sha256(body).hexdigest()
    headers = [
        ("host", "localhost"),
        ("x-amz-date", amz_date),
        ("x-amz-content-sha256", payload_hash),
    ]
    for k, v in extra_headers:
        if k.lower() not in ("host", "x-amz-date", "x-amz-content-sha256"):
            headers.append((k.lower(), v))
    # For guest-side signing host header is localhost in canonical URI signed headers:
    names = sorted(set(k for k, _ in headers))
    canon_hdr = ""
    for n in names:
        vals = [" ".join(v.split()) for k, v in headers if k == n]
        canon_hdr += f"{n}:{','.join(vals)}\n"
    c_uri = canonical_uri(raw_path)
    c_q = canonical_query(query_pairs)
    creq = f"{method}\n{c_uri}\n{c_q}\n{canon_hdr}\n{';'.join(names)}\n{payload_hash}"
    scope = f"{date}/{region}/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(creq.encode()).hexdigest()}"
    k_sign = hmac256(hmac256(hmac256(hmac256(("AWS4" + sk).encode(), date.encode()), region.encode()), b"s3"), b"aws4_request")
    sig = hmac.new(k_sign, sts.encode(), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={';'.join(names)}, Signature={sig}"
    out = [(k, v) for k, v in headers] + [("authorization", auth)]
    return out



class WasiS3Session:
    """Persistent wasmtime WASI process speaking framed HTTP requests over stdio."""

    def __init__(self, host_data_dir, wasm_path=DEFAULT_WASM, ak=DEFAULT_AK, sk=DEFAULT_SK,
                 region=DEFAULT_REGION, prefix="/s3", allow_anon=False, extra_env=None, wasmtime=None):
        self.host_data_dir = os.path.abspath(host_data_dir)
        os.makedirs(self.host_data_dir, exist_ok=True)
        wt = find_wasmtime(wasmtime)
        env_args = [
            f"S3_PREFIX={prefix}",
            f"S3_ACCESS_KEY={ak}",
            f"S3_SECRET_KEY={sk}",
            f"S3_REGION={region}",
            "S3_ROOT=/data",
        ]
        if allow_anon:
            env_args.append("S3_ALLOW_ANONYMOUS=1")
        for k, v in (extra_env or {}).items():
            env_args.append(f"{k}={v}")
        cmd = [wt, "run"]
        for kv in env_args:
            cmd += ["--env", kv]
        cmd += ["--dir", f"{self.host_data_dir}::/data", wasm_path]
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self.ak = ak
        self.sk = sk
        self.region = region
        self.prefix = prefix

    def request(self, method, path, body=b"", headers=None, sign=True):
        if isinstance(body, str):
            body = body.encode()
        extra = [(k, v) for k, v in (headers or [])]
        if sign:
            hdr_pairs = sigv4_headers(method, path, extra, body, self.ak, self.sk, self.region)
        else:
            hdr_pairs = extra
        meta = {
            "method": method,
            "path": path,
            "headers": hdr_pairs,
            "body_len": len(body),
        }
        meta_bytes = json.dumps(meta, separators=(",", ":")).encode()
        frame = struct.pack("<I", len(meta_bytes)) + meta_bytes + body
        self.proc.stdin.write(frame)
        self.proc.stdin.flush()
        return self._read_response()

    def _read_exact(self, n):
        out = bytearray()
        while len(out) < n:
            chunk = self.proc.stdout.read(n - len(out))
            if not chunk:
                err = self.proc.stderr.read().decode(errors="replace")
                raise RuntimeError(f"wasmtime process closed stdout early (exit={self.proc.poll()}): {err}")
            out.extend(chunk)
        return bytes(out)

    def _read_response(self):
        (mlen,) = struct.unpack("<I", self._read_exact(4))
        meta = json.loads(self._read_exact(mlen).decode())
        body = self._read_exact(meta["body_len"]) if meta["body_len"] > 0 else b""
        return meta["status"], meta.get("headers", []), body

    def close(self):
        if self.proc.poll() is None:
            self.proc.stdin.close()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        rc = self.proc.returncode
        err = self.proc.stderr.read().decode(errors="replace")
        self.proc.stdout.close()
        self.proc.stderr.close()
        if rc != 0:
            raise RuntimeError(f"wasmtime exited with code {rc}: {err}")


def xml_tag(block, tag):
    import xml.etree.ElementTree as ET
    root = ET.fromstring(block)
    for el in root.iter():
        if el.tag.endswith(tag):
            return el.text or ""
    return None


def _repo_tmp_dir():
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    d = os.path.join(repo_root, ".s3-compat-run", "wasi-tmp")
    os.makedirs(d, exist_ok=True)
    return d


def run_self_test(wasm_path, host_root=None, wasmtime=None):
    tmp = host_root or tempfile.mkdtemp(prefix="wws-s3-wasi-test-", dir=_repo_tmp_dir())
    own_tmp = host_root is None
    results = []
    s = WasiS3Session(tmp, wasm_path=wasm_path, wasmtime=wasmtime)
    try:
        def check(name, cond, detail=""):
            if not cond:
                raise AssertionError(f"FAIL {name}: {detail}")
            results.append(name)
            print(f"PASS {name}")

        st, _, _ = s.request("GET", "/s3", sign=False)
        check("unsigned request rejected 403", st == 403, f"got {st}")

        st, _, _ = s.request("PUT", "/s3/wasi-bucket")
        check("CreateBucket 200", st == 200, f"got {st}")
        st, _, _ = s.request("PUT", "/s3/bad_NAME")
        check("InvalidBucketName 400", st == 400, f"got {st}")

        payload = bytes((i * 37) % 256 for i in range(1024 * 300 + 77))
        st, hdr, body = s.request("PUT", "/s3/wasi-bucket/docs/hello world.bin", body=payload)
        check("PutObject binary 200 + MD5 ETag", st == 200 and hdr_dict(hdr).get("etag", "").strip('"') == hashlib.md5(payload).hexdigest(), f"{st} {hdr}")

        # Host filesystem persistence check via WASI --dir preopen.
        host_file = os.path.join(tmp, "buckets", "wasi-bucket", hashlib.sha256(b"docs/hello world.bin").hexdigest())
        check("object persisted on host FS through WASI /data", os.path.isfile(host_file) and open(host_file, "rb").read() == payload)

        st, hdr, body = s.request("GET", "/s3/wasi-bucket/docs/hello%20world.bin")
        check("GetObject binary exact match", st == 200 and body == payload, f"{st} len={len(body)}")

        st, hdr, body = s.request("GET", "/s3/wasi-bucket/docs/hello%20world.bin", headers=[("Range", "bytes=10-29")])
        check("GetObject Range 206 slice", st == 206 and body == payload[10:30], f"{st} len={len(body)}")

        st, hdr, body = s.request("HEAD", "/s3/wasi-bucket/docs/hello%20world.bin")
        check("HeadObject 200 with content-length", st == 200 and hdr_dict(hdr).get("content-length") == str(len(payload)), f"{st} {hdr}")

        # List with delimiter and url encoding
        s.request("PUT", "/s3/wasi-bucket/a.txt", body=b"a")
        s.request("PUT", "/s3/wasi-bucket/sub/b.txt", body=b"b")
        st, _, body = s.request("GET", "/s3/wasi-bucket?list-type=2&delimiter=/&encoding-type=url", body=b"")
        txt = body.decode()
        check("ListObjectsV2 delimiter + url encoding", st == 200 and "<Prefix>sub/</Prefix>" in txt and "a.txt" in txt, txt[:200])

        # Multipart upload (part1 5 MiB + part2 small)
        st, _, body = s.request("POST", "/s3/wasi-bucket/big.bin?uploads")
        check("CreateMultipartUpload returns UploadId", st == 200 and "UploadId" in body.decode(), body.decode()[:200])
        uid = xml_tag(body.decode(), "UploadId")
        p1 = b"x" * (5 * 1024 * 1024)
        p2 = b"tail-part"
        st, h1, _ = s.request("PUT", f"/s3/wasi-bucket/big.bin?partNumber=1&uploadId={urllib.parse.quote(uid, safe='')}", body=p1)
        st2, h2, _ = s.request("PUT", f"/s3/wasi-bucket/big.bin?partNumber=2&uploadId={urllib.parse.quote(uid, safe='')}", body=p2)
        check("UploadPart 1 and 2 200", st == 200 and st2 == 200, f"{st}, {st2}")
        e1 = hdr_dict(h1)["etag"]
        e2 = hdr_dict(h2)["etag"]
        comp = f'<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{e1}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{e2}</ETag></Part></CompleteMultipartUpload>'.encode()
        st, _, body = s.request("POST", f"/s3/wasi-bucket/big.bin?uploadId={urllib.parse.quote(uid, safe='')}", body=comp)
        check("CompleteMultipartUpload 200", st == 200 and '-2"</ETag>' in body.decode(), body.decode()[:300])
        st, hdr, body = s.request("GET", "/s3/wasi-bucket/big.bin")
        check("Multipart assembled object byte-identical", st == 200 and body == p1 + p2, f"{st} len={len(body)}")

        # SigV2 presigned-like or anonymous toggle session check + negative auth
        st, _, _ = s.request("GET", "/s3/wasi-bucket/big.bin", body=b"", sign=False, headers=[("authorization", "bad")])
        check("malformed auth rejected 400/403", st in (400, 403), f"got {st}")

        # Traversal key rejected and cannot escape bucket dir
        st, _, _ = s.request("PUT", "/s3/wasi-bucket/..%2F..%2Fescape.bin", body=b"escape")
        check("traversal key rejected 400", st == 400, f"got {st}")
        check("no escape file written on host FS", not os.path.exists(os.path.join(os.path.dirname(tmp), "escape.bin")) and not os.path.exists(os.path.join(tmp, "escape.bin")))

        # Batch delete
        st, _, body = s.request("POST", "/s3/wasi-bucket?delete", body=b"<Delete><Object><Key>a.txt</Key></Object><Object><Key>sub/b.txt</Key></Object></Delete>")
        check("Batch DeleteObjects deletes 2 keys", st == 200 and body.decode().count("<Deleted>") == 2, body.decode()[:200])
    finally:
        s.close()
        if own_tmp:
            shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nALL {len(results)} PURE-WASI CLI SELF-TEST CASES PASSED")


def hdr_dict(h):
    return {k.lower(): v for k, v in h}


def main():
    ap = argparse.ArgumentParser(description="Pure WASI CLI tester for s3-wasi.wasm via wasmtime CLI")
    ap.add_argument("--wasm", default=DEFAULT_WASM, help="path to s3-wasi.wasm")
    ap.add_argument("--wasmtime", default=None, help="path to wasmtime binary")
    ap.add_argument("--dir", default=None, help="host directory preopened as /data")
    ap.add_argument("--method", default="GET")
    ap.add_argument("--path", default="/s3")
    ap.add_argument("--body-file", default=None)
    ap.add_argument("--header", action="append", default=[], help="extra header in 'K: V' form")
    ap.add_argument("--ak", default=DEFAULT_AK)
    ap.add_argument("--sk", default=DEFAULT_SK)
    ap.add_argument("--region", default=DEFAULT_REGION)
    ap.add_argument("--no-sign", action="store_true", help="send unsigned request")
    ap.add_argument("--out", default=None, help="write response body bytes to file")
    ap.add_argument("--self-test", action="store_true", help="run full S3 scenario suite in pure WASI")
    args = ap.parse_args()

    if args.self_test:
        run_self_test(args.wasm, args.dir, args.wasmtime)
        return

    own_tmp = args.dir is None
    host_dir = args.dir or tempfile.mkdtemp(prefix="wws-s3-cli-", dir=_repo_tmp_dir())
    body = open(args.body_file, "rb").read() if args.body_file else b""
    headers = []
    for h in args.header:
        k, _, v = h.partition(":")
        headers.append((k.strip(), v.strip()))
    s = WasiS3Session(host_dir, wasm_path=args.wasm, ak=args.ak, sk=args.sk, region=args.region, wasmtime=args.wasmtime)
    try:
        status, hdrs, resp_body = s.request(args.method, args.path, body=body, headers=headers, sign=not args.no_sign)
    finally:
        s.close()
        if own_tmp:
            shutil.rmtree(host_dir, ignore_errors=True)
    print(f"HTTP {status}")
    for k, v in hdrs:
        print(f"{k}: {v}")
    print()
    if args.out:
        with open(args.out, "wb") as f:
            f.write(resp_body)
        print(f"({len(resp_body)} bytes written to {args.out})", file=sys.stderr)
    else:
        sys.stdout.buffer.write(resp_body)
        sys.stdout.buffer.write(b"\n")
        sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
