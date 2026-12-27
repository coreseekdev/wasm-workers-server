use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use wasm_workers_rs::s3::{
    amz_datetime_from_unix, canonical_query_from_pairs, canonical_uri_from_path,
    compute_v4_signature, sha256_hex, unix_now,
};

const WASM_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vendor/s3/prebuilt/s3-wasi.wasm"
);
const AK: &str = "wasi-ak";
const SK: &str = "wasi-sk";

fn encode_frame(method: &str, path: &str, body: &[u8]) -> Vec<u8> {
    let query_pairs: Vec<(String, String)> = path
        .split_once('?')
        .map(|(_, q)| {
            q.split('&')
                .filter(|s| !s.is_empty())
                .map(|p| {
                    let (k, v) = p.split_once('=').unwrap_or((p, ""));
                    (percent_dec(k), percent_dec(v))
                })
                .collect()
        })
        .unwrap_or_default();
    let path_only = path.split('?').next().unwrap_or(path);
    let amz_date = amz_datetime_from_unix(unix_now());
    let date = amz_date[..8].to_string();
    let payload_hash = sha256_hex(body);
    let headers: Vec<(String, String)> = vec![
        ("host".to_string(), "localhost".to_string()),
        ("x-amz-date".to_string(), amz_date.clone()),
        ("x-amz-content-sha256".to_string(), payload_hash.clone()),
        (
            "content-type".to_string(),
            "application/octet-stream".to_string(),
        ),
    ];
    let names: Vec<String> = headers.iter().map(|(k, _)| k.clone()).collect();
    let (sig, sh) = compute_v4_signature(
        method,
        &canonical_uri_from_path(path_only),
        &canonical_query_from_pairs(&query_pairs),
        &headers,
        &names,
        &payload_hash,
        SK,
        &date,
        "us-east-1",
        "s3",
        &amz_date,
    );
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={AK}/{date}/us-east-1/s3/aws4_request, SignedHeaders={sh}, Signature={sig}"
    );
    let mut all_headers = headers;
    all_headers.push(("authorization".to_string(), auth));
    let meta = json!({
        "method": method,
        "path": path,
        "headers": all_headers,
        "body_len": body.len(),
    });
    let mb = serde_json::to_vec(&meta).unwrap();
    let mut out = Vec::with_capacity(4 + mb.len() + body.len());
    out.extend_from_slice(&(mb.len() as u32).to_le_bytes());
    out.extend_from_slice(&mb);
    out.extend_from_slice(body);
    out
}

fn percent_dec(s: &str) -> String {
    wasm_workers_rs::s3::percent_decode(s, true)
}

fn parse_response_frames(buf: &[u8]) -> Vec<(u16, Vec<(String, String)>, Vec<u8>)> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < buf.len() {
        assert!(pos + 4 <= buf.len(), "truncated response meta len");
        let mlen = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        assert!(pos + mlen <= buf.len(), "truncated response meta json");
        let meta: Value = serde_json::from_slice(&buf[pos..pos + mlen]).unwrap();
        pos += mlen;
        let blen = meta["body_len"].as_u64().unwrap_or(0) as usize;
        assert!(pos + blen <= buf.len(), "truncated response body");
        let body = buf[pos..pos + blen].to_vec();
        pos += blen;
        let status = meta["status"].as_u64().unwrap() as u16;
        let headers = meta["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                (
                    p[0].as_str().unwrap().to_string(),
                    p[1].as_str().unwrap().to_string(),
                )
            })
            .collect();
        out.push((status, headers, body));
    }
    out
}

fn scenario_frames() -> Vec<u8> {
    let mut all = Vec::new();
    all.extend(encode_frame("PUT", "/s3/pure-bucket", b""));
    let body = b"pure wasi body stream".to_vec();
    all.extend(encode_frame("PUT", "/s3/pure-bucket/obj.bin", &body));
    all.extend(encode_frame("GET", "/s3/pure-bucket/obj.bin", b""));
    // Early-rejected key with a non-empty body must be drained so the following frame stays aligned.
    all.extend(encode_frame(
        "PUT",
        "/s3/pure-bucket/../bad",
        b"UNCONSUMED_BODY_BYTES",
    ));
    all.extend(encode_frame("GET", "/s3/pure-bucket", &[]));
    all
}

fn assert_scenario_results(frames: &[(u16, Vec<(String, String)>, Vec<u8>)], host_dir: &Path) {
    assert_eq!(
        frames.len(),
        5,
        "expected 5 response frames, got {frames:?}"
    );
    assert_eq!(frames[0].0, 200, "CreateBucket should be 200");
    assert_eq!(frames[1].0, 200, "PutObject should be 200");
    assert_eq!(frames[2].0, 200);
    assert_eq!(frames[2].2, b"pure wasi body stream");
    assert_eq!(frames[3].0, 400, "traversal key should be rejected");
    assert_eq!(
        frames[4].0, 200,
        "frame after rejected body must stay aligned"
    );
    assert!(String::from_utf8_lossy(&frames[4].2).contains("obj.bin"));
    assert_eq!(
        fs::read(
            host_dir
                .join("buckets/pure-bucket")
                .join(wasm_workers_rs::s3::sha256_hex(b"obj.bin"))
        )
        .unwrap(),
        b"pure wasi body stream",
        "object must be persisted into host dir via WASI preopen /data"
    );
}

fn temp_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(".s3-compat-run/rust-wasi-tests")
        .join(format!(
            "wws-s3-wasi-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test(flavor = "current_thread")]
async fn pure_wasi_module_imports_and_stdio_via_wasmtime_library() {
    use wasmtime::{Config, Engine, Linker, Store};
    use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
    use wasmtime_wasi::{p1, FsPerms, WasiCtxBuilder};

    let bytes = include_bytes!("../../../vendor/s3/prebuilt/s3-wasi.wasm");
    let mut cfg = Config::default();
    cfg.wasm_component_model(false);
    let engine = Engine::new(&cfg).unwrap();
    let module = wasmtime::Module::from_binary(&engine, bytes).unwrap();
    for imp in module.imports() {
        assert_eq!(
            imp.module(),
            "wasi_snapshot_preview1",
            "pure WASI module must not import custom host module {}",
            imp.module()
        );
    }

    let host_dir = temp_dir("lib");
    let stdin_bytes = scenario_frames();
    let input = MemoryInputPipe::new(stdin_bytes);
    let output = MemoryOutputPipe::new(64 * 1024 * 1024);

    let mut wasi_builder = WasiCtxBuilder::new();
    wasi_builder.envs(&[
        ("S3_PREFIX".to_string(), "/s3".to_string()),
        ("S3_ROOT".to_string(), "/data".to_string()),
        ("S3_ACCESS_KEY".to_string(), AK.to_string()),
        ("S3_SECRET_KEY".to_string(), SK.to_string()),
        ("S3_REGION".to_string(), "us-east-1".to_string()),
    ]);
    wasi_builder
        .preopened_dir(&host_dir, "/data", FsPerms::ReadWrite)
        .expect("preopen /data failed");
    wasi_builder
        .stdin(input)
        .stdout(output.clone())
        .inherit_stderr();

    let ctx = wasi_builder.build_p1();
    let mut linker: Linker<p1::WasiP1Ctx> = Linker::new(&engine);
    p1::add_to_linker_async(&mut linker, |c| c).unwrap();

    let mut store = Store::new(&engine, ctx);
    linker.module_async(&mut store, "", &module).await.unwrap();
    let start = linker
        .get_default(&mut store, "")
        .expect("get default export")
        .typed::<(), ()>(&store)
        .expect("default func type");
    start
        .call_async(&mut store, ())
        .await
        .expect("wasm _start execution");

    let out_bytes = output.contents().to_vec();
    let frames = parse_response_frames(&out_bytes);
    assert_scenario_results(&frames, &host_dir);
    let _ = fs::remove_dir_all(&host_dir);
}

#[test]
fn standalone_wasmtime_cli_process_runs_pure_wasi_s3() {
    let home_wt = std::env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join(".wasmtime/bin/wasmtime"))
        .filter(|p| p.exists());
    let wasmtime_bin = std::env::var("WASMTIME")
        .ok()
        .map(PathBuf::from)
        .or(home_wt)
        .unwrap_or_else(|| PathBuf::from("wasmtime"));

    let probe = Command::new(&wasmtime_bin).arg("--version").output();
    if probe.map(|o| !o.status.success()).unwrap_or(true) {
        eprintln!("skipping standalone wasmtime CLI test: wasmtime binary not available");
        return;
    }

    let host_dir = temp_dir("cli");
    let wasm_abs = fs::canonicalize(WASM_PATH).unwrap();
    let mut cmd = Command::new(&wasmtime_bin);
    cmd.arg("run")
        .arg("--dir")
        .arg(format!("{}::/data", host_dir.display()))
        .arg("--env")
        .arg("S3_PREFIX=/s3")
        .arg("--env")
        .arg("S3_ROOT=/data")
        .arg("--env")
        .arg(format!("S3_ACCESS_KEY={AK}"))
        .arg("--env")
        .arg(format!("S3_SECRET_KEY={SK}"))
        .arg("--env")
        .arg("S3_REGION=us-east-1")
        .arg(&wasm_abs)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("failed to spawn wasmtime CLI");
    let input = scenario_frames();
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let out = child.wait_with_output().expect("wait for wasmtime CLI");
    assert!(
        out.status.success(),
        "wasmtime CLI failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let frames = parse_response_frames(&out.stdout);
    assert_scenario_results(&frames, &host_dir);
    let _ = fs::remove_dir_all(&host_dir);
}
