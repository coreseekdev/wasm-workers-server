use actix_web::{http::header, HttpRequest, HttpResponse};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../../vendor/pglite/dist/"]
struct PgliteAssets;

const INDEX_HTML: &str = include_str!("lab/index.html");
const LAB_MAIN_JS: &str = include_str!("lab/lab-main.js");
const BROKER_JS: &str = include_str!("lab/broker-worker.js");
const GUEST_JS: &str = include_str!("lab/guest-worker.js");
const WASI_JS: &str = include_str!("lab/wasi-p1.js");
const FS_WORKER_JS: &str = include_str!("lab/fs-worker.js");
const VALKEY_WASM: &[u8] = include_bytes!("../../../vendor/valkey-wasm/prebuilt/valkey.wasm");
const S3_WASM: &[u8] = include_bytes!("../../../vendor/s3/prebuilt/s3.wasm");

fn content_type_for(name: &str) -> &'static str {
    if name.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if name.ends_with(".js") || name.ends_with(".mjs") {
        "text/javascript; charset=utf-8"
    } else if name.ends_with(".wasm") {
        "application/wasm"
    } else if name.ends_with(".json") {
        "application/json; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

fn respond_with_headers(req: HttpRequest, content_type: &str, body: Vec<u8>) -> HttpResponse {
    let mut builder = HttpResponse::Ok();
    builder.insert_header((header::CONTENT_TYPE, content_type));
    builder.insert_header(("Cross-Origin-Opener-Policy", "same-origin"));
    builder.insert_header(("Cross-Origin-Embedder-Policy", "require-corp"));
    builder.insert_header(("Cross-Origin-Resource-Policy", "cross-origin"));
    builder.insert_header(("Cache-Control", "no-store"));
    builder.insert_header((
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; connect-src 'self' http://127.0.0.1:* http://localhost:* https:; img-src 'self' data:; style-src 'self' 'unsafe-inline'",
    ));
    let _ = &req;
    builder.body(body)
}

pub async fn lab_service(req: HttpRequest) -> HttpResponse {
    let path = req.path();
    if path == "/" || path == "/_lab" || path == "/_lab/" {
        return respond_with_headers(
            req,
            "text/html; charset=utf-8",
            INDEX_HTML.as_bytes().to_vec(),
        );
    }

    let rest = match path.strip_prefix("/_lab/") {
        Some(r) => r,
        None => return HttpResponse::NotFound().body("not found"),
    };

    match rest {
        "index.html" => {
            return respond_with_headers(
                req,
                "text/html; charset=utf-8",
                INDEX_HTML.as_bytes().to_vec(),
            )
        }
        "lab-main.js" => {
            return respond_with_headers(
                req,
                "text/javascript; charset=utf-8",
                LAB_MAIN_JS.as_bytes().to_vec(),
            )
        }
        "broker-worker.js" => {
            return respond_with_headers(
                req,
                "text/javascript; charset=utf-8",
                BROKER_JS.as_bytes().to_vec(),
            )
        }
        "guest-worker.js" => {
            return respond_with_headers(
                req,
                "text/javascript; charset=utf-8",
                GUEST_JS.as_bytes().to_vec(),
            )
        }
        "wasi-p1.js" => {
            return respond_with_headers(
                req,
                "text/javascript; charset=utf-8",
                WASI_JS.as_bytes().to_vec(),
            )
        }
        "fs-worker.js" => {
            return respond_with_headers(
                req,
                "text/javascript; charset=utf-8",
                FS_WORKER_JS.as_bytes().to_vec(),
            )
        }
        "valkey.wasm" => {
            return respond_with_headers(req, "application/wasm", VALKEY_WASM.to_vec())
        }
        "s3.wasm" => return respond_with_headers(req, "application/wasm", S3_WASM.to_vec()),
        _ => {}
    }

    if let Some(rel) = rest.strip_prefix("pglite/") {
        if rel.contains("..") {
            return HttpResponse::BadRequest().body("invalid path");
        }
        if let Some(file) = PgliteAssets::get(rel) {
            let ct = content_type_for(rel);
            return respond_with_headers(req, ct, file.data.into_owned());
        }
        return HttpResponse::NotFound().body("asset not found");
    }

    HttpResponse::NotFound().body("not found")
}
