use serde_json::json;
use std::fs;
use std::path::PathBuf;
use wasm_workers_rs::s3::{
    amz_datetime_from_unix, compute_v4_signature, sha256_hex, unix_now, uri_encode_key,
};
use wasm_workers_rs::web::{Body, Request};
use wws_s3::S3Server;

const AK: &str = "test-ak";
const SK: &str = "test-secret-key";
const REGION: &str = "us-east-1";

fn test_server(name: &str, allow_anon: bool, min_part_size: u64) -> (S3Server, PathBuf) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(".s3-compat-run/rust-tests")
        .join(format!("wws-s3-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let srv = S3Server::new(
        dir.clone(),
        "/s3".to_string(),
        AK.to_string(),
        SK.to_string(),
        REGION.to_string(),
        allow_anon,
        min_part_size,
    );
    (srv, dir)
}

fn make_req(
    _srv: &S3Server,
    method: &str,
    path: &str,
    query: &[(String, String)],
    extra_headers: &[(String, String)],
    body: &[u8],
    key_override: Option<&str>,
    sk_override: Option<&str>,
) -> Request {
    let amz_date = amz_datetime_from_unix(unix_now());
    let date = amz_date[..8].to_string();
    let payload_hash = if extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("x-amz-content-sha256"))
    {
        extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-amz-content-sha256"))
            .unwrap()
            .1
            .clone()
    } else {
        sha256_hex(body)
    };
    let mut headers: Vec<(String, String)> = vec![
        ("host".to_string(), "127.0.0.1:8088".to_string()),
        ("x-amz-date".to_string(), amz_date.clone()),
        ("x-amz-content-sha256".to_string(), payload_hash.clone()),
    ];
    for (k, v) in extra_headers {
        if !k.eq_ignore_ascii_case("x-amz-content-sha256") {
            headers.push((k.to_ascii_lowercase(), v.clone()));
        }
    }
    let signed_names: Vec<String> = headers.iter().map(|(k, _)| k.clone()).collect();
    let canon_q = wasm_workers_rs::s3::canonical_query_from_pairs(query);
    let (sig, sh) = compute_v4_signature(
        method,
        &wasm_workers_rs::s3::canonical_uri_from_path(path),
        &canon_q,
        &headers,
        &signed_names,
        &payload_hash,
        sk_override.unwrap_or(SK),
        &date,
        REGION,
        "s3",
        &amz_date,
    );
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{date}/{REGION}/s3/aws4_request, SignedHeaders={sh}, Signature={sig}",
        key_override.unwrap_or(AK)
    );
    headers.push(("authorization".to_string(), auth));
    if !headers.iter().any(|(k, _)| k == "content-type") && !body.is_empty() {
        headers.push((
            "content-type".to_string(),
            "application/octet-stream".to_string(),
        ));
    }
    let q_str = wasm_workers_rs::s3::canonical_query_from_pairs(query);
    let url = if q_str.is_empty() {
        format!("http://127.0.0.1:8088{path}")
    } else {
        format!("http://127.0.0.1:8088{path}?{q_str}")
    };
    let meta = json!({
        "method": method,
        "url": url,
        "headers": headers,
        "params": {},
        "query": query.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
    });
    Request::from_meta_and_body(&meta, Body::from(body.to_vec()))
}

fn send(
    srv: &S3Server,
    method: &str,
    path: &str,
    query: &[(String, String)],
    extra_headers: &[(String, String)],
    body: &[u8],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let req = make_req(srv, method, path, query, extra_headers, body, None, None);
    let resp = srv.handle(req);
    let status = resp.status().as_u16();
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let bytes = resp.into_body().bytes().unwrap_or_default();
    (status, headers, bytes)
}

fn hval(headers: &[(String, String)], key: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.clone())
}

#[test]
fn bucket_crud_and_auth_rejection() {
    let (srv, dir) = test_server("bucket", false, 1024);

    let (s, _, _) = send(&srv, "PUT", "/s3/my-bucket", &[], &[], b"");
    assert_eq!(s, 200);
    // Same-owner duplicate CreateBucket is idempotent 200 OK (AWS S3 semantics).
    let (s, _, _) = send(&srv, "PUT", "/s3/my-bucket", &[], &[], b"");
    assert_eq!(s, 200);
    let (s, _, _) = send(&srv, "PUT", "/s3/bad_BUCKET", &[], &[], b"");
    assert_eq!(s, 400);

    let (s, headers, _) = send(&srv, "HEAD", "/s3/missing-bucket", &[], &[], b"");
    assert_eq!(s, 404);
    assert_eq!(hval(&headers, "x-amz-error-code").unwrap(), "NoSuchBucket");

    // Wrong secret rejected with 403.
    let req = make_req(
        &srv,
        "GET",
        "/s3",
        &[],
        &[],
        b"",
        None,
        Some("wrong-secret"),
    );
    let resp = srv.handle(req);
    assert_eq!(resp.status().as_u16(), 403);
    assert_eq!(
        hval(
            &resp
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap().to_string()))
                .collect::<Vec<_>>(),
            "x-amz-error-code"
        )
        .unwrap(),
        "SignatureDoesNotMatch"
    );

    // Put object then verify bucket not empty error, then clean and delete.
    let (s, _, _) = send(&srv, "PUT", "/s3/my-bucket/a.txt", &[], &[], b"hello");
    assert_eq!(s, 200);
    let (s, _, body) = send(&srv, "DELETE", "/s3/my-bucket", &[], &[], b"");
    assert_eq!(s, 409);
    assert!(String::from_utf8_lossy(&body).contains("BucketNotEmpty"));
    send(&srv, "DELETE", "/s3/my-bucket/a.txt", &[], &[], b"");
    let (s, _, _) = send(&srv, "DELETE", "/s3/my-bucket", &[], &[], b"");
    assert_eq!(s, 204);
    let (s, _, _) = send(&srv, "DELETE", "/s3/my-bucket", &[], &[], b"");
    assert_eq!(s, 404);

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn object_put_get_range_copy_and_batch_delete() {
    let (srv, dir) = test_server("obj", false, 1024);
    send(&srv, "PUT", "/s3/data-bucket", &[], &[], b"");

    let payload = b"0123456789abcdef-binary-\x00\xff-body";
    let md5_expected = format!(
        "\"{}\"",
        hex::encode(<md5::Md5 as sha2::Digest>::digest(payload))
    );
    let extra = vec![
        (
            "content-type".to_string(),
            "application/octet-stream".to_string(),
        ),
        ("x-amz-meta-color".to_string(), "blue".to_string()),
    ];
    let (s, headers, _) = send(
        &srv,
        "PUT",
        "/s3/data-bucket/docs/hello%20world.txt",
        &[],
        &extra,
        payload,
    );
    assert_eq!(s, 200);
    assert_eq!(hval(&headers, "etag").unwrap(), md5_expected);

    let (s, headers, body) = send(
        &srv,
        "GET",
        "/s3/data-bucket/docs/hello%20world.txt",
        &[],
        &[],
        b"",
    );
    assert_eq!(s, 200);
    assert_eq!(body, payload);
    assert_eq!(hval(&headers, "x-amz-meta-color").unwrap(), "blue");
    assert_eq!(
        hval(&headers, "content-length").unwrap(),
        payload.len().to_string()
    );

    let (s, headers, body) = send(
        &srv,
        "GET",
        "/s3/data-bucket/docs/hello%20world.txt",
        &[],
        &[("range".to_string(), "bytes=2-7".to_string())],
        b"",
    );
    assert_eq!(s, 206);
    assert_eq!(body, b"234567");
    assert_eq!(
        hval(&headers, "content-range").unwrap(),
        format!("bytes 2-7/{}", payload.len())
    );

    let (s, _, _) = send(
        &srv,
        "GET",
        "/s3/data-bucket/docs/hello%20world.txt",
        &[],
        &[("if-none-match".to_string(), md5_expected.clone())],
        b"",
    );
    assert_eq!(s, 304);

    // CopyObject via encoded copy-source.
    let copy_hdr = format!("/data-bucket/{}", uri_encode_key("docs/hello world.txt"));
    let (s, _, body) = send(
        &srv,
        "PUT",
        "/s3/data-bucket/copies/copy2.txt",
        &[],
        &[("x-amz-copy-source".to_string(), copy_hdr)],
        b"",
    );
    assert_eq!(s, 200);
    assert!(String::from_utf8_lossy(&body).contains("CopyObjectResult"));
    let (s, _, body2) = send(
        &srv,
        "GET",
        "/s3/data-bucket/copies/copy2.txt",
        &[],
        &[],
        b"",
    );
    assert_eq!(s, 200);
    assert_eq!(body2, payload);

    // Traversal / malformed keys rejected, no escape on FS.
    for bad_key in ["../escape.txt", "a/../b", "a/./b"] {
        let (s, _, _) = send(
            &srv,
            "PUT",
            &format!("/s3/data-bucket/{bad_key}"),
            &[],
            &[],
            b"bad",
        );
        assert_eq!(s, 400, "expected 400 for key {bad_key}");
    }
    assert!(!dir.join("escape.txt").exists());

    // Batch delete.
    let del_xml = b"<Delete><Object><Key>docs/hello world.txt</Key></Object><Object><Key>copies/copy2.txt</Key></Object></Delete>";
    let (s, _, body) = send(
        &srv,
        "POST",
        "/s3/data-bucket",
        &[("delete".into(), "".into())],
        &[],
        del_xml,
    );
    assert_eq!(s, 200);
    let out = String::from_utf8_lossy(&body);
    assert_eq!(out.matches("<Deleted>").count(), 2);
    let (s, _, _) = send(
        &srv,
        "GET",
        "/s3/data-bucket/docs/hello%20world.txt",
        &[],
        &[],
        b"",
    );
    assert_eq!(s, 404);

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn list_objects_v2_delimiter_pagination_and_url_encoding() {
    let (srv, dir) = test_server("list", true, 1024);
    send(&srv, "PUT", "/s3/test-bk", &[], &[], b"");
    let keys = [
        "a.txt",
        "dir/b.txt",
        "dir/sub/c.txt",
        "dir2/d.txt",
        "中 文.txt",
    ];
    for k in keys {
        let enc = uri_encode_key(k);
        let (s, _, _) = send(&srv, "PUT", &format!("/s3/test-bk/{enc}"), &[], &[], b"x");
        assert_eq!(s, 200, "put {k}");
    }

    let (s, _, body) = send(
        &srv,
        "GET",
        "/s3/test-bk",
        &[
            ("list-type".into(), "2".into()),
            ("delimiter".into(), "/".into()),
            ("encoding-type".into(), "url".into()),
        ],
        &[],
        b"",
    );
    assert_eq!(s, 200);
    let xml = String::from_utf8_lossy(&body).to_string();
    assert!(xml.contains("<Contents>"), "{xml}");
    assert!(
        xml.contains("<CommonPrefixes><Prefix>dir/</Prefix></CommonPrefixes>"),
        "{xml}"
    );
    assert!(
        xml.contains("<CommonPrefixes><Prefix>dir2/</Prefix></CommonPrefixes>"),
        "{xml}"
    );
    assert!(
        xml.contains("%E4%B8%AD%20%E6%96%87.txt"),
        "url-encoded key expected: {xml}"
    );

    // Paginate with max-keys=2 and continuation tokens, verify every key appears once.
    let mut token: Option<String> = None;
    let mut seen = Vec::new();
    for _ in 0..10 {
        let mut q = vec![
            ("list-type".to_string(), "2".to_string()),
            ("max-keys".to_string(), "2".to_string()),
        ];
        if let Some(t) = &token {
            q.push(("continuation-token".to_string(), t.clone()));
        }
        let (_, _, body) = send(&srv, "GET", "/s3/test-bk", &q, &[], b"");
        let xml = String::from_utf8_lossy(&body).to_string();
        for block in wasm_workers_rs::s3::extract_blocks(&xml, "Contents") {
            seen.push(wasm_workers_rs::s3::extract_tag(block, "Key").unwrap());
        }
        if wasm_workers_rs::s3::extract_tag(&xml, "IsTruncated").as_deref() == Some("true") {
            token = wasm_workers_rs::s3::extract_tag(&xml, "NextContinuationToken");
            assert!(token.is_some());
        } else {
            break;
        }
    }
    seen.sort();
    let mut expected: Vec<String> = keys.iter().map(|s| s.to_string()).collect();
    expected.sort();
    assert_eq!(seen, expected);

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn multipart_lifecycle_etag_and_errors() {
    let (srv, dir) = test_server("mpu", false, 1024);
    send(&srv, "PUT", "/s3/mp-bucket", &[], &[], b"");

    let (s, _, body) = send(
        &srv,
        "POST",
        "/s3/mp-bucket/big/file.bin",
        &[("uploads".into(), "".into())],
        &[],
        b"",
    );
    assert_eq!(s, 200);
    let upload_id =
        wasm_workers_rs::s3::extract_tag(&String::from_utf8_lossy(&body), "UploadId").unwrap();

    let p1 = vec![b'a'; 2048];
    let p2 = b"short".to_vec();

    // Non-final part too small -> EntityTooSmall.
    send(
        &srv,
        "PUT",
        "/s3/mp-bucket/big/file.bin",
        &[
            ("partNumber".into(), "1".into()),
            ("uploadId".into(), upload_id.clone()),
        ],
        &[],
        &p1,
    );
    send(
        &srv,
        "PUT",
        "/s3/mp-bucket/big/file.bin",
        &[
            ("partNumber".into(), "2".into()),
            ("uploadId".into(), upload_id.clone()),
        ],
        &[],
        &p2,
    );
    let complete_wrong_order = b"<CompleteMultipartUpload><Part><PartNumber>2</PartNumber><ETag>\"x\"</ETag></Part><Part><PartNumber>1</PartNumber><ETag>\"y\"</ETag></Part></CompleteMultipartUpload>";
    let (s, _, body) = send(
        &srv,
        "POST",
        "/s3/mp-bucket/big/file.bin",
        &[("uploadId".into(), upload_id.clone())],
        &[],
        complete_wrong_order,
    );
    assert_eq!(s, 400);
    assert!(String::from_utf8_lossy(&body).contains("InvalidPartOrder"));

    // Valid part numbers & etags.
    let e1 = hex::encode(<md5::Md5 as sha2::Digest>::digest(&p1));
    let e2 = hex::encode(<md5::Md5 as sha2::Digest>::digest(&p2));
    let complete_ok = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"{e1}\"</ETag></Part><Part><PartNumber>2</PartNumber><ETag>\"{e2}\"</ETag></Part></CompleteMultipartUpload>"
    );
    let (s, _, body) = send(
        &srv,
        "POST",
        "/s3/mp-bucket/big/file.bin",
        &[("uploadId".into(), upload_id.clone())],
        &[],
        complete_ok.as_bytes(),
    );
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&body));

    // Verify ETag is md5-of-binary-md5s with -2 suffix.
    let mut concat_md5 = hex::decode(&e1).unwrap();
    concat_md5.extend_from_slice(&hex::decode(&e2).unwrap());
    let expected_etag = format!(
        "\"{}-2\"",
        hex::encode(<md5::Md5 as sha2::Digest>::digest(&concat_md5))
    );
    let (s, headers, got) = send(&srv, "GET", "/s3/mp-bucket/big/file.bin", &[], &[], b"");
    assert_eq!(s, 200);
    assert_eq!(hval(&headers, "etag").unwrap(), expected_etag);
    let mut expected_body = p1.clone();
    expected_body.extend_from_slice(&p2);
    assert_eq!(got, expected_body);

    // UploadId now gone -> abort returns 404 NoSuchUpload.
    let (s, _, _) = send(
        &srv,
        "DELETE",
        "/s3/mp-bucket/big/file.bin",
        &[("uploadId".into(), upload_id.clone())],
        &[],
        b"",
    );
    assert_eq!(s, 404);

    // Abort flow on fresh upload.
    let (_, _, body) = send(
        &srv,
        "POST",
        "/s3/mp-bucket/other.bin",
        &[("uploads".into(), "".into())],
        &[],
        b"",
    );
    let uid2 =
        wasm_workers_rs::s3::extract_tag(&String::from_utf8_lossy(&body), "UploadId").unwrap();
    let (s, _, _) = send(
        &srv,
        "DELETE",
        "/s3/mp-bucket/other.bin",
        &[("uploadId".into(), uid2.clone())],
        &[],
        b"",
    );
    assert_eq!(s, 204);

    // Wrong SHA256 body header yields XAmzContentSHA256Mismatch and leaves no temp files behind.
    let fake_sha = sha256_hex(b"different payload");
    let (s, _, body) = send(
        &srv,
        "PUT",
        "/s3/mp-bucket/sha-test.bin",
        &[],
        &[("x-amz-content-sha256".into(), fake_sha)],
        b"actual body",
    );
    assert_eq!(s, 400, "{}", String::from_utf8_lossy(&body));
    assert!(String::from_utf8_lossy(&body).contains("XAmzContentSHA256Mismatch"));
    for entry in fs::read_dir(dir.join("buckets/mp-bucket")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(!name.starts_with(".wws-tmp-"), "temp file leaked: {name}");
    }

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn presigned_url_signature_verification() {
    let (srv, dir) = test_server("presign", false, 1024);
    send(&srv, "PUT", "/s3/presign-bucket", &[], &[], b"");

    let amz_date = amz_datetime_from_unix(unix_now());
    let date = &amz_date[..8];
    let path = "/s3/presign-bucket/hello.txt";
    let cred = format!("{AK}/{date}/{REGION}/s3/aws4_request");
    let q = vec![
        (
            "X-Amz-Algorithm".to_string(),
            "AWS4-HMAC-SHA256".to_string(),
        ),
        ("X-Amz-Credential".to_string(), cred),
        ("X-Amz-Date".to_string(), amz_date.clone()),
        ("X-Amz-Expires".to_string(), "300".to_string()),
        ("X-Amz-SignedHeaders".to_string(), "host".to_string()),
    ];
    let canon_q = wasm_workers_rs::s3::canonical_query_from_pairs(&q);
    let (sig, _) = compute_v4_signature(
        "GET",
        path,
        &canon_q,
        &[("host".to_string(), "127.0.0.1:8088".to_string())],
        &["host".to_string()],
        &sha256_hex(b""),
        SK,
        date,
        REGION,
        "s3",
        &amz_date,
    );
    let mut q2 = q.clone();
    q2.push(("X-Amz-Signature".to_string(), sig));
    let req = make_req(&srv, "GET", path, &q2, &[], b"", None, None);
    // Strip Authorization header to simulate a pure presigned URL request.
    let mut req = req;
    req.headers_mut().remove("authorization");
    let resp = srv.handle(req);
    assert_eq!(resp.status().as_u16(), 404); // object doesn't exist yet -> NoSuchKey, proves auth passed!

    fs::remove_dir_all(&dir).ok();
}
