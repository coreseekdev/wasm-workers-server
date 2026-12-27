use base64::Engine as _;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Barrier;
use wasm_workers_rs::http;
use wasm_workers_rs::s3::{
    amz_datetime_from_unix, canonical_query_from_pairs, canonical_uri_from_path,
    compute_v4_signature, sha256_hex, unix_now, UNSIGNED_PAYLOAD,
};
use wasm_workers_rs::web::{Body, Request};
use wws_s3::S3Server;

const AK: &str = "test-ak";
const SK: &str = "test-secret-key";
const REGION: &str = "us-east-1";

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn test_server(name: &str) -> S3Server {
    let seq = TEST_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(".s3-compat-run/rust-tests-adv")
        .join(format!("{name}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    S3Server::new(
        dir,
        "/s3".to_string(),
        AK.to_string(),
        SK.to_string(),
        REGION.to_string(),
        false,
        5 * 1024 * 1024,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_req(
    method: &str,
    path: &str,
    query: &[(String, String)],
    extra_headers: &[(&str, &str)],
    body: &[u8],
    signed: bool,
    host_override: Option<&str>,
) -> Request {
    let host = host_override.unwrap_or("127.0.0.1:18088");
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
            .to_string()
    } else {
        sha256_hex(body)
    };

    let mut headers: Vec<(String, String)> = vec![("host".to_string(), host.to_string())];
    if signed {
        headers.push(("x-amz-date".to_string(), amz_date.clone()));
        headers.push(("x-amz-content-sha256".to_string(), payload_hash.clone()));
    }
    for (k, v) in extra_headers {
        let kl = k.to_ascii_lowercase();
        if kl != "host" && kl != "x-amz-content-sha256" && !(signed && kl == "authorization") {
            headers.push((kl, v.to_string()));
        }
    }

    if signed {
        let signed_names: Vec<String> = headers.iter().map(|(k, _)| k.clone()).collect();
        let canon_q = canonical_query_from_pairs(query);
        let (sig, sh) = compute_v4_signature(
            method,
            &canonical_uri_from_path(path),
            &canon_q,
            &headers,
            &signed_names,
            &payload_hash,
            SK,
            &date,
            REGION,
            "s3",
            &amz_date,
        );
        headers.push((
            "authorization".to_string(),
            format!(
                "AWS4-HMAC-SHA256 Credential={AK}/{date}/{REGION}/s3/aws4_request, SignedHeaders={sh}, Signature={sig}"
            ),
        ));
    }

    let q_str = canonical_query_from_pairs(query);
    let url = if q_str.is_empty() {
        format!("http://{host}{path}")
    } else {
        format!("http://{host}{path}?{q_str}")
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
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let req = build_req(method, path, query, extra_headers, body, true, None);
    read_resp(srv.handle(req))
}

fn anon_send(
    srv: &S3Server,
    method: &str,
    path: &str,
    query: &[(String, String)],
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let req = build_req(method, path, query, extra_headers, body, false, None);
    read_resp(srv.handle(req))
}

fn read_resp(resp: http::Response<Body>) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                String::from_utf8_lossy(v.as_bytes()).to_string(),
            )
        })
        .collect();
    let body = read_all(resp.into_body());
    (status, headers, body)
}

fn read_all(mut b: Body) -> Vec<u8> {
    let mut out = Vec::new();
    std::io::copy(&mut b, &mut out).unwrap();
    out
}

fn hval<'a>(h: &'a [(String, String)], k: &str) -> Option<&'a str> {
    h.iter().find(|(hk, _)| hk == k).map(|(_, v)| v.as_str())
}

fn code_of(body: &[u8]) -> String {
    let s = String::from_utf8_lossy(body);
    let a = s.find("<Code>").unwrap_or(0) + 6;
    let b = s[a..].find("</Code>").map(|i| a + i).unwrap_or(s.len());
    s.get(a..b).unwrap_or("").to_string()
}

fn q(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn create_bucket(srv: &S3Server, b: &str) {
    let (s, _, body) = send(srv, "PUT", &format!("/s3/{b}"), &[], &[], b"");
    assert_eq!(
        s,
        200,
        "create bucket {b}: {}",
        String::from_utf8_lossy(&body)
    );
}

fn put_obj(srv: &S3Server, b: &str, k: &str, data: &[u8]) {
    let (s, _, body) = send(srv, "PUT", &format!("/s3/{b}/{k}"), &[], &[], data);
    assert_eq!(s, 200, "put {b}/{k}: {}", String::from_utf8_lossy(&body));
}

fn get_obj(srv: &S3Server, b: &str, k: &str) -> (u16, Vec<u8>) {
    let (s, _, body) = send(srv, "GET", &format!("/s3/{b}/{k}"), &[], &[], b"");
    (s, body)
}

#[test]
fn object_tagging_crud_limits_copy_and_mpu() {
    let srv = test_server("obj-tags");
    create_bucket(&srv, "tag-bucket");
    put_obj(&srv, "tag-bucket", "k", b"hello");

    let xml = r#"<Tagging><TagSet><Tag><Key>b</Key><Value>x&amp;y</Value></Tag><Tag><Key>a</Key><Value>1</Value></Tag></TagSet></Tagging>"#;
    let (s, _, _) = send(
        &srv,
        "PUT",
        "/s3/tag-bucket/k",
        &q(&[("tagging", "")]),
        &[],
        xml.as_bytes(),
    );
    assert_eq!(s, 200);

    let (s, _, body) = send(
        &srv,
        "GET",
        "/s3/tag-bucket/k",
        &q(&[("tagging", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 200);
    let txt = String::from_utf8_lossy(&body);
    assert!(txt.contains("<Key>b</Key><Value>x&amp;y</Value>"), "{txt}");

    let (_, hdr, _) = send(&srv, "HEAD", "/s3/tag-bucket/k", &[], &[], b"");
    assert_eq!(hval(&hdr, "x-amz-tagging-count"), Some("2"));
    let etag_before = hval(&hdr, "etag").unwrap().to_string();

    let tags11: String = (0..11)
        .map(|i| format!("<Tag><Key>k{i}</Key><Value>v</Value></Tag>"))
        .collect();
    let (s, _, body) = send(
        &srv,
        "PUT",
        "/s3/tag-bucket/k",
        &q(&[("tagging", "")]),
        &[],
        format!("<Tagging><TagSet>{tags11}</TagSet></Tagging>").as_bytes(),
    );
    assert_eq!((s, code_of(&body).as_str()), (400, "InvalidTag"));

    let dup = "<Tagging><TagSet><Tag><Key>d</Key><Value>1</Value></Tag><Tag><Key>d</Key><Value>2</Value></Tag></TagSet></Tagging>";
    let (s, _, body) = send(
        &srv,
        "PUT",
        "/s3/tag-bucket/k",
        &q(&[("tagging", "")]),
        &[],
        dup.as_bytes(),
    );
    assert_eq!((s, code_of(&body).as_str()), (400, "InvalidTag"));

    let k129 = "x".repeat(129);
    let longk =
        format!("<Tagging><TagSet><Tag><Key>{k129}</Key><Value>v</Value></Tag></TagSet></Tagging>");
    let (s, _, _) = send(
        &srv,
        "PUT",
        "/s3/tag-bucket/k",
        &q(&[("tagging", "")]),
        &[],
        longk.as_bytes(),
    );
    assert_eq!(s, 400);

    let k128 = "x".repeat(128);
    let v256 = "v".repeat(256);
    let ok_max = format!(
        "<Tagging><TagSet><Tag><Key>{k128}</Key><Value>{v256}</Value></Tag></TagSet></Tagging>"
    );
    let (s, _, _) = send(
        &srv,
        "PUT",
        "/s3/tag-bucket/k",
        &q(&[("tagging", "")]),
        &[],
        ok_max.as_bytes(),
    );
    assert_eq!(s, 200);

    // Restore two-tag state and verify ETag untouched by tag-only operations.
    let (s, _, _) = send(
        &srv,
        "PUT",
        "/s3/tag-bucket/k",
        &q(&[("tagging", "")]),
        &[],
        xml.as_bytes(),
    );
    assert_eq!(s, 200);
    let (_, hdr, _) = send(&srv, "HEAD", "/s3/tag-bucket/k", &[], &[], b"");
    assert_eq!(hval(&hdr, "etag").unwrap(), etag_before);

    // CopyObject COPY default and REPLACE directive.
    let (s, _, _) = send(
        &srv,
        "PUT",
        "/s3/tag-bucket/copy1",
        &[],
        &[("x-amz-copy-source", "/tag-bucket/k")],
        b"",
    );
    assert_eq!(s, 200);
    let (s, _, _) = send(
        &srv,
        "PUT",
        "/s3/tag-bucket/copy2",
        &[],
        &[
            ("x-amz-copy-source", "/tag-bucket/k"),
            ("x-amz-tagging-directive", "REPLACE"),
            ("x-amz-tagging", "n=1"),
        ],
        b"",
    );
    assert_eq!(s, 200);
    let (_, _, b1) = send(
        &srv,
        "GET",
        "/s3/tag-bucket/copy1",
        &q(&[("tagging", "")]),
        &[],
        b"",
    );
    let (_, _, b2) = send(
        &srv,
        "GET",
        "/s3/tag-bucket/copy2",
        &q(&[("tagging", "")]),
        &[],
        b"",
    );
    assert!(String::from_utf8_lossy(&b1).contains("<Key>a</Key>"));
    assert!(String::from_utf8_lossy(&b2).contains("<Key>n</Key><Value>1</Value>"));
    assert!(!String::from_utf8_lossy(&b2).contains("<Key>a</Key>"));

    // PutObject header tagging including key without '='.
    put_obj_hdr_tags(&srv);

    // Multipart tag propagation.
    let (s, _, mb) = send(
        &srv,
        "POST",
        "/s3/tag-bucket/mk",
        &q(&[("uploads", "")]),
        &[("x-amz-tagging", "mk=mv")],
        b"",
    );
    assert_eq!(s, 200);
    let ms = String::from_utf8_lossy(&mb);
    let uid = ms
        .split("<UploadId>")
        .nth(1)
        .unwrap()
        .split("</UploadId>")
        .next()
        .unwrap()
        .to_string();
    let (s, ph, _) = send(
        &srv,
        "PUT",
        "/s3/tag-bucket/mk",
        &q(&[("partNumber", "1"), ("uploadId", &uid)]),
        &[],
        b"part-body",
    );
    assert_eq!(s, 200);
    let et = hval(&ph, "etag").unwrap().to_string();
    let cxml = format!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{et}</ETag></Part></CompleteMultipartUpload>");
    let (s, _, cb) = send(
        &srv,
        "POST",
        "/s3/tag-bucket/mk",
        &q(&[("uploadId", &uid)]),
        &[],
        cxml.as_bytes(),
    );
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&cb));
    let (_, _, tgb) = send(
        &srv,
        "GET",
        "/s3/tag-bucket/mk",
        &q(&[("tagging", "")]),
        &[],
        b"",
    );
    assert!(String::from_utf8_lossy(&tgb).contains("<Key>mk</Key><Value>mv</Value>"));

    // Delete tagging -> 204 and empty TagSet on GET.
    let (s, _, _) = send(
        &srv,
        "DELETE",
        "/s3/tag-bucket/k",
        &q(&[("tagging", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 204);
    let (s, _, body) = send(
        &srv,
        "GET",
        "/s3/tag-bucket/k",
        &q(&[("tagging", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 200);
    assert!(String::from_utf8_lossy(&body).contains("<TagSet></TagSet>"));
}

fn put_obj_hdr_tags(srv: &S3Server) {
    let (s, _, _) = send(
        &srv,
        "PUT",
        "/s3/tag-bucket/hk",
        &[],
        &[("x-amz-tagging", "foo=bar&bar")],
        b"abc",
    );
    assert_eq!(s, 200);
    let (_, _, b) = send(
        &srv,
        "GET",
        "/s3/tag-bucket/hk",
        &q(&[("tagging", "")]),
        &[],
        b"",
    );
    let txt = String::from_utf8_lossy(&b);
    assert!(txt.contains("<Key>bar</Key><Value></Value></Tag>"), "{txt}");
    assert!(txt.contains("<Key>foo</Key><Value>bar</Value>"), "{txt}");
}

#[test]
fn bucket_tagging_and_lifecycle_crud_validation() {
    let srv = test_server("bucket-tags-lc");
    create_bucket(&srv, "cfg-bucket");

    let (s, _, _) = send(
        &srv,
        "GET",
        "/s3/cfg-bucket",
        &q(&[("tagging", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 404);
    let btag =
        "<Tagging><TagSet><Tag><Key>Hello</Key><Value>World</Value></Tag></TagSet></Tagging>";
    let (s, _, _) = send(
        &srv,
        "PUT",
        "/s3/cfg-bucket",
        &q(&[("tagging", "")]),
        &[],
        btag.as_bytes(),
    );
    assert_eq!(s, 200);
    let (s, _, body) = send(
        &srv,
        "GET",
        "/s3/cfg-bucket",
        &q(&[("tagging", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 200);
    assert!(String::from_utf8_lossy(&body).contains("<Key>Hello</Key><Value>World</Value>"));
    let (s, _, _) = send(
        &srv,
        "DELETE",
        "/s3/cfg-bucket",
        &q(&[("tagging", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 204);
    let (s, _, b) = send(
        &srv,
        "GET",
        "/s3/cfg-bucket",
        &q(&[("tagging", "")]),
        &[],
        b"",
    );
    assert_eq!((s, code_of(&b).as_str()), (404, "NoSuchTagSet"));

    // Lifecycle config CRUD and validation per s3-tests expectations.
    let (s, _, b) = send(
        &srv,
        "GET",
        "/s3/cfg-bucket",
        &q(&[("lifecycle", "")]),
        &[],
        b"",
    );
    assert_eq!(
        (s, code_of(&b).as_str()),
        (404, "NoSuchLifecycleConfiguration")
    );

    let lc = r#"<LifecycleConfiguration><Rule><ID>r1</ID><Prefix>tmp/</Prefix><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule><Rule><Prefix>exp2/</Prefix><Status>Enabled</Status><Expiration><Days>2</Days></Expiration></Rule><Rule><Prefix>m1/</Prefix><Status>Enabled</Status><AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>"#;
    let (s, _, b) = send(
        &srv,
        "PUT",
        "/s3/cfg-bucket",
        &q(&[("lifecycle", "")]),
        &[],
        lc.as_bytes(),
    );
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&b));
    let (s, _, b) = send(
        &srv,
        "GET",
        "/s3/cfg-bucket",
        &q(&[("lifecycle", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 200);
    let ltxt = String::from_utf8_lossy(&b);
    assert!(ltxt.contains("<ID>rule-2</ID>"), "{ltxt}");
    assert!(ltxt.contains("<Prefix>exp2/</Prefix>"), "{ltxt}");

    for (xml, want_code) in [
        ("<LifecycleConfiguration><Rule><Status>enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>", "MalformedXML"),
        ("<LifecycleConfiguration><Rule><ID>dup</ID><Prefix>a</Prefix><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule><Rule><ID>dup</ID><Prefix>b</Prefix><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>", "InvalidArgument"),
        ("<LifecycleConfiguration><Rule><Status>Enabled</Status><Expiration><Days>0</Days></Expiration></Rule></LifecycleConfiguration>", "InvalidArgument"),
        ("<LifecycleConfiguration><Rule><Status>Enabled</Status><Expiration><Date>20200101</Date></Expiration></Rule></LifecycleConfiguration>", "InvalidArgument"),
        ("<LifecycleConfiguration><Rule><Status>Enabled</Status><Expiration><Date>2020-01-01T12:00:00Z</Date></Expiration></Rule></LifecycleConfiguration>", "InvalidArgument"),
        ("<LifecycleConfiguration><Rule><Status>Enabled</Status><Prefix>a</Prefix><Filter><Prefix>b</Prefix></Filter><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>", "InvalidArgument"),
    ] {
        let (s, _, b) = send(&srv, "PUT", "/s3/cfg-bucket", &q(&[("lifecycle", "")]), &[], xml.as_bytes());
        assert_eq!(s, 400, "expected 400 for {xml}");
        assert_eq!(code_of(&b), want_code, "for {xml}");
    }
    let long_id = "a".repeat(256);
    let xml_long = format!("<LifecycleConfiguration><Rule><ID>{long_id}</ID><Prefix>a</Prefix><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>");
    let (s, _, b) = send(
        &srv,
        "PUT",
        "/s3/cfg-bucket",
        &q(&[("lifecycle", "")]),
        &[],
        xml_long.as_bytes(),
    );
    assert_eq!((s, code_of(&b).as_str()), (400, "InvalidArgument"));

    let (s, _, _) = send(
        &srv,
        "DELETE",
        "/s3/cfg-bucket",
        &q(&[("lifecycle", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 204);
    let (s, _, _) = send(
        &srv,
        "DELETE",
        "/s3/cfg-bucket",
        &q(&[("lifecycle", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 204);
}

#[test]
fn lifecycle_expiration_runs_mpu_abort_and_expiry_header() {
    let srv = test_server("lc-run");
    create_bucket(&srv, "lc-b");
    let now = unix_now();

    let lc = r#"<LifecycleConfiguration>
      <Rule><ID>rule1</ID><Prefix>days1/</Prefix><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule>
      <Rule><ID>tagrule</ID><Filter><Tag><Key>class</Key><Value>temp</Value></Tag></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule>
      <Rule><ID>never</ID><Prefix>never/</Prefix><Status>Disabled</Status><Expiration><Days>1</Days></Expiration></Rule>
      <Rule><ID>mpu-abort</ID><Prefix>m1/</Prefix><Status>Enabled</Status><AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule>
    </LifecycleConfiguration>"#;
    let (s, _, _) = send(
        &srv,
        "PUT",
        "/s3/lc-b",
        &q(&[("lifecycle", "")]),
        &[],
        lc.as_bytes(),
    );
    assert_eq!(s, 200);

    put_obj(&srv, "lc-b", "days1/a", b"expire-me");
    put_obj(&srv, "lc-b", "keep/a", b"keep-me");
    put_obj(&srv, "lc-b", "never/x", b"never-expire");
    put_obj(&srv, "lc-b", "tagged-obj", b"tagged-exp");
    let t_xml =
        "<Tagging><TagSet><Tag><Key>class</Key><Value>temp</Value></Tag></TagSet></Tagging>";
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/lc-b/tagged-obj",
            &q(&[("tagging", "")]),
            &[],
            t_xml.as_bytes()
        )
        .0,
        200
    );

    // Expiration header on PutObject and HeadObject matches s3-tests formula (timedelta days == 1).
    let (s, ph, _) = send(&srv, "PUT", "/s3/lc-b/days1/foo", &[], &[], b"bar");
    assert_eq!(s, 200);
    let exp_hdr = hval(&ph, "x-amz-expiration")
        .expect("x-amz-expiration header on PUT")
        .to_string();
    assert!(exp_hdr.contains("rule-id=\"rule1\""), "{exp_hdr}");
    let date_part = exp_hdr
        .split("expiry-date=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let exp_ts = parse_iso_ts(date_part);
    let delta = exp_ts - now;
    assert!((86400..172800).contains(&delta), "delta seconds = {delta}");

    let (_, hh, _) = send(&srv, "HEAD", "/s3/lc-b/days1/foo", &[], &[], b"");
    assert!(hval(&hh, "x-amz-expiration")
        .unwrap()
        .contains("rule-id=\"rule1\""));
    let (_, _, nb) = send(&srv, "HEAD", "/s3/lc-b/keep/a", &[], &[], b"");
    assert!(!String::from_utf8_lossy(&nb).contains("x-amz-expiration"));
    let (_, h_keep, _) = send(&srv, "HEAD", "/s3/lc-b/keep/a", &[], &[], b"");
    assert!(hval(&h_keep, "x-amz-expiration").is_none());

    // Fresh objects not expired yet.
    let st0 = srv.run_lifecycle_at("lc-b", now).unwrap();
    assert_eq!(st0.expired_objects, 0);

    // Two days after midnight -> expire matching objects.
    let future = (now.div_euclid(86400) + 2) * 86400 + 100;
    let st1 = srv.run_lifecycle_at("lc-b", future).unwrap();
    assert_eq!(
        st1.expired_objects, 3,
        "days1/a + days1/foo + tagged-obj expire; keep/a and never/x stay"
    );
    assert_eq!(get_obj(&srv, "lc-b", "days1/a").0, 404);
    assert_eq!(get_obj(&srv, "lc-b", "tagged-obj").0, 404);
    assert_eq!(get_obj(&srv, "lc-b", "keep/a").0, 200);
    assert_eq!(get_obj(&srv, "lc-b", "never/x").0, 200);

    // Incomplete MPU abort by prefix and age via HTTP lifecycle-run endpoint.
    let (s, _, ub) = send(
        &srv,
        "POST",
        "/s3/lc-b/m1/big",
        &q(&[("uploads", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 200);
    let (s, _, ub2) = send(
        &srv,
        "POST",
        "/s3/lc-b/other/big",
        &q(&[("uploads", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 200);
    let (s, _, _) = send(
        &srv,
        "POST",
        "/s3/lc-b",
        &q(&[("lifecycle-run", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 200);
    let (_, _, l_now) = send(&srv, "GET", "/s3/lc-b", &q(&[("uploads", "")]), &[], b"");
    assert!(String::from_utf8_lossy(&l_now).contains("<Key>m1/big</Key>"));

    let st2 = srv
        .run_lifecycle_at("lc-b", (now.div_euclid(86400) + 2) * 86400 + 200)
        .unwrap();
    assert_eq!(st2.aborted_uploads, 1);
    let (_, _, l_after) = send(&srv, "GET", "/s3/lc-b", &q(&[("uploads", "")]), &[], b"");
    let la = String::from_utf8_lossy(&l_after);
    assert!(!la.contains("<Key>m1/big</Key>"), "{la}");
    assert!(la.contains("<Key>other/big</Key>"), "{la}");
    let _ = (ub, ub2);
}

fn parse_iso_ts(s: &str) -> i64 {
    // YYYY-MM-DDTHH:MM:SS.000Z
    let y: i64 = s[0..4].parse().unwrap();
    let m: u32 = s[5..7].parse().unwrap();
    let d: u32 = s[8..10].parse().unwrap();
    let hh: i64 = s[11..13].parse().unwrap();
    let mm: i64 = s[14..16].parse().unwrap();
    let ss: i64 = s[17..19].parse().unwrap();
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let m_adj = m as i64 + if m > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146097 + doe - 719468) * 86400 + hh * 3600 + mm * 60 + ss
}

#[test]
fn bucket_policy_public_read_pab_and_tag_conditions() {
    let srv = test_server("policy");
    create_bucket(&srv, "pub-b");
    put_obj(&srv, "pub-b", "pub.txt", b"public-data");
    put_obj(&srv, "pub-b", "secret.txt", b"secret-data");

    assert_eq!(
        anon_send(&srv, "GET", "/s3/pub-b/pub.txt", &[], &[], b"").0,
        403
    );
    let (s, _, b) = send(&srv, "GET", "/s3/pub-b", &q(&[("policy", "")]), &[], b"");
    assert_eq!((s, code_of(&b).as_str()), (404, "NoSuchBucketPolicy"));

    let pol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":["s3:GetObject"],"Resource":["arn:aws:s3:::pub-b/*"]}]}"#;
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/pub-b",
            &q(&[("policy", "")]),
            &[],
            pol.as_bytes()
        )
        .0,
        204
    );

    let (s, _, b) = send(&srv, "GET", "/s3/pub-b", &q(&[("policy", "")]), &[], b"");
    assert_eq!(s, 200);
    assert_eq!(
        String::from_utf8_lossy(&b),
        pol,
        "GetBucketPolicy returns verbatim policy string"
    );

    let (s, _, body) = anon_send(&srv, "GET", "/s3/pub-b/pub.txt", &[], &[], b"");
    assert_eq!((s, body.as_slice()), (200, b"public-data".as_slice()));
    // ListBucket not granted -> 403; PutObject not granted -> 403.
    assert_eq!(anon_send(&srv, "GET", "/s3/pub-b", &[], &[], b"").0, 403);
    assert_eq!(
        anon_send(&srv, "PUT", "/s3/pub-b/nope", &[], &[], b"x").0,
        403
    );
    // Anonymous batch delete is NOT a form POST and must be blocked.
    assert_eq!(
        anon_send(
            &srv,
            "POST",
            "/s3/pub-b",
            &q(&[("delete", "")]),
            &[],
            b"<Delete><Object><Key>pub.txt</Key></Object></Delete>"
        )
        .0,
        403
    );
    assert_eq!(get_obj(&srv, "pub-b", "pub.txt").0, 200);

    // Invalid policy JSON / wrong bucket resource / bad operator.
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/pub-b",
            &q(&[("policy", "")]),
            &[],
            b"{not json"
        )
        .0,
        400
    );
    let other_b = pol.replace("pub-b/*", "other-b/*");
    let (s, _, b) = send(
        &srv,
        "PUT",
        "/s3/pub-b",
        &q(&[("policy", "")]),
        &[],
        other_b.as_bytes(),
    );
    assert_eq!((s, code_of(&b).as_str()), (400, "MalformedPolicy"));

    // ExistingObjectTag condition policy.
    let tag_pol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pub-b/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/security":"public"}}}]}"#;
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/pub-b",
            &q(&[("policy", "")]),
            &[],
            tag_pol.as_bytes()
        )
        .0,
        204
    );
    let t_pub =
        "<Tagging><TagSet><Tag><Key>security</Key><Value>public</Value></Tag></TagSet></Tagging>";
    let t_priv =
        "<Tagging><TagSet><Tag><Key>security</Key><Value>private</Value></Tag></TagSet></Tagging>";
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/pub-b/pub.txt",
            &q(&[("tagging", "")]),
            &[],
            t_pub.as_bytes()
        )
        .0,
        200
    );
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/pub-b/secret.txt",
            &q(&[("tagging", "")]),
            &[],
            t_priv.as_bytes()
        )
        .0,
        200
    );
    assert_eq!(
        anon_send(&srv, "GET", "/s3/pub-b/pub.txt", &[], &[], b"").0,
        200
    );
    assert_eq!(
        anon_send(&srv, "GET", "/s3/pub-b/secret.txt", &[], &[], b"").0,
        403
    );

    // PublicAccessBlock: BlockPublicPolicy rejects public policy PUT.
    let pab_bp = "<PublicAccessBlockConfiguration><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>false</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>false</RestrictPublicBuckets></PublicAccessBlockConfiguration>";
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/pub-b",
            &q(&[("publicAccessBlock", "")]),
            &[],
            pab_bp.as_bytes()
        )
        .0,
        200
    );
    let (s, _, _) = send(
        &srv,
        "PUT",
        "/s3/pub-b",
        &q(&[("policy", "")]),
        &[],
        pol.as_bytes(),
    );
    assert_eq!(s, 403, "BlockPublicPolicy must reject public policy");

    // RestrictPublicBuckets ignores existing public policy for anonymous.
    let pab_rb = "<PublicAccessBlockConfiguration><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>false</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>";
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/pub-b",
            &q(&[("publicAccessBlock", "")]),
            &[],
            pab_rb.as_bytes()
        )
        .0,
        200
    );
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/pub-b",
            &q(&[("policy", "")]),
            &[],
            tag_pol.as_bytes()
        )
        .0,
        204
    );
    assert_eq!(
        anon_send(&srv, "GET", "/s3/pub-b/pub.txt", &[], &[], b"").0,
        403
    );
    assert_eq!(
        get_obj(&srv, "pub-b", "pub.txt").0,
        200,
        "owner still allowed under RestrictPublicBuckets"
    );

    // public_read_buckets config allowlist.
    let mut srv2 = test_server("pub-read-list");
    create_bucket(&srv2, "ro-b");
    put_obj(&srv2, "ro-b", "a.txt", b"A");
    srv2.public_read_buckets = vec!["ro-b".to_string()];
    assert_eq!(
        anon_send(&srv2, "GET", "/s3/ro-b/a.txt", &[], &[], b"").0,
        200
    );
    assert_eq!(anon_send(&srv2, "GET", "/s3/ro-b", &[], &[], b"").0, 200);
    assert_eq!(
        anon_send(&srv2, "PUT", "/s3/ro-b/b.txt", &[], &[], b"B").0,
        403
    );

    // Cleanup policy -> anonymous denied again.
    assert_eq!(
        send(&srv, "DELETE", "/s3/pub-b", &q(&[("policy", "")]), &[], b"").0,
        204
    );
    assert_eq!(
        anon_send(&srv, "GET", "/s3/pub-b/pub.txt", &[], &[], b"").0,
        403
    );
    let _ = &mut srv2;
}

#[test]
fn range_if_range_conditionals_oss_multi_range_and_presign() {
    let mut srv = test_server("range-presign");
    create_bucket(&srv, "r-b");
    put_obj(&srv, "r-b", "obj", b"0123456789");

    let (s, h, b) = send(
        &srv,
        "GET",
        "/s3/r-b/obj",
        &[],
        &[("range", "bytes=2-5")],
        b"",
    );
    assert_eq!(s, 206);
    assert_eq!(b, b"2345");
    assert_eq!(hval(&h, "content-range"), Some("bytes 2-5/10"));
    let etag = hval(&h, "etag").unwrap().to_string();

    // If-Range matching ETag vs non-matching ETag.
    let (s, _, b) = send(
        &srv,
        "GET",
        "/s3/r-b/obj",
        &[],
        &[("range", "bytes=0-1"), ("if-range", &etag)],
        b"",
    );
    assert_eq!((s, b.as_slice()), (206, b"01".as_slice()));
    let (s, _, b) = send(
        &srv,
        "GET",
        "/s3/r-b/obj",
        &[],
        &[("range", "bytes=0-1"), ("if-range", "\"other-etag\"")],
        b"",
    );
    assert_eq!((s, b.as_slice()), (200, b"0123456789".as_slice()));

    // Conditional GET weak ETag on If-None-Match, If-Match precedence over IMS, IMS invalid ignored.
    assert_eq!(
        send(
            &srv,
            "GET",
            "/s3/r-b/obj",
            &[],
            &[("if-none-match", &format!("W/{etag}"))],
            b""
        )
        .0,
        304
    );
    assert_eq!(
        send(
            &srv,
            "GET",
            "/s3/r-b/obj",
            &[],
            &[
                ("if-match", "\"wrong\""),
                ("if-modified-since", "Fri, 01 Jan 2100 00:00:00 GMT")
            ],
            b""
        )
        .0,
        412
    );
    assert_eq!(
        send(
            &srv,
            "GET",
            "/s3/r-b/obj",
            &[],
            &[
                ("if-none-match", "\"wrong\""),
                ("if-modified-since", "Fri, 01 Jan 1970 00:00:00 GMT")
            ],
            b""
        )
        .0,
        200
    );
    assert_eq!(
        send(
            &srv,
            "GET",
            "/s3/r-b/obj",
            &[],
            &[("if-modified-since", "not-a-date")],
            b""
        )
        .0,
        200
    );

    // Malformed/unsupported-unit/multi range ignored -> 200 full; unsatisfiable -> 416.
    for r in [
        "items=0-1",
        "bytes=abc",
        "bytes=0-1,3-4",
        "bytes=5-2",
        "bytes=-",
    ] {
        let (s, _, b) = send(&srv, "GET", "/s3/r-b/obj", &[], &[("range", r)], b"");
        assert_eq!(
            (s, b.as_slice()),
            (200, b"0123456789".as_slice()),
            "range={r}"
        );
    }
    for r in ["bytes=40-50", "bytes=-0"] {
        let (s, h, body) = send(&srv, "GET", "/s3/r-b/obj", &[], &[("range", r)], b"");
        assert_eq!((s, code_of(&body).as_str()), (416, "InvalidRange"));
        assert_eq!(hval(&h, "content-range"), Some("bytes */10"));
    }

    // In default S3 profile, multi-range is ignored (200 full) even with x-oss-multi-range-behavior.
    let (s_s3mr, _, b_s3mr) = send(
        &srv,
        "GET",
        "/s3/r-b/obj",
        &[],
        &[
            ("range", "bytes=0-1,8-9"),
            ("x-oss-multi-range-behavior", "multi-range"),
        ],
        b"",
    );
    assert_eq!((s_s3mr, b_s3mr.as_slice()), (200, b"0123456789".as_slice()));

    // OSS profile Multi-Range opt-in (206 multipart/byteranges).
    let (s, h, body) = send(
        &srv,
        "GET",
        "/s3/r-b/obj",
        &[],
        &[
            ("range", "bytes=0-1,8-9"),
            ("x-oss-multi-range-behavior", "multi-range"),
            ("x-wws-emulate-profile", "oss"),
        ],
        b"",
    );
    assert_eq!(s, 206, "{}", String::from_utf8_lossy(&body));
    let ct = hval(&h, "content-type").unwrap().to_string();
    assert!(ct.starts_with("multipart/byteranges; boundary="), "{ct}");
    assert_eq!(
        hval(&h, "content-length").and_then(|v| v.parse::<usize>().ok()),
        Some(body.len())
    );
    let txt = String::from_utf8_lossy(&body);
    assert!(
        txt.contains("Content-Range: bytes 0-1/10\r\n\r\n01\r\n"),
        "{txt}"
    );
    assert!(
        txt.contains("Content-Range: bytes 8-9/10\r\n\r\n89\r\n"),
        "{txt}"
    );

    // S3 profile ignores x-oss-forbid-overwrite by default -> overwrite succeeds (200).
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/r-b/no-ow-s3",
            &[],
            &[("x-oss-forbid-overwrite", "true")],
            b"first"
        )
        .0,
        200
    );
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/r-b/no-ow-s3",
            &[],
            &[("x-oss-forbid-overwrite", "true")],
            b"second"
        )
        .0,
        200
    );
    // OSS profile via request header enables x-oss-forbid-overwrite -> 409 FileAlreadyExists.
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/r-b/new-no-ow",
            &[],
            &[
                ("x-oss-forbid-overwrite", "true"),
                ("x-wws-emulate-profile", "oss")
            ],
            b"first"
        )
        .0,
        200
    );
    let (s, _, b) = send(
        &srv,
        "PUT",
        "/s3/r-b/new-no-ow",
        &[],
        &[
            ("x-oss-forbid-overwrite", "true"),
            ("x-wws-emulate-profile", "oss"),
        ],
        b"second",
    );
    assert_eq!((s, code_of(&b).as_str()), (409, "FileAlreadyExists"));
    assert_eq!(get_obj(&srv, "r-b", "new-no-ow").1, b"first");
    // Individual feature header on default S3 profile also enables forbid-overwrite.
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/r-b/feat-no-ow",
            &[],
            &[
                ("x-oss-forbid-overwrite", "true"),
                ("x-wws-feat-forbid-overwrite-oss", "1")
            ],
            b"one"
        )
        .0,
        200
    );
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/r-b/feat-no-ow",
            &[],
            &[
                ("x-oss-forbid-overwrite", "true"),
                ("x-wws-feat-forbid-overwrite-oss", "1")
            ],
            b"two"
        )
        .0,
        409
    );

    // Presigned GET bounds: 0, -7, 609901 -> 403; 300 -> 200. Presigned PUT bypasses anonymous policy blocks as Owner.
    create_bucket(&srv, "pres-b");
    let u_get = presign_url("GET", "/s3/pres-b/p.txt", &[], 300);
    // Use direct query pairs so canonical signature matches.
    let qg = presign_pairs("GET", "/s3/pres-b/p.txt", 300);
    assert_eq!(
        anon_send(&srv, "GET", "/s3/pres-b/p.txt", &qg, &[], b"").0,
        404,
        "presigned GET reaches S3 router (NoSuchKey 404)"
    );
    for exp in ["0", "-7", "609901"] {
        let qe = presign_pairs_exp("GET", "/s3/pres-b/p.txt", exp);
        assert_eq!(
            anon_send(&srv, "GET", "/s3/pres-b/p.txt", &qe, &[], b"").0,
            403,
            "Expires={exp}"
        );
    }
    let _ = u_get;

    // Presigned UploadPart via PUT with uploadId & partNumber query params.
    let (s, _, mb) = send(
        &srv,
        "POST",
        "/s3/pres-b/mp",
        &q(&[("uploads", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 200);
    let uid = String::from_utf8_lossy(&mb)
        .split("<UploadId>")
        .nth(1)
        .unwrap()
        .split("</UploadId>")
        .next()
        .unwrap()
        .to_string();
    let qp = presign_pairs_with_extra(
        "PUT",
        "/s3/pres-b/mp",
        300,
        &q(&[("partNumber", "1"), ("uploadId", &uid)]),
    );
    let (s, ph, pb) = anon_send(
        &srv,
        "PUT",
        "/s3/pres-b/mp",
        &qp,
        &[],
        b"presigned-part-data",
    );
    assert_eq!(
        s,
        200,
        "presigned upload_part failed: {}",
        String::from_utf8_lossy(&pb)
    );
    let pet = hval(&ph, "etag").unwrap().to_string();
    let cxml = format!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{pet}</ETag></Part></CompleteMultipartUpload>");
    assert_eq!(
        send(
            &srv,
            "POST",
            "/s3/pres-b/mp",
            &q(&[("uploadId", &uid)]),
            &[],
            cxml.as_bytes()
        )
        .0,
        200
    );
    assert_eq!(get_obj(&srv, "pres-b", "mp").1, b"presigned-part-data");

    // Presigned PUT allowed even when anonymous PutObject is blocked by policy.
    let pol_no_pub_put = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pres-b/*"}]}"#;
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/pres-b",
            &q(&[("policy", "")]),
            &[],
            pol_no_pub_put.as_bytes()
        )
        .0,
        204
    );
    assert_eq!(
        anon_send(&srv, "PUT", "/s3/pres-b/direct", &[], &[], b"x").0,
        403
    );
    let qput = presign_pairs_with_extra("PUT", "/s3/pres-b/pres-put", 300, &[]);
    assert_eq!(
        anon_send(
            &srv,
            "PUT",
            "/s3/pres-b/pres-put",
            &qput,
            &[],
            b"via-presign"
        )
        .0,
        200
    );
    assert_eq!(get_obj(&srv, "pres-b", "pres-put").1, b"via-presign");

    // Virtual-host style bucket addressing via S3_VIRTUAL_HOST_SUFFIX.
    srv.s3_prefix = String::new();
    srv.virtual_host_suffix = Some("s3.localhost".to_string());
    create_bucket_at_root(&srv, "vh-b");
    let vh_path = "/vh-dir/vh-obj";
    let put_req = build_req(
        "PUT",
        vh_path,
        &[],
        &[],
        b"vhost-body",
        true,
        Some("vh-b.s3.localhost:18088"),
    );
    assert_eq!(read_resp(srv.handle(put_req)).0, 200);
    let get_req = build_req(
        "GET",
        vh_path,
        &[],
        &[],
        b"",
        true,
        Some("vh-b.s3.localhost:18088"),
    );
    let (s_vh, _, b_vh) = read_resp(srv.handle(get_req));
    assert_eq!((s_vh, b_vh.as_slice()), (200, b"vhost-body".as_slice()));
    assert_eq!(
        send(&srv, "GET", "/vh-b/vh-dir/vh-obj", &[], &[], b"").0,
        200,
        "same object must be readable via path-style key /vh-b/vh-dir/vh-obj"
    );
}

fn create_bucket_at_root(srv: &S3Server, b: &str) {
    let req = build_req(
        "PUT",
        &format!("/{b}"),
        &[],
        &[],
        b"",
        true,
        Some("127.0.0.1:18088"),
    );
    assert_eq!(read_resp(srv.handle(req)).0, 200);
}

fn presign_pairs(method: &str, path: &str, expires: i64) -> Vec<(String, String)> {
    presign_pairs_with_extra_exp(method, path, expires, &[])
}

fn presign_pairs_exp(method: &str, path: &str, exp: &str) -> Vec<(String, String)> {
    presign_pairs_with_extra_exp(method, path, exp.parse().unwrap(), &[])
}

fn presign_pairs_with_extra(
    method: &str,
    path: &str,
    expires: i64,
    extra_q: &[(String, String)],
) -> Vec<(String, String)> {
    presign_pairs_with_extra_exp(method, path, expires, extra_q)
}

fn presign_pairs_with_extra_exp(
    method: &str,
    path: &str,
    expires: i64,
    extra_q: &[(String, String)],
) -> Vec<(String, String)> {
    let amz_date = amz_datetime_from_unix(unix_now());
    let date = amz_date[..8].to_string();
    let cred = format!("{AK}/{date}/{REGION}/s3/aws4_request");
    let mut q = extra_q.to_vec();
    q.push(("X-Amz-Algorithm".into(), "AWS4-HMAC-SHA256".into()));
    q.push(("X-Amz-Credential".into(), cred));
    q.push(("X-Amz-Date".into(), amz_date.clone()));
    q.push(("X-Amz-Expires".into(), expires.to_string()));
    q.push(("X-Amz-SignedHeaders".into(), "host".into()));
    let headers = vec![("host".to_string(), "127.0.0.1:18088".to_string())];
    let c_q = canonical_query_from_pairs(&q);
    let (sig, _) = compute_v4_signature(
        method,
        &canonical_uri_from_path(path),
        &c_q,
        &headers,
        &["host".to_string()],
        UNSIGNED_PAYLOAD,
        SK,
        &date,
        REGION,
        "s3",
        &amz_date,
    );
    q.push(("X-Amz-Signature".into(), sig));
    q
}

fn presign_url(method: &str, path: &str, q: &[(String, String)], exp: i64) -> String {
    let p = presign_pairs_with_extra(method, path, exp, q);
    format!(
        "http://127.0.0.1:18088{path}?{}",
        canonical_query_from_pairs(&p)
    )
}

#[test]
fn quota_limits_enforced_without_corrupting_existing_objects() {
    let mut srv = test_server("quota");
    create_bucket(&srv, "q-b");
    srv.limits.max_bucket_bytes = 20;
    put_obj(&srv, "q-b", "k1", b"1234567890");
    put_obj(&srv, "q-b", "k2", b"abcdefghij");
    // k3 would make 21 bytes -> 403 QuotaExceeded.
    let (s, _, b) = send(&srv, "PUT", "/s3/q-b/k3", &[], &[], b"x");
    assert_eq!((s, code_of(&b).as_str()), (403, "QuotaExceeded"));
    assert_eq!(get_obj(&srv, "q-b", "k3").0, 404);
    // Overwrite k1 with 11 bytes -> projected 21 > 20 -> rejected and original bytes preserved.
    let (s, _, _) = send(&srv, "PUT", "/s3/q-b/k1", &[], &[], b"12345678901");
    assert_eq!(s, 403);
    assert_eq!(get_obj(&srv, "q-b", "k1").1, b"1234567890");
    // Overwrite k1 with 10 bytes fits -> 200.
    assert_eq!(
        send(&srv, "PUT", "/s3/q-b/k1", &[], &[], b"ABCDEFGHIJ").0,
        200
    );
    assert_eq!(get_obj(&srv, "q-b", "k1").1, b"ABCDEFGHIJ");

    // Object count quota.
    srv.limits.max_bucket_objects = 2;
    assert_eq!(send(&srv, "PUT", "/s3/q-b/k3", &[], &[], b"1").0, 403);
    assert_eq!(send(&srv, "DELETE", "/s3/q-b/k2", &[], &[], b"").0, 204);
    assert_eq!(send(&srv, "PUT", "/s3/q-b/k3", &[], &[], b"1").0, 200);
    assert_eq!(send(&srv, "PUT", "/s3/q-b/k4", &[], &[], b"1").0, 403);

    // Total quota across buckets.
    let mut srv_t = test_server("quota-total");
    create_bucket(&srv_t, "qt-a");
    create_bucket(&srv_t, "qt-b");
    srv_t.limits.max_total_bytes = 5;
    put_obj(&srv_t, "qt-a", "a", b"1234");
    assert_eq!(send(&srv_t, "PUT", "/s3/qt-b/b", &[], &[], b"12").0, 403);

    // MPU count and max part number quotas.
    let mut srv_m = test_server("quota-mpu");
    create_bucket(&srv_m, "qm-b");
    srv_m.limits.max_active_multipart_uploads = 1;
    srv_m.limits.max_parts_per_upload = 2;
    let (s, _, ub) = send(
        &srv_m,
        "POST",
        "/s3/qm-b/m1",
        &q(&[("uploads", "")]),
        &[],
        b"",
    );
    assert_eq!(s, 200);
    let uid = String::from_utf8_lossy(&ub)
        .split("<UploadId>")
        .nth(1)
        .unwrap()
        .split("</UploadId>")
        .next()
        .unwrap()
        .to_string();
    assert_eq!(
        send(
            &srv_m,
            "POST",
            "/s3/qm-b/m2",
            &q(&[("uploads", "")]),
            &[],
            b""
        )
        .0,
        403
    );
    assert_eq!(
        send(
            &srv_m,
            "PUT",
            "/s3/qm-b/m1",
            &q(&[("partNumber", "3"), ("uploadId", &uid)]),
            &[],
            b"p"
        )
        .0,
        400
    );
    assert_eq!(
        send(
            &srv_m,
            "PUT",
            "/s3/qm-b/m1",
            &q(&[("partNumber", "2"), ("uploadId", &uid)]),
            &[],
            b"p"
        )
        .0,
        200
    );
    assert_eq!(
        send(
            &srv_m,
            "DELETE",
            "/s3/qm-b/m1",
            &q(&[("uploadId", &uid)]),
            &[],
            b""
        )
        .0,
        204
    );
    assert_eq!(
        send(
            &srv_m,
            "POST",
            "/s3/qm-b/m2",
            &q(&[("uploads", "")]),
            &[],
            b""
        )
        .0,
        200
    );
}

fn assert_no_tmp_files(srv: &S3Server, bucket: &str) {
    let bdir = PathBuf::from(&srv.root).join("buckets").join(bucket);
    for entry in fs::read_dir(&bdir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !name.starts_with(".wws-tmp-"),
            "leftover tmp file in bucket dir: {name}"
        );
    }
}

#[test]
fn fault_injection_atomicity_wal_recovery_and_enospc() {
    let mut srv = test_server("fault");
    create_bucket(&srv, "f-b");
    put_obj(&srv, "f-b", "k", b"old-data");

    // Fault headers ignored when injection disabled.
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/f-b/k",
            &[],
            &[("x-wws-fault-point", "after_tmp_write")],
            b"ignored-fault"
        )
        .0,
        200
    );
    put_obj(&srv, "f-b", "k", b"old-data");

    srv.fault.enabled = true;
    // after_tmp_write failure leaves previous data intact and cleans tmp file.
    let (s, _, _) = send(
        &srv,
        "PUT",
        "/s3/f-b/k",
        &[],
        &[
            ("x-wws-fault-point", "after_tmp_write"),
            ("x-wws-fault-status", "500"),
            ("x-wws-fault-code", "InternalError"),
        ],
        b"new-data-should-not-commit",
    );
    assert_eq!(s, 500);
    assert_eq!(get_obj(&srv, "f-b", "k").1, b"old-data");
    assert_no_tmp_files(&srv, "f-b");

    // Simulated ENOSPC -> 507 InsufficientStorage and no data/meta change.
    let (s, _, b) = send(
        &srv,
        "PUT",
        "/s3/f-b/k",
        &[],
        &[
            ("x-wws-fault-point", "after_tmp_write"),
            ("x-wws-fault-enospc", "1"),
        ],
        b"out-of-disk",
    );
    assert_eq!((s, code_of(&b).as_str()), (507, "InsufficientStorage"));
    assert_eq!(get_obj(&srv, "f-b", "k").1, b"old-data");
    assert_no_tmp_files(&srv, "f-b");

    // Mid-stream disconnect fault -> 400 IncompleteBody, temp file cleaned, old object intact.
    let big = vec![b'z'; 32 * 1024];
    let (s, _, b) = send(
        &srv,
        "PUT",
        "/s3/f-b/k",
        &[],
        &[
            ("x-wws-fault-point", "stream_read"),
            ("x-wws-fault-after-bytes", "1024"),
        ],
        &big,
    );
    assert_eq!((s, code_of(&b).as_str()), (400, "IncompleteBody"));
    assert_eq!(get_obj(&srv, "f-b", "k").1, b"old-data");
    assert_no_tmp_files(&srv, "f-b");

    // Crash after data rename before meta sidecar write -> error returned, journal persisted,
    // and next GET transparently rolls metadata forward to match new bytes and correct ETag.
    let new_bytes = b"new-after-crash-payload";
    let (s, _, _) = send(
        &srv,
        "PUT",
        "/s3/f-b/k",
        &[],
        &[("x-wws-fault-point", "after_data_rename")],
        new_bytes,
    );
    assert_eq!(s, 500);
    let txn_dir = PathBuf::from(&srv.root).join("txn");
    let txn_count = fs::read_dir(&txn_dir).map(|rd| rd.count()).unwrap_or(0);
    assert!(
        txn_count >= 1,
        "WAL journal must remain after simulated crash"
    );

    let (s, gh, got) = get_obj_hdr(&srv, "f-b", "k");
    assert_eq!((s, got.as_slice()), (200, new_bytes.as_slice()));
    let expected_etag = format!("\"{}\"", md5_hex_str(new_bytes));
    assert_eq!(hval(&gh, "etag"), Some(expected_etag.as_str()));
    assert_eq!(
        fs::read_dir(&txn_dir).map(|rd| rd.count()).unwrap_or(0),
        0,
        "journal cleaned after recovery"
    );

    // Same crash between data and meta during CompleteMultipartUpload.
    let (s, _, ub) = send(&srv, "POST", "/s3/f-b/mp", &q(&[("uploads", "")]), &[], b"");
    assert_eq!(s, 200);
    let uid = String::from_utf8_lossy(&ub)
        .split("<UploadId>")
        .nth(1)
        .unwrap()
        .split("</UploadId>")
        .next()
        .unwrap()
        .to_string();
    let (s, ph, _) = send(
        &srv,
        "PUT",
        "/s3/f-b/mp",
        &q(&[("partNumber", "1"), ("uploadId", &uid)]),
        &[],
        b"only-part-data",
    );
    assert_eq!(s, 200);
    let e1 = hval(&ph, "etag").unwrap().to_string();
    let cxml = format!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{e1}</ETag></Part></CompleteMultipartUpload>");
    let (s, _, _) = send(
        &srv,
        "POST",
        "/s3/f-b/mp",
        &q(&[("uploadId", &uid)]),
        &[("x-wws-fault-point", "meta_write")],
        cxml.as_bytes(),
    );
    assert_eq!(s, 500);
    let (s, assembled) = get_obj(&srv, "f-b", "mp");
    assert_eq!(
        (s, assembled.as_slice()),
        (200, b"only-part-data".as_slice())
    );
}

fn get_obj_hdr(srv: &S3Server, b: &str, k: &str) -> (u16, Vec<(String, String)>, Vec<u8>) {
    send(srv, "GET", &format!("/s3/{b}/{k}"), &[], &[], b"")
}

fn md5_hex_str(data: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(md5::Md5::digest(data))
}

#[test]
fn concurrency_locks_conditional_put_and_timeouts() {
    use std::sync::Arc;
    let mut srv = test_server("concurrency");
    create_bucket(&srv, "c-b");
    srv.fault.enabled = true;
    let srv = Arc::new(srv);

    let barrier = Arc::new(Barrier::new(8));
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for i in 0..8u32 {
            let srv_c = Arc::clone(&srv);
            let bar = Arc::clone(&barrier);
            handles.push(scope.spawn(move || {
                bar.wait();
                let body = format!("winner-body-{i}");
                let (s, _, _) = send(
                    &srv_c,
                    "PUT",
                    "/s3/c-b/race",
                    &[],
                    &[("if-none-match", "*")],
                    body.as_bytes(),
                );
                (i, s, body)
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = results.iter().filter(|(_, s, _)| *s == 200).collect();
        assert_eq!(
            winners.len(),
            1,
            "exactly one conditional create may win: {results:?}"
        );
        for (_, s, _) in &results {
            assert!(
                *s == 200 || *s == 412,
                "loser must get 412 PreconditionFailed, got {s}"
            );
        }
        let (_, got_body) = get_obj(&srv, "c-b", "race");
        assert_eq!(got_body, winners[0].2.as_bytes());
        let (_, gh, _) = get_obj_hdr(&srv, "c-b", "race");
        let etag = hval(&gh, "etag").unwrap().trim_matches('"').to_string();
        assert_eq!(etag, md5_hex_str(&got_body));
    });

    // Per-key lock isolation and timeout (deterministic, in-process).
    {
        let _g1 = srv.lock_key("c-b", "lock-a").unwrap();
        let _g2 = srv
            .lock_key("c-b", "lock-b")
            .expect("different key must not block");
        let err = srv
            .lock_key("c-b", "lock-a")
            .expect_err("same key must time out");
        assert_eq!((err.status, err.code.as_str()), (409, "OperationAborted"));
    }

    // End-to-end HTTP contention with delay fault widening the window.
    {
        let mut srv2 = test_server("http-lock-contention");
        create_bucket(&srv2, "h-b");
        srv2.fault.enabled = true;
        srv2.limits.key_lock_timeout_ms = 120;
        let srv2 = Arc::new(srv2);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let srv_a = Arc::clone(&srv2);
            scope.spawn(move || {
                let (s, _, _) = send(
                    &srv_a,
                    "PUT",
                    "/s3/h-b/k",
                    &[],
                    &[
                        ("x-wws-delay-point", "after_tmp_write"),
                        ("x-wws-delay-ms", "600"),
                    ],
                    b"thread-a-wins",
                );
                tx.send(s).unwrap();
            });
            std::thread::sleep(std::time::Duration::from_millis(100));
            let (s_b, _, b_b) = send(&srv2, "PUT", "/s3/h-b/k", &[], &[], b"thread-b-loses");
            assert_eq!((s_b, code_of(&b_b).as_str()), (409, "OperationAborted"));
        });
        assert_eq!(rx.recv().unwrap(), 200);
        assert_eq!(get_obj(&srv2, "h-b", "k").1, b"thread-a-wins");
    }
}

fn oss_v1_sign(secret: &str, string_to_sign: &str) -> String {
    use base64::Engine as _;
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(string_to_sign.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

fn build_req_raw_headers(
    method: &str,
    path: &str,
    query: &[(String, String)],
    headers: &[(String, String)],
    body: &[u8],
) -> Request {
    let q_str = canonical_query_from_pairs(query);
    let url = if q_str.is_empty() {
        format!("http://127.0.0.1:18088{path}")
    } else {
        format!("http://127.0.0.1:18088{path}?{q_str}")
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

#[test]
fn runtime_feature_switches_s3_vs_oss_on_same_instance() {
    let mut srv = test_server("feat-switch");
    create_bucket(&srv, "fs-b");
    put_obj(&srv, "fs-b", "obj", b"hello world");
    let future_date = "Fri, 01 Jan 2100 00:00:00 GMT";

    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/fs-b/obj",
            &[],
            &[("if-match", "\"wrong\"")],
            b"x"
        )
        .0,
        412
    );
    let (s_oss, _, b_oss) = send(
        &srv,
        "PUT",
        "/s3/fs-b/obj",
        &[],
        &[("if-match", "\"wrong\""), ("x-wws-emulate-profile", "oss")],
        b"x",
    );
    assert_eq!((s_oss, code_of(&b_oss).as_str()), (400, "NotImplemented"));
    assert!(String::from_utf8_lossy(&b_oss).contains("<Header>If-Match</Header>"));
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/fs-b/obj",
            &[],
            &[
                ("if-match", "\"wrong\""),
                ("x-wws-feat-put-if-headers", "0")
            ],
            b"x"
        )
        .0,
        400
    );
    assert_eq!(
        send(
            &srv,
            "PUT",
            "/s3/fs-b/obj",
            &[],
            &[("if-none-match", "*"), ("x-wws-emulate-profile", "oss")],
            b"x"
        )
        .0,
        400
    );

    let mut srv_no_sw = test_server("feat-switch-off");
    create_bucket(&srv_no_sw, "sw-b");
    put_obj(&srv_no_sw, "sw-b", "o", b"v");
    srv_no_sw.profile_header_switch = false;
    assert_eq!(
        send(
            &srv_no_sw,
            "PUT",
            "/s3/sw-b/o",
            &[],
            &[("if-match", "\"wrong\""), ("x-wws-emulate-profile", "oss")],
            b"x"
        )
        .0,
        412
    );
    srv_no_sw.features = wws_s3::FeatureFlags::for_profile(wws_s3::EmulateProfile::Oss);
    assert_eq!(
        send(
            &srv_no_sw,
            "PUT",
            "/s3/sw-b/o",
            &[],
            &[("if-match", "\"wrong\"")],
            b"x"
        )
        .0,
        400
    );

    assert_eq!(
        send(
            &srv,
            "GET",
            "/s3/fs-b/obj",
            &[],
            &[("range", "bytes=99-120")],
            b""
        )
        .0,
        416
    );
    let (s_or, _, ob) = send(
        &srv,
        "GET",
        "/s3/fs-b/obj",
        &[],
        &[("range", "bytes=99-120"), ("x-wws-emulate-profile", "oss")],
        b"",
    );
    assert_eq!((s_or, ob.as_slice()), (200, b"hello world".as_slice()));
    assert_eq!(
        send(
            &srv,
            "GET",
            "/s3/fs-b/obj",
            &[],
            &[
                ("range", "bytes=99-120"),
                ("x-wws-feat-unsatisfiable-range-416", "0")
            ],
            b""
        )
        .0,
        200
    );
    assert_eq!(
        send(
            &srv,
            "GET",
            "/s3/fs-b/obj",
            &[],
            &[
                ("range", "bytes=99-120"),
                ("x-wws-emulate-profile", "oss"),
                ("x-wws-feat-unsatisfiable-range-416", "1")
            ],
            b""
        )
        .0,
        416
    );

    // RFC 7232: If-None-Match header present suppresses If-Modified-Since (INM non-matching -> 200).
    let cond_pair = [
        ("if-none-match", "\"other-etag\""),
        ("if-modified-since", future_date),
    ];
    assert_eq!(
        send(&srv, "GET", "/s3/fs-b/obj", &[], &cond_pair, b"").0,
        200
    );
    let mut oss_cond = cond_pair.to_vec();
    oss_cond.push(("x-wws-emulate-profile", "oss"));
    assert_eq!(
        send(&srv, "GET", "/s3/fs-b/obj", &[], &oss_cond, b"").0,
        304
    );

    let (_, sh, _) = send(&srv, "HEAD", "/s3/fs-b/obj", &[], &[], b"");
    assert!(hval(&sh, "x-oss-hash-crc64ecma").is_none());
    let (_, oh, _) = send(
        &srv,
        "HEAD",
        "/s3/fs-b/obj",
        &[],
        &[("x-wws-emulate-profile", "oss")],
        b"",
    );
    assert_eq!(
        hval(&oh, "x-oss-hash-crc64ecma"),
        Some("5981764153023615706")
    );
    assert_eq!(hval(&oh, "server"), Some("AliyunOSS"));
    assert_eq!(hval(&oh, "x-oss-object-type"), Some("Normal"));
    assert_eq!(hval(&oh, "x-oss-storage-class"), Some("Standard"));
    assert!(hval(&oh, "x-oss-request-id")
        .map(|v| !v.is_empty())
        .unwrap_or(false));
    let (_, rh, _) = send(
        &srv,
        "GET",
        "/s3/fs-b/obj",
        &[],
        &[("range", "bytes=0-1"), ("x-wws-emulate-profile", "oss")],
        b"",
    );
    assert_eq!(
        hval(&rh, "x-oss-hash-crc64ecma"),
        Some("5981764153023615706")
    );

    let oss_hdr = [("x-wws-emulate-profile", "oss")];
    let (_, _, ub) = send(
        &srv,
        "POST",
        "/s3/fs-b/mp-crc",
        &q(&[("uploads", "")]),
        &oss_hdr,
        b"",
    );
    let uid = String::from_utf8_lossy(&ub)
        .split("<UploadId>")
        .nth(1)
        .unwrap()
        .split("</UploadId>")
        .next()
        .unwrap()
        .to_string();
    let (s_p, ph, _) = send(
        &srv,
        "PUT",
        "/s3/fs-b/mp-crc",
        &q(&[("partNumber", "1"), ("uploadId", &uid)]),
        &oss_hdr,
        b"hello world",
    );
    assert_eq!(s_p, 200);
    assert_eq!(
        hval(&ph, "x-oss-hash-crc64ecma"),
        Some("5981764153023615706")
    );
    let pet = hval(&ph, "etag").unwrap().to_string();
    let cxml = format!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{pet}</ETag></Part></CompleteMultipartUpload>");
    let (s_c, ch, _) = send(
        &srv,
        "POST",
        "/s3/fs-b/mp-crc",
        &q(&[("uploadId", &uid)]),
        &oss_hdr,
        cxml.as_bytes(),
    );
    assert_eq!(s_c, 200);
    assert_eq!(
        hval(&ch, "x-oss-hash-crc64ecma"),
        Some("5981764153023615706")
    );

    srv.public_read_buckets = vec!["fs-b".to_string()];
    let q_ov = q(&[("response-content-type", "text/custom")]);
    let (_, a_s3h, _) = anon_send(&srv, "GET", "/s3/fs-b/obj", &q_ov, &[], b"");
    assert_eq!(hval(&a_s3h, "content-type"), Some("text/custom"));
    let (_, a_osh, _) = anon_send(
        &srv,
        "GET",
        "/s3/fs-b/obj",
        &q_ov,
        &[("x-wws-emulate-profile", "oss")],
        b"",
    );
    assert_ne!(hval(&a_osh, "content-type"), Some("text/custom"));
    let (_, o_osh, _) = send(
        &srv,
        "GET",
        "/s3/fs-b/obj",
        &q_ov,
        &[("x-wws-emulate-profile", "oss")],
        b"",
    );
    assert_eq!(hval(&o_osh, "content-type"), Some("text/custom"));
}

#[test]
fn oss_v1_header_and_presigned_auth() {
    use wasm_workers_rs::s3::http_date_from_unix;

    let mut srv = test_server("oss-v1");
    srv.features = wws_s3::FeatureFlags::for_profile(wws_s3::EmulateProfile::Oss);
    create_bucket(&srv, "ov1-b");

    let hmac_b64 = |msg: &str| -> String {
        use hmac::{Hmac, Mac};
        use sha1::Sha1;
        let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(SK.as_bytes()).unwrap();
        mac.update(msg.as_bytes());
        base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
    };

    let date = http_date_from_unix(unix_now());
    let mut hdrs = vec![
        ("date".to_string(), date.clone()),
        (
            "content-type".to_string(),
            "application/octet-stream".to_string(),
        ),
        ("x-oss-meta-author".to_string(), "alice".to_string()),
        ("x-oss-meta-magic".to_string(), "abracadabra".to_string()),
        ("authorization".to_string(), String::new()),
    ];
    let sts = format!(
        "PUT\n\napplication/octet-stream\n{}\nx-oss-meta-author:alice\nx-oss-meta-magic:abracadabra\n/ov1-b/hello",
        date
    );
    let sig = oss_v1_sign(SK, &sts);
    hdrs.last_mut().unwrap().1 = format!("OSS {AK}:{sig}");
    let req = build_req_raw_headers("PUT", "/s3/ov1-b/hello", &[], &hdrs, b"oss-v1-body");
    let (s, _, body) = read_resp(srv.handle(req));
    assert_eq!(
        s,
        200,
        "OSS V1 signed PUT failed: {}",
        String::from_utf8_lossy(&body)
    );

    let sts_get = format!("GET\n\n\n{}\n/ov1-b/hello?tagging", date);
    let sig_get = oss_v1_sign(SK, &sts_get);
    let gh = [
        ("date", date.as_str()),
        ("authorization", &format!("OSS {AK}:{sig_get}")),
    ];
    let get_req = build_req(
        "GET",
        "/s3/ov1-b/hello",
        &q(&[("tagging", "")]),
        &gh,
        b"",
        false,
        None,
    );
    let (s_g, _, b_g) = read_resp(srv.handle(get_req));
    assert_eq!(
        s_g,
        200,
        "OSS V1 GET ?tagging failed: {}",
        String::from_utf8_lossy(&b_g)
    );

    let bad_sig = "AAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let mk_req = |auth: &str, d: &str| {
        build_req(
            "GET",
            "/s3/ov1-b/hello",
            &[],
            &[("date", d), ("authorization", auth)],
            b"",
            false,
            None,
        )
    };
    let (s1, _, b1) = read_resp(srv.handle(mk_req(&format!("OSS {AK}:{bad_sig}"), &date)));
    assert_eq!((s1, code_of(&b1).as_str()), (403, "SignatureDoesNotMatch"));
    let skewed = http_date_from_unix(unix_now() - 3600);
    let sts_sk = format!("GET\n\n\n{}\n/ov1-b/hello", skewed);
    let (s2, _, b2) =
        read_resp(srv.handle(mk_req(&format!("OSS {AK}:{}", hmac_b64(&sts_sk)), &skewed)));
    assert_eq!((s2, code_of(&b2).as_str()), (403, "RequestTimeTooSkewed"));
    let (s3m, _, b3m) = read_resp(srv.handle(mk_req("OSS badformat", &date)));
    assert_eq!((s3m, code_of(&b3m).as_str()), (400, "InvalidArgument"));
    let (s4, _, b4) = read_resp(srv.handle(mk_req(&format!("OSS wrong-ak:{bad_sig}"), &date)));
    assert_eq!((s4, code_of(&b4).as_str()), (403, "InvalidAccessKeyId"));

    srv.features = wws_s3::FeatureFlags::for_profile(wws_s3::EmulateProfile::S3);
    let (s_s3p, _, _) = read_resp(srv.handle(mk_req(&format!("OSS {AK}:{sig}"), &date)));
    assert_eq!(s_s3p, 400, "S3 profile must reject OSS V1 Authorization");
    srv.features = wws_s3::FeatureFlags::for_profile(wws_s3::EmulateProfile::Oss);

    let exp = (unix_now() + 600).to_string();
    let pres_sts = format!("GET\n\n\n{}\n/ov1-b/hello", exp);
    let pres_sig = oss_v1_sign(SK, &pres_sts);
    let pq = q(&[
        ("OSSAccessKeyId", AK),
        ("Expires", &exp),
        ("Signature", &pres_sig),
    ]);
    let (s_p, _, pb) = anon_send(&srv, "GET", "/s3/ov1-b/hello", &pq, &[], b"");
    assert_eq!(
        (s_p, pb.as_slice()),
        (200, b"oss-v1-body".as_slice()),
        "OSS V1 presigned GET failed"
    );
}
