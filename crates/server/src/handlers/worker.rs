// Copyright 2022 VMware, Inc.
// SPDX-License-Identifier: Apache-2.0

use super::{assets::handle_assets, not_found::handle_not_found};
use crate::{AppData, DataConnectors};
use actix_web::{
    body::BodyStream,
    http::StatusCode,
    web::{Bytes, Data, Payload},
    HttpRequest, HttpResponse,
};
use futures_util::StreamExt;
use std::collections::HashMap;
use std::sync::RwLock;
use wws_router::{manifest, Routes, WORKERS};
use wws_worker::io::WasmOutput;

const CORS_HEADER: &str = "Access-Control-Allow-Origin";

fn apply_kv(
    data_connectors: &Data<RwLock<DataConnectors>>,
    namespace: &str,
    kv: &HashMap<String, String>,
) {
    if let Ok(mut connectors) = data_connectors.write() {
        connectors.kv.replace_store(namespace, kv);
    }
}

pub async fn handle_worker(req: HttpRequest, payload: Payload) -> HttpResponse {
    let app_data = req
        .app_data::<Data<AppData>>()
        .expect("error fetching app data");
    let data_connectors = req
        .app_data::<Data<RwLock<DataConnectors>>>()
        .expect("error fetching data connectors");

    let manifest_match = manifest::match_manifest(req.path());

    let (worker_opt, params_override, route_label, check_static_first) =
        if let Some(m) = manifest_match {
            (Some(m.worker), Some(m.params), Some(m.pattern), false)
        } else {
            let selected_route = match req.app_data::<Data<RwLock<Routes>>>() {
                Some(routes) => match routes.read() {
                    Ok(guard) => guard.retrieve_best_route(req.path()).cloned(),
                    Err(_) => None,
                },
                None => None,
            };
            if let Some(route) = selected_route {
                let worker = WORKERS
                    .read()
                    .ok()
                    .and_then(|workers| workers.get(&route.worker).cloned());
                (worker, None, Some(route.path.clone()), route.is_dynamic())
            } else {
                (None, None, None, false)
            }
        };

    let worker = match worker_opt {
        Some(w) => {
            if check_static_first {
                if let Ok(existing_file) = handle_assets(&req).await {
                    return existing_file.into_response(&req);
                }
            }
            w
        }
        None => {
            if let Ok(existing_file) = handle_assets(&req).await {
                return existing_file.into_response(&req);
            }
            return handle_not_found(&req).await;
        }
    };

    let vars = &worker.config.vars;
    let kv_namespace = worker.config.data_kv_namespace();

    let store = match &kv_namespace {
        Some(namespace) => {
            let connector = data_connectors
                .read()
                .expect("error locking data connectors lock for reading");
            connector
                .kv
                .find_store(namespace)
                .map(|store| store.clone())
        }
        None => None,
    };

    if worker.uses_http_stream() {
        let headers: Vec<(String, String)> = req
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_lowercase(),
                    v.to_str().unwrap_or("").to_string(),
                )
            })
            .collect();
        let query: Vec<(String, String)> =
            url::form_urlencoded::parse(req.query_string().as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
        let params = params_override.unwrap_or_else(|| {
            let mut p = HashMap::new();
            for (k, v) in req.match_info().iter() {
                p.insert(k.to_string(), v.to_string());
            }
            p
        });
        let url = format!(
            "{}://{}{}",
            req.connection_info().scheme(),
            req.connection_info().host(),
            req.uri()
        );
        let meta = serde_json::json!({
            "method": req.method().as_str(),
            "url": url,
            "headers": headers,
            "params": params,
            "query": query,
        })
        .to_string()
        .into_bytes();

        let max_request_bytes = worker.config.limits.max_request_bytes;
        let (body_tx, body_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        actix_web::rt::spawn(async move {
            let mut payload = payload;
            let mut total = 0usize;
            while let Some(item) = payload.next().await {
                match item {
                    Ok(bytes) => {
                        total = total.saturating_add(bytes.len());
                        if total > max_request_bytes {
                            break;
                        }
                        if body_tx.send(bytes.to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        let handle = worker.clone().run_stream(meta, body_rx, vars, store);
        let head = match handle.head_rx.await {
            Ok(h) => h,
            Err(_) => {
                return HttpResponse::GatewayTimeout()
                    .body("worker failed to produce response headers");
            }
        };

        let cors_value = app_data
            .cors_origins
            .as_ref()
            .map(|origins| origins.join(","));

        if let Some(legacy_bytes) = head.legacy_body {
            let mut builder =
                HttpResponse::build(StatusCode::from_u16(head.status).unwrap_or(StatusCode::OK));
            if cors_value.is_some()
                && !head
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case(CORS_HEADER))
            {
                builder.insert_header((CORS_HEADER, cors_value.clone().unwrap()));
            }
            for (k, v) in &head.headers {
                builder.append_header((k.replace('_', "-"), v.as_str()));
            }
            if let Some(ns) = &kv_namespace {
                if !head.legacy_kv.is_empty() {
                    apply_kv(data_connectors, ns, &head.legacy_kv);
                }
            }
            return builder.body(legacy_bytes);
        }

        let mut builder =
            HttpResponse::build(StatusCode::from_u16(head.status).unwrap_or(StatusCode::OK));
        if cors_value.is_some()
            && !head
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(CORS_HEADER))
        {
            builder.insert_header((CORS_HEADER, cors_value.unwrap()));
        }
        let content_len = head
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.parse::<u64>().ok());
        for (k, v) in &head.headers {
            if content_len.is_some() && k.eq_ignore_ascii_case("content-length") {
                continue;
            }
            builder.append_header((k.as_str(), v.as_str()));
        }

        let body_rx = handle.body_rx;
        let stream = futures_util::stream::unfold(body_rx, |mut rx| async move {
            rx.recv().await.map(|chunk| {
                (
                    Ok::<Bytes, Box<dyn std::error::Error>>(Bytes::from(chunk)),
                    rx,
                )
            })
        });

        if let Some(ns) = kv_namespace {
            let dc = data_connectors.clone();
            let done_rx = handle.done_rx;
            actix_web::rt::spawn(async move {
                if let Ok(done) = done_rx.await {
                    if done.ok && !done.kv.is_empty() {
                        apply_kv(&dc, &ns, &done.kv);
                    }
                }
            });
        }

        if let Some(cl) = content_len {
            return builder.body(actix_web::body::SizedStream::new(cl, stream));
        }
        return builder.body(BodyStream::new(stream));
    }

    let max_request_bytes = worker.config.limits.max_request_bytes;
    let mut body_vec = Vec::new();
    let mut payload = payload;
    while let Some(item) = payload.next().await {
        match item {
            Ok(chunk) => {
                if body_vec.len().saturating_add(chunk.len()) > max_request_bytes {
                    return HttpResponse::PayloadTooLarge().body("request body exceeds limit");
                }
                body_vec.extend_from_slice(&chunk);
            }
            Err(_) => return HttpResponse::BadRequest().body("failed to read request body"),
        }
    }
    let body_str = String::from_utf8(body_vec).unwrap_or_default();

    let run_future = worker.run_with_params(&req, &body_str, store, vars, params_override);
    let (handler_result, handler_success) = match run_future.await {
        Ok(output) => (output, true),
        Err(err) => (
            WasmOutput::failed(err, worker.config.name.clone(), route_label.clone()),
            false,
        ),
    };

    let mut builder =
        HttpResponse::build(StatusCode::from_u16(handler_result.status).unwrap_or(StatusCode::OK));
    builder.insert_header(("Content-Type", "text/html"));

    if let Some(origins) = app_data.cors_origins.as_ref() {
        if !handler_result.headers.contains_key(CORS_HEADER) {
            builder.insert_header((CORS_HEADER, origins.join(",")));
        }
    }

    for (key, val) in handler_result.headers.iter() {
        builder.insert_header((key.replace('_', "-").as_str(), val.as_str()));
    }

    if handler_success {
        if let Some(kv_namespace) = kv_namespace {
            if let Ok(mut connectors) = data_connectors.write() {
                connectors
                    .kv
                    .replace_store(&kv_namespace, &handler_result.kv);
            }
        }
    }

    match handler_result.body() {
        Ok(res) => builder.body(res),
        Err(_) => HttpResponse::ServiceUnavailable().body("There was an error running the worker"),
    }
}
