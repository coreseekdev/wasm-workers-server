// Copyright 2022 VMware, Inc.
// SPDX-License-Identifier: Apache-2.0

use super::{assets::handle_assets, not_found::handle_not_found};
use crate::{AppData, DataConnectors};
use actix_web::{
    http::StatusCode,
    web::{Bytes, Data},
    HttpRequest, HttpResponse,
};
use std::sync::RwLock;
use wws_router::{manifest, Routes, WORKERS};
use wws_worker::io::WasmOutput;

const CORS_HEADER: &str = "Access-Control-Allow-Origin";

pub async fn handle_worker(req: HttpRequest, body: Bytes) -> HttpResponse {
    let app_data = req
        .app_data::<Data<AppData>>()
        .expect("error fetching app data");
    let data_connectors = req
        .app_data::<Data<RwLock<DataConnectors>>>()
        .expect("error fetching data connectors");

    // 1. Explicit manifest bindings (url pattern -> context hash) take precedence.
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
            // No manifest or legacy route matched: serve public static assets, then 404.
            if let Ok(existing_file) = handle_assets(&req).await {
                return existing_file.into_response(&req);
            }
            return handle_not_found(&req).await;
        }
    };

    let body_str = String::from_utf8(body.to_vec()).unwrap_or_default();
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
