// Copyright 2023 VMware, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::models::{Worker, WorkerConfig};
use actix_web::{
    get,
    web::{Data, Json, Path},
    HttpResponse, Responder, Result,
};
use std::sync::RwLock;
use wws_router::{Routes, WORKERS};

/// Return the list of loaded workers.
#[utoipa::path(
    responses(
        (status = 200, description = "Returns all the workers", body = [Worker])
    )
)]
#[get("/_api/v0/workers")]
pub async fn handle_api_workers(routes: Data<RwLock<Routes>>) -> Result<impl Responder> {
    let guard = routes
        .read()
        .map_err(|_| actix_web::error::ErrorInternalServerError("routes lock poisoned"))?;
    let workers: Vec<Worker> = guard.routes.iter().map(Worker::from).collect();

    Ok(Json(workers))
}

/// Return the details of a specific worker. It includes all the configuration details
#[utoipa::path(
    responses(
        (status = 200, description = "Return the configuration associated to the given worker", body = [WorkerConfig]),
        (status = 404, description = "The worker is not present")
    ),
    params(
        ("id" = String, Path, description = "Worker identifier"),
    )
)]
#[get("/_api/v0/workers/{id}")]
pub async fn handle_api_worker(routes: Data<RwLock<Routes>>, path: Path<String>) -> HttpResponse {
    let workers = WORKERS
        .read()
        .expect("error locking worker lock for reading");
    let guard = match routes.read() {
        Ok(g) => g,
        Err(_) => return HttpResponse::InternalServerError().finish(),
    };
    let worker = guard
        .routes
        .iter()
        .find(|r| &r.worker == path.as_ref())
        .map(|r| workers.get(&r.worker).expect("unexpected missing worker"));

    if let Some(worker) = worker {
        HttpResponse::Ok().json(WorkerConfig::from(worker.as_ref()))
    } else {
        HttpResponse::NotFound().json("{}")
    }
}
