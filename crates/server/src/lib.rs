// Copyright 2022 VMware, Inc.
// SPDX-License-Identifier: Apache-2.0

mod errors;
use errors::{Result, ServeError};

mod handlers;
mod lab_assets;
mod lab_bridge;
mod releases;
mod s3_admin;

use actix_web::body::{BoxBody, MessageBody};
use actix_web::dev::{Server, ServiceRequest, ServiceResponse};
use actix_web::{
    middleware,
    web::{self, Data},
    App, HttpServer,
};
use handlers::worker::handle_worker;
use releases::{config_release_handlers, ReleaseContext};
use std::{path::PathBuf, sync::Arc, sync::RwLock};
use wws_api_manage::config_manage_api_handlers;
use wws_data_kv::KV;
use wws_panel::config_panel_handlers;
use wws_router::Routes;

#[derive(Clone, PartialEq)]
pub enum Panel {
    Enabled,
    Disabled,
}

impl From<bool> for Panel {
    fn from(panel_enabled: bool) -> Self {
        if panel_enabled {
            Panel::Enabled
        } else {
            Panel::Disabled
        }
    }
}

#[derive(Default)]
pub(crate) struct DataConnectors {
    kv: KV,
}

#[derive(Clone)]
pub struct ServeOptions {
    pub root_path: PathBuf,
    pub base_routes: Routes,
    pub hostname: String,
    pub port: u16,
    pub panel: Panel,
    pub cors_origins: Option<Vec<String>>,
    pub admin_port: u16,
    pub lab_port: u16,
    pub project_config: Arc<wws_config::Config>,
}

#[derive(Default)]
pub struct AppData {
    root_path: PathBuf,
    cors_origins: Option<Vec<String>>,
}

impl From<ServeOptions> for AppData {
    fn from(serve_options: ServeOptions) -> Self {
        AppData {
            root_path: serve_options.root_path.clone(),
            cors_origins: serve_options.cors_origins.clone(),
        }
    }
}

async fn admin_guard<B: MessageBody + 'static>(
    req: ServiceRequest,
    next: middleware::Next<B>,
) -> std::result::Result<ServiceResponse<BoxBody>, actix_web::Error> {
    let host_header = req
        .headers()
        .get("host")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_string();
    let host_only = if let Some(rest) = host_header.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_header.split(':').next().unwrap_or("")
    };
    let loopback_host = matches!(host_only, "127.0.0.1" | "localhost" | "::1");
    if !host_header.is_empty() && !loopback_host {
        return Ok(req
            .into_response(actix_web::HttpResponse::Forbidden().body("forbidden host"))
            .map_into_boxed_body());
    }

    let method = req.method().as_str();
    if !matches!(method, "GET" | "HEAD" | "OPTIONS") {
        if let Some(site) = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
        {
            if site == "cross-site" || site == "same-site" {
                return Ok(req
                    .into_response(
                        actix_web::HttpResponse::Forbidden().body("cross-site request rejected"),
                    )
                    .map_into_boxed_body());
            }
        }
        if let Some(origin) = req.headers().get("origin").and_then(|v| v.to_str().ok()) {
            let origin_authority = origin
                .strip_prefix("http://")
                .or_else(|| origin.strip_prefix("https://"))
                .unwrap_or(origin)
                .trim_end_matches('/');
            if origin_authority != host_header {
                return Ok(req
                    .into_response(actix_web::HttpResponse::Forbidden().body("origin mismatch"))
                    .map_into_boxed_body());
            }
        }
    } else if req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        == Some("cross-site")
    {
        return Ok(req
            .into_response(actix_web::HttpResponse::Forbidden().body("cross-site request rejected"))
            .map_into_boxed_body());
    }

    let res = next.call(req).await?;
    Ok(res.map_into_boxed_body())
}

/// Initializes the business server on `hostname:port`. When the panel is
/// enabled, management and lab sandbox servers listen on separate loopback ports.
pub async fn serve(serve_options: ServeOptions) -> Result<Server> {
    let data_connectors = Data::new(RwLock::new(DataConnectors::default()));

    let (hostname, port) = (serve_options.hostname.clone(), serve_options.port);
    let serve_options = serve_options.clone();

    wws_router::manifest::init_from_disk(&serve_options.root_path, &serve_options.project_config);

    let routes_arc: Arc<RwLock<Routes>> = Arc::new(RwLock::new(serve_options.base_routes.clone()));

    if serve_options.panel == Panel::Enabled {
        let l4_admin = std::net::TcpListener::bind(("127.0.0.1", serve_options.admin_port))
            .map_err(|_| ServeError::InitializeServerError)?;
        let admin_port = l4_admin
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(serve_options.admin_port);
        let l6_admin = std::net::TcpListener::bind(("::1", admin_port)).ok();

        let l4_lab = std::net::TcpListener::bind(("127.0.0.1", serve_options.lab_port))
            .map_err(|_| ServeError::InitializeServerError)?;
        let lab_port = l4_lab
            .local_addr()
            .map(|a| a.port())
            .unwrap_or(serve_options.lab_port);
        let l6_lab = std::net::TcpListener::bind(("::1", lab_port)).ok();

        let admin_routes = routes_arc.clone();
        let context = ReleaseContext {
            root_path: serve_options.root_path.clone(),
            project_config: serve_options.project_config.clone(),
            admin_port,
            lab_port,
            business_port: port,
            publish_lock: Arc::new(tokio::sync::Mutex::new(())),
        };

        let admin_http = HttpServer::new(move || {
            App::new()
                .wrap(middleware::Logger::default())
                .wrap(middleware::NormalizePath::trim())
                .wrap(middleware::from_fn(admin_guard))
                .app_data(Data::new(context.clone()))
                .app_data(Data::from(admin_routes.clone()))
                .app_data(
                    web::JsonConfig::default()
                        .limit(96 * 1024 * 1024)
                        .error_handler(|err, _| {
                            actix_web::error::ErrorBadRequest(err.to_string()).into()
                        }),
                )
                .configure(config_panel_handlers)
                .configure(config_manage_api_handlers)
                .configure(config_release_handlers)
                .configure(s3_admin::config_s3_handlers)
        })
        .listen(l4_admin)
        .map_err(|_| ServeError::InitializeServerError)?;
        let admin_http = match l6_admin {
            Some(l) => admin_http
                .listen(l)
                .map_err(|_| ServeError::InitializeServerError)?,
            None => admin_http,
        };

        let bridge_st = lab_bridge::bridge_state();
        let lab_http = HttpServer::new(move || {
            let st = bridge_st.clone();
            App::new()
                .wrap(middleware::Logger::default())
                .default_service(web::to(
                    move |req: actix_web::HttpRequest, payload: web::Payload| {
                        let st = st.clone();
                        async move { lab_bridge::lab_dispatch(st, req, payload).await }
                    },
                ))
        })
        .listen(l4_lab)
        .map_err(|_| ServeError::InitializeServerError)?;
        let lab_http = match l6_lab {
            Some(l) => lab_http
                .listen(l)
                .map_err(|_| ServeError::InitializeServerError)?,
            None => lab_http,
        };

        actix_web::rt::spawn(admin_http.run());
        actix_web::rt::spawn(lab_http.run());
    }

    let business_routes = routes_arc.clone();
    let server = HttpServer::new(move || {
        let app_data: Data<AppData> = Data::new(serve_options.clone().into());
        let routes_data: Data<RwLock<Routes>> = Data::from(business_routes.clone());

        App::new()
            .wrap(middleware::Logger::default())
            .wrap(middleware::NormalizePath::trim())
            .app_data(app_data)
            .app_data(routes_data)
            .app_data(Data::clone(&data_connectors))
            .default_service(web::to(handle_worker))
    })
    .bind(format!("{hostname}:{port}"))
    .map_err(|_| ServeError::InitializeServerError)?;

    Ok(server.run())
}
