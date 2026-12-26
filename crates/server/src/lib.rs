// Copyright 2022 VMware, Inc.
// SPDX-License-Identifier: Apache-2.0

mod errors;
use errors::{Result, ServeError};

mod handlers;
mod lab_assets;
mod releases;

use actix_files::Files;
use actix_web::body::{BoxBody, MessageBody};
use actix_web::dev::{fn_service, Server, ServiceRequest, ServiceResponse};
use actix_web::{
    middleware,
    web::{self, Data},
    App, HttpServer,
};
use handlers::assets::handle_assets;
use handlers::not_found::handle_not_found;
use handlers::worker::handle_worker;
use lab_assets::lab_service;
use releases::{config_release_handlers, ReleaseContext};
use std::{path::PathBuf, sync::Arc, sync::Mutex, sync::RwLock};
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

    let startup_routes: Vec<String> = serve_options
        .base_routes
        .routes
        .iter()
        .map(|r| r.actix_path())
        .collect();
    let routes_arc: Arc<RwLock<Routes>> = Arc::new(RwLock::new(serve_options.base_routes.clone()));
    let prefix = serve_options.base_routes.prefix.clone();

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
            prefix,
            project_config: serve_options.project_config.clone(),
            admin_port,
            lab_port,
            business_port: port,
            store_lock: Arc::new(Mutex::new(())),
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
        })
        .listen(l4_admin)
        .map_err(|_| ServeError::InitializeServerError)?;
        let admin_http = match l6_admin {
            Some(l) => admin_http
                .listen(l)
                .map_err(|_| ServeError::InitializeServerError)?,
            None => admin_http,
        };

        let lab_http = HttpServer::new(|| {
            App::new()
                .wrap(middleware::Logger::default())
                .default_service(web::to(lab_service))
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

        let mut app = App::new()
            .wrap(middleware::Logger::default())
            .wrap(middleware::NormalizePath::trim())
            .app_data(Data::clone(&app_data))
            .app_data(routes_data)
            .app_data(Data::clone(&data_connectors));

        for path in &startup_routes {
            app = app.service(web::resource(path.as_str()).to(handle_worker));
        }

        // Uploaded workers live under `uploaded/` so newly published paths match
        // this pre-registered Actix resource without restarting the HTTP server.
        app = app
            .service(web::resource("/uploaded").to(handle_worker))
            .service(web::resource("/uploaded/{tail:.*}").to(handle_worker));

        let static_prefix = if serve_options.base_routes.prefix.is_empty() {
            "/".to_string()
        } else {
            serve_options.base_routes.prefix.clone()
        };

        let public_dir = app_data.root_path.join("public");
        if public_dir.exists() {
            app = app.service(
                Files::new(&static_prefix, public_dir)
                    .index_file("index.html")
                    .default_handler(fn_service(|req: ServiceRequest| async {
                        let (req, _) = req.into_parts();

                        match handle_assets(&req).await {
                            Ok(existing_file) => {
                                let res = existing_file.into_response(&req);
                                Ok(ServiceResponse::new(req, res))
                            }
                            Err(_) => {
                                let res = handle_not_found(&req).await;
                                Ok(ServiceResponse::new(req, res))
                            }
                        }
                    })),
            );
        }

        app
    })
    .bind(format!("{hostname}:{port}"))
    .map_err(|_| ServeError::InitializeServerError)?;

    Ok(server.run())
}
