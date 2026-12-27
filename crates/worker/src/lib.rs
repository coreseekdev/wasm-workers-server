// Copyright 2022-2023 VMware, Inc.
// SPDX-License-Identifier: Apache-2.0

mod bindings;
pub mod config;
pub(crate) mod db;
pub mod errors;
pub mod features;
pub mod http_stream;
pub mod io;
pub mod secrets;
mod stdio;

use actix_web::HttpRequest;
use bindings::http::{add_to_linker as http_add_to_linker, HttpBindings};
use config::Config;
use errors::Result;
use io::{WasmInput, WasmOutput};
use sha256::digest as sha256_digest;
use std::fs;
use std::path::PathBuf;
use std::{collections::HashMap, path::Path};
use stdio::Stdio;
use wasmtime::{
    component::{self, Component, ResourceTable},
    Config as WasmtimeConfig, Engine, Linker, Module, Store,
};
use wasmtime_wasi::{p1, p2, FsPerms, WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};
use wasmtime_wasi_nn::{InMemoryRegistry, Registry};
use wws_config::Config as ProjectConfig;
use wws_runtimes::{init_runtime, CtxBuilder, Runtime};

pub enum ModuleOrComponent {
    Module(Module),
    Component(Component),
}

/// A worker contains the engine and the associated runtime.
/// This struct will process requests by preparing the environment
/// with the runtime and running it in Wasmtime
pub async fn health_check_connection(
    cfg: &config::ConnectionConfig,
) -> std::result::Result<(), String> {
    db::health_check_internal(cfg).await
}

pub fn db_pool_stats() -> serde_json::Value {
    db::pool_stats()
}

pub struct Worker {
    /// Worker identifier
    pub id: String,
    /// Wasmtime engine to run this worker
    engine: Engine,
    /// Worker runtime
    runtime: Box<dyn Runtime + Sync + Send>,
    /// Wasm Module or component
    module_or_component: ModuleOrComponent,
    /// Current config
    pub config: Config,
    /// The worker filepath
    path: PathBuf,
    /// Project root directory used for sandboxed `/data` storage.
    pub project_root: PathBuf,
    /// Whether this core module imports the streaming `wws_http` host interface.
    pub uses_http_stream: bool,
}

fn sanitize_storage_key(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    while out.starts_with('.') {
        out.remove(0);
    }
    if out.is_empty() || out.len() > 128 {
        out.truncate(128);
        out = out.trim_end_matches('.').to_string();
    }
    if out.is_empty() {
        "worker".to_string()
    } else {
        out
    }
}

struct Host {
    pub wasi_preview1_ctx: Option<p1::WasiP1Ctx>,
    pub wasi_preview2_ctx: Option<WasiCtx>,
    wasi_preview2_table: ResourceTable,
    pub wasi_nn_preview1: Option<wasmtime_wasi_nn::witx::WasiNnCtx>,
    pub wasi_nn_preview2: Option<wasmtime_wasi_nn::wit::WasiNnCtx>,
    pub http: Option<HttpBindings>,
    pub db_sessions: HashMap<u32, db::DbSession>,
    pub db_results: HashMap<u32, Vec<u8>>,
    pub next_db_handle: u32,
    pub db_services: HashMap<String, config::ConnectionConfig>,
    pub store_limits: wasmtime::StoreLimits,
    pub http_stream: Option<http_stream::HttpStreamState>,
    pub http_clients: HashMap<u32, http_stream::HttpClientSession>,
    pub next_http_client: u32,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            wasi_preview1_ctx: None,
            wasi_preview2_ctx: None,
            wasi_preview2_table: ResourceTable::default(),
            wasi_nn_preview1: None,
            wasi_nn_preview2: None,
            http: None,
            db_sessions: HashMap::new(),
            db_results: HashMap::new(),
            next_db_handle: 1,
            db_services: HashMap::new(),
            store_limits: wasmtime::StoreLimitsBuilder::new().build(),
            http_stream: None,
            http_clients: HashMap::new(),
            next_http_client: 1,
        }
    }
}

impl WasiView for Host {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: self.wasi_preview2_ctx.as_mut().unwrap(),
            table: &mut self.wasi_preview2_table,
        }
    }
}

fn wasi_nn_view(host: &mut Host) -> wasmtime_wasi_nn::wit::WasiNnView<'_> {
    wasmtime_wasi_nn::wit::WasiNnView::new(
        &mut host.wasi_preview2_table,
        host.wasi_nn_preview2.as_mut().unwrap(),
    )
}

impl Worker {
    /// Creates a new Worker
    pub fn new(project_root: &Path, path: &Path, project_config: &ProjectConfig) -> Result<Self> {
        // Compute the identifier
        let id = sha256_digest(project_root.join(path).to_string_lossy().as_bytes());

        // Load configuration
        let mut config_path = path.to_path_buf();
        config_path.set_extension("toml");
        let mut config = Config::default();

        if fs::metadata(&config_path).is_ok() {
            match Config::try_from_file(config_path) {
                Ok(c) => config = c,
                Err(e) => {
                    eprintln!("Error loading the worker configuration: {}", e);
                }
            }
        }

        let engine = Engine::new(
            WasmtimeConfig::default()
                .wasm_component_model(true)
                .consume_fuel(true),
        )
        .map_err(|err| errors::WorkerError::ConfigureRuntimeError {
            error: format!("error creating engine ({err})"),
        })?;
        let runtime = init_runtime(project_root, path, project_config)?;
        let bytes = runtime.module_bytes()?;

        let module_or_component = if wasmparser::Parser::is_core_wasm(&bytes) {
            Ok(ModuleOrComponent::Module(
                Module::from_binary(&engine, &bytes).map_err(|err| {
                    errors::WorkerError::BadWasmCoreModule {
                        error: format!("{:?}", err),
                    }
                })?,
            ))
        } else if wasmparser::Parser::is_component(&bytes) {
            Ok(ModuleOrComponent::Component(
                Component::from_binary(&engine, &bytes).map_err(|err| {
                    errors::WorkerError::BadWasmComponent {
                        error: format!("{:?}", err),
                    }
                })?,
            ))
        } else {
            Err(errors::WorkerError::BadWasmCoreModuleOrComponent)
        }?;

        // Prepare the environment if required
        runtime.prepare()?;

        let uses_http_stream = match &module_or_component {
            ModuleOrComponent::Module(m) => m.imports().any(|imp| imp.module() == "wws_http"),
            ModuleOrComponent::Component(_) => false,
        };

        Ok(Self {
            id,
            engine,
            runtime,
            module_or_component,
            config,
            path: path.to_path_buf(),
            project_root: project_root.to_path_buf(),
            uses_http_stream,
        })
    }

    pub fn uses_http_stream(&self) -> bool {
        self.uses_http_stream
    }

    pub fn data_dir(&self) -> PathBuf {
        let raw = self
            .config
            .storage
            .data_dir
            .clone()
            .or_else(|| self.config.name.clone())
            .or_else(|| {
                self.path
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
            })
            .unwrap_or_else(|| "worker".to_string());
        self.project_root
            .join(".wws")
            .join("data")
            .join(sanitize_storage_key(&raw))
    }

    fn make_tmp_dir(&self) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.project_root
            .join(".wws")
            .join("tmp")
            .join(format!("{}-{seq}", std::process::id()))
    }

    pub fn prepare_wasi_context(
        &self,
        environment_variables: &[(String, String)],
        tmp_dir: Option<&Path>,
        wasi_builder: &mut CtxBuilder,
    ) -> Result<()> {
        let resolved_env: Vec<(String, String)> = environment_variables
            .iter()
            .map(|(k, v)| (k.clone(), secrets::resolve_value(v)))
            .collect();
        match wasi_builder {
            CtxBuilder::Preview1(wasi_builder) | CtxBuilder::Preview2(wasi_builder) => {
                wasi_builder.envs(&resolved_env);

                let mut has_data_mount = false;
                let mut has_tmp_mount = false;
                if let Some(folders) = self.config.folders.as_ref() {
                    for folder in folders {
                        if folder.to == "/data" {
                            has_data_mount = true;
                        }
                        if folder.to == "/tmp" {
                            has_tmp_mount = true;
                        }
                        if let Some(base) = &self.path.parent() {
                            wasi_builder
                                .preopened_dir(
                                    base.join(&folder.from),
                                    &folder.to,
                                    FsPerms::ReadWrite,
                                )
                                .map_err(|error| errors::WorkerError::ConfigureRuntimeError {
                                    error: format!("error setting up pre-opened folders: {error}"),
                                })?;
                        } else {
                            return Err(errors::WorkerError::FailedToInitialize);
                        }
                    }
                }

                if !has_data_mount {
                    let data_dir = self.data_dir();
                    fs::create_dir_all(&data_dir).map_err(|error| {
                        errors::WorkerError::ConfigureRuntimeError {
                            error: format!("error creating /data sandbox directory: {error}"),
                        }
                    })?;
                    wasi_builder
                        .preopened_dir(&data_dir, "/data", FsPerms::ReadWrite)
                        .map_err(|error| errors::WorkerError::ConfigureRuntimeError {
                            error: format!("error preopening /data: {error}"),
                        })?;
                }

                if !has_tmp_mount {
                    if let Some(tmp) = tmp_dir {
                        fs::create_dir_all(tmp).map_err(|error| {
                            errors::WorkerError::ConfigureRuntimeError {
                                error: format!("error creating /tmp sandbox directory: {error}"),
                            }
                        })?;
                        wasi_builder
                            .preopened_dir(tmp, "/tmp", FsPerms::ReadWrite)
                            .map_err(|error| errors::WorkerError::ConfigureRuntimeError {
                                error: format!("error preopening /tmp: {error}"),
                            })?;
                    }
                }
            }
        }

        Ok(())
    }

    /// Run the worker that will process the given URL. This method sets the
    /// module context including all the required features like WASI and WASI-NN.
    /// Then, it loads the module, run it and process the output.
    pub async fn run(
        &self,
        request: &HttpRequest,
        body: &str,
        kv: Option<HashMap<String, String>>,
        vars: &HashMap<String, String>,
    ) -> Result<WasmOutput> {
        self.run_with_params(request, body, kv, vars, None).await
    }

    pub async fn run_with_params(
        &self,
        request: &HttpRequest,
        body: &str,
        kv: Option<HashMap<String, String>>,
        vars: &HashMap<String, String>,
        params_override: Option<HashMap<String, String>>,
    ) -> Result<WasmOutput> {
        let input = serde_json::to_string(&WasmInput::new_with_params(
            request,
            body,
            kv,
            params_override,
        ))
        .unwrap();

        let mut linker: Linker<Host> = Linker::new(&self.engine);
        let mut component_linker: component::Linker<Host> = component::Linker::new(&self.engine);

        if let ModuleOrComponent::Module(_) = &self.module_or_component {
            p1::add_to_linker_async(&mut linker, |host: &mut Host| {
                host.wasi_preview1_ctx.as_mut().unwrap()
            })
            .map_err(|error| errors::WorkerError::ConfigureRuntimeError {
                error: format!("error adding WASI preview1 to linker ({error})"),
            })?;

            http_add_to_linker(&mut linker).map_err(|error| {
                errors::WorkerError::ConfigureRuntimeError {
                    error: format!("error adding HTTP bindings to linker ({error})"),
                }
            })?;
            db::add_to_linker(&mut linker).map_err(|error| {
                errors::WorkerError::ConfigureRuntimeError {
                    error: format!("error adding database bindings to linker ({error})"),
                }
            })?;
        } else {
            p2::add_to_linker_async(&mut component_linker).map_err(|error| {
                errors::WorkerError::ConfigureRuntimeError {
                    error: format!("error adding WASI preview2 to linker ({error})"),
                }
            })?;
        }

        let environment_variables: Vec<(String, String)> =
            vars.iter().map(|(k, v)| (k.clone(), v.clone())).collect();

        let mut wasi_builder = if let ModuleOrComponent::Module(_) = &self.module_or_component {
            CtxBuilder::Preview1(WasiCtxBuilder::new())
        } else {
            CtxBuilder::Preview2(WasiCtxBuilder::new())
        };
        let tmp_dir = self.make_tmp_dir();
        self.prepare_wasi_context(&environment_variables, Some(&tmp_dir), &mut wasi_builder)?;

        let stdio = Stdio::new(&input, self.config.limits.max_output_bytes);
        let mut wasi_builder = stdio.configure_wasi_ctx(wasi_builder);
        self.runtime.prepare_wasi_ctx(&mut wasi_builder)?;

        let allowed_backends = &self.config.features.wasi_nn.allowed_backends;
        let preload_models = &self.config.features.wasi_nn.preload_models;
        let wasi_nn = if !preload_models.is_empty() {
            let graphs = preload_models
                .iter()
                .map(|m| m.build_graph_data(&self.path))
                .collect::<Vec<_>>();
            let (backends, registry) = wasmtime_wasi_nn::preload(&graphs).map_err(|err| {
                errors::WorkerError::RuntimeError(
                    wws_runtimes::errors::RuntimeError::WasiContextError {
                        error: format!("{}", err),
                    },
                )
            })?;
            Some((backends, registry))
        } else if !allowed_backends.is_empty() {
            let registry = Registry::from(InMemoryRegistry::new());
            let mut backends = Vec::new();

            for b in allowed_backends.iter() {
                if let Some(backend) = b.to_backend() {
                    backends.push(backend);
                }
            }
            Some((backends, registry))
        } else {
            None
        };

        let host = match wasi_builder {
            CtxBuilder::Preview1(mut wasi_builder) => {
                let mut wasi_nn_preview1 = None;
                if let Some((backends, registry)) = wasi_nn {
                    wasi_nn_preview1 =
                        Some(wasmtime_wasi_nn::witx::WasiNnCtx::new(backends, registry));
                    wasmtime_wasi_nn::witx::add_to_linker(&mut linker, |host: &mut Host| {
                        host.wasi_nn_preview1.as_mut().unwrap()
                    })
                    .map_err(|err| {
                        errors::WorkerError::RuntimeError(
                            wws_runtimes::errors::RuntimeError::WasiContextError {
                                error: format!("{}", err),
                            },
                        )
                    })?;
                }
                Host {
                    wasi_preview1_ctx: Some(wasi_builder.build_p1()),
                    wasi_nn_preview1,
                    http: Some(HttpBindings {
                        http_config: self.config.features.http_requests.clone(),
                    }),
                    db_services: self.config.features.connections.clone(),
                    store_limits: wasmtime::StoreLimitsBuilder::new()
                        .memory_size(self.config.limits.max_memory_bytes)
                        .build(),
                    ..Host::default()
                }
            }
            CtxBuilder::Preview2(mut wasi_builder) => {
                let mut wasi_nn_preview2 = None;
                if let Some((backends, registry)) = wasi_nn {
                    wasmtime_wasi_nn::wit::add_to_linker(&mut component_linker, wasi_nn_view)
                        .map_err(|err| {
                            errors::WorkerError::RuntimeError(
                                wws_runtimes::errors::RuntimeError::WasiContextError {
                                    error: format!("{}", err),
                                },
                            )
                        })?;
                    wasi_nn_preview2 =
                        Some(wasmtime_wasi_nn::wit::WasiNnCtx::new(backends, registry));
                }
                Host {
                    wasi_preview2_ctx: Some(wasi_builder.build()),
                    wasi_nn_preview2,
                    http: Some(HttpBindings {
                        http_config: self.config.features.http_requests.clone(),
                    }),
                    db_services: self.config.features.connections.clone(),
                    store_limits: wasmtime::StoreLimitsBuilder::new()
                        .memory_size(self.config.limits.max_memory_bytes)
                        .build(),
                    ..Host::default()
                }
            }
        };

        let timeout_ms = self.config.limits.request_timeout_ms.clamp(1_000, 60_000);
        let max_fuel = self.config.limits.max_fuel;
        let contents = tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), async {
            let mut store = Store::new(&self.engine, host);
            store.set_fuel(max_fuel).map_err(|error| {
                errors::WorkerError::ConfigureRuntimeError {
                    error: format!("error setting fuel limit: {error}"),
                }
            })?;
            let _ = store.limiter(|host: &mut Host| &mut host.store_limits);

            match &self.module_or_component {
                ModuleOrComponent::Module(module) => {
                    linker
                        .module_async(&mut store, "", module)
                        .await
                        .map_err(|error| errors::WorkerError::ConfigureRuntimeError {
                            error: format!("error retrieving module from linker: {error}"),
                        })?;

                    linker
                        .get_default(&mut store, "")
                        .map_err(|error| errors::WorkerError::ConfigureRuntimeError {
                            error: format!("error getting default export from module: {error}"),
                        })?
                        .typed::<(), ()>(&store)
                        .map_err(|error| errors::WorkerError::ConfigureRuntimeError {
                            error: format!(
                                "error getting default typed export from module: {error}"
                            ),
                        })?
                        .call_async(&mut store, ())
                        .await
                        .map_err(|error| errors::WorkerError::ConfigureRuntimeError {
                            error: format!("error calling module default export: {error}"),
                        })?;

                    drop(store);
                    Ok::<Vec<u8>, errors::WorkerError>(stdio.stdout.contents().to_vec())
                }
                ModuleOrComponent::Component(component) => {
                    let command = p2::bindings::Command::instantiate_async(
                        &mut store,
                        component,
                        &component_linker,
                    )
                    .await
                    .map_err(|error| {
                        errors::WorkerError::ConfigureRuntimeError {
                            error: format!("error instantiating component cli::run: {error}"),
                        }
                    })?;

                    let _ = command
                        .wasi_cli_run()
                        .call_run(&mut store)
                        .await
                        .map_err(|error| errors::WorkerError::ConfigureRuntimeError {
                            error: format!("error calling component cli::run: {error}"),
                        })?;

                    drop(store);
                    Ok::<Vec<u8>, errors::WorkerError>(stdio.stdout.contents().to_vec())
                }
            }
        })
        .await
        .map_err(|_| errors::WorkerError::ConfigureRuntimeError {
            error: format!("worker execution timed out after {timeout_ms} ms"),
        })??;

        let _ = fs::remove_dir_all(&tmp_dir);

        let output: WasmOutput = serde_json::from_slice(&contents).map_err(|error| {
            errors::WorkerError::ConfigureRuntimeError {
                error: format!("error building worker output: {error}"),
            }
        })?;

        Ok(output)
    }

    /// Runs a core Wasm worker using the streaming `wws_http` host interface.
    /// Request body chunks arrive via `body_rx`; response chunks are produced
    /// incrementally on the returned `StreamHandle` channels.
    pub fn run_stream(
        self: std::sync::Arc<Self>,
        meta: Vec<u8>,
        body_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
        vars: &HashMap<String, String>,
        kv: Option<HashMap<String, String>>,
    ) -> http_stream::StreamHandle {
        use tokio::sync::{mpsc, oneshot};

        let (head_tx, head_rx) = oneshot::channel::<http_stream::StreamHead>();
        let (res_body_tx, res_body_rx) = mpsc::channel::<Vec<u8>>(8);
        let (done_tx, done_rx) = oneshot::channel::<http_stream::StreamDone>();

        let meta_val: serde_json::Value =
            serde_json::from_slice(&meta).unwrap_or_else(|_| serde_json::json!({}));
        let header_map: HashMap<String, String> = meta_val["headers"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|p| {
                        let a = p.as_array()?;
                        Some((
                            a.first()?.as_str()?.to_string(),
                            a.get(1)?.as_str()?.to_string(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let legacy_input = serde_json::json!({
            "url": meta_val["url"].as_str().unwrap_or("http://localhost/"),
            "method": meta_val["method"].as_str().unwrap_or("GET"),
            "headers": header_map,
            "body": "",
            "kv": kv.clone().unwrap_or_default(),
            "params": meta_val["params"].clone(),
        })
        .to_string();

        let env_vars: Vec<(String, String)> =
            vars.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let self_arc = self.clone();

        tokio::spawn(async move {
            let timeout_ms = self_arc
                .config
                .limits
                .request_timeout_ms
                .clamp(1_000, 300_000);
            let (mut leftover_head_tx, kv_out, ok, err_msg) = match tokio::time::timeout(
                std::time::Duration::from_millis(timeout_ms),
                self_arc.run_stream_inner(
                    meta,
                    body_rx,
                    head_tx,
                    res_body_tx,
                    legacy_input,
                    env_vars,
                ),
            )
            .await
            {
                Ok(v) => v,
                Err(_) => (
                    None,
                    HashMap::new(),
                    false,
                    format!("worker execution timed out after {timeout_ms} ms"),
                ),
            };

            // On timeout inner future is dropped; res_body_tx drops with it unless
            // still referenced elsewhere. Ensure fallback head is always delivered.
            if let Some(tx) = leftover_head_tx.take() {
                let body = if err_msg.is_empty() {
                    b"worker produced no output".to_vec()
                } else {
                    err_msg.into_bytes()
                };
                let _ = tx.send(http_stream::StreamHead {
                    status: 500,
                    headers: vec![(
                        "content-type".to_string(),
                        "text/plain; charset=utf-8".to_string(),
                    )],
                    legacy_body: Some(body),
                    legacy_kv: HashMap::new(),
                });
            }
            let _ = done_tx.send(http_stream::StreamDone { ok, kv: kv_out });
        });

        http_stream::StreamHandle {
            head_rx,
            body_rx: res_body_rx,
            done_rx,
        }
    }

    async fn run_stream_inner(
        self: &std::sync::Arc<Self>,
        meta: Vec<u8>,
        body_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
        head_tx: tokio::sync::oneshot::Sender<http_stream::StreamHead>,
        res_body_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        legacy_input: String,
        env_vars: Vec<(String, String)>,
    ) -> (
        Option<tokio::sync::oneshot::Sender<http_stream::StreamHead>>,
        HashMap<String, String>,
        bool,
        String,
    ) {
        use tokio::sync::watch;

        let ModuleOrComponent::Module(module) = &self.module_or_component else {
            return (
                Some(head_tx),
                HashMap::new(),
                false,
                "streaming wws_http requires a core wasm module".to_string(),
            );
        };

        let mut linker: Linker<Host> = Linker::new(&self.engine);
        if let Err(e) = p1::add_to_linker_async(&mut linker, |host: &mut Host| {
            host.wasi_preview1_ctx.as_mut().unwrap()
        }) {
            return (Some(head_tx), HashMap::new(), false, e.to_string());
        }
        if let Err(e) = http_add_to_linker(&mut linker) {
            return (Some(head_tx), HashMap::new(), false, e.to_string());
        }
        if let Err(e) = db::add_to_linker(&mut linker) {
            return (Some(head_tx), HashMap::new(), false, e.to_string());
        }
        if let Err(e) = http_stream::add_to_linker(&mut linker) {
            return (Some(head_tx), HashMap::new(), false, e.to_string());
        }

        let tmp_dir = self.make_tmp_dir();
        let mut wasi_builder = CtxBuilder::Preview1(WasiCtxBuilder::new());
        if let Err(e) = self.prepare_wasi_context(&env_vars, Some(&tmp_dir), &mut wasi_builder) {
            return (Some(head_tx), HashMap::new(), false, e.to_string());
        }
        let stdio = Stdio::new(&legacy_input, self.config.limits.max_output_bytes);
        let mut wasi_builder = stdio.configure_wasi_ctx(wasi_builder);
        if let Err(e) = self.runtime.prepare_wasi_ctx(&mut wasi_builder) {
            return (Some(head_tx), HashMap::new(), false, format!("{e:?}"));
        }

        let (cancel_tx, _) = watch::channel(false);
        let mut wasi_p1_builder = match wasi_builder {
            CtxBuilder::Preview1(b) => b,
            CtxBuilder::Preview2(_) => {
                return (
                    Some(head_tx),
                    HashMap::new(),
                    false,
                    "expected preview1 WASI builder".to_string(),
                )
            }
        };
        let host = Host {
            wasi_preview1_ctx: Some(wasi_p1_builder.build_p1()),
            http: Some(HttpBindings {
                http_config: self.config.features.http_requests.clone(),
            }),
            db_services: self.config.features.connections.clone(),
            store_limits: wasmtime::StoreLimitsBuilder::new()
                .memory_size(self.config.limits.max_memory_bytes)
                .build(),
            http_stream: Some(http_stream::HttpStreamState {
                meta,
                body_rx,
                body_pending: bytes::Bytes::new(),
                res_head_tx: Some(head_tx),
                res_body_tx: Some(res_body_tx),
                responded: false,
                cancel_tx: cancel_tx.clone(),
                http_config: self.config.features.http_requests.clone(),
            }),
            ..Host::default()
        };

        let mut store = Store::new(&self.engine, host);
        if let Err(e) = store.set_fuel(self.config.limits.max_fuel) {
            let tx = store
                .data_mut()
                .http_stream
                .as_mut()
                .and_then(|s| s.res_head_tx.take());
            if let Some(s) = store.data_mut().http_stream.as_mut() {
                s.res_body_tx.take();
            }
            return (tx, HashMap::new(), false, e.to_string());
        }
        let _ = store.limiter(|h: &mut Host| &mut h.store_limits);

        let run_res: std::result::Result<(), String> = async {
            linker
                .module_async(&mut store, "", module)
                .await
                .map_err(|e| format!("module instantiate failed: {e}"))?;
            linker
                .get_default(&mut store, "")
                .map_err(|e| format!("error getting default export: {e}"))?
                .typed::<(), ()>(&store)
                .map_err(|e| format!("invalid default export type: {e}"))?
                .call_async(&mut store, ())
                .await
                .map_err(|e| format!("worker execution error: {e}"))?;
            Ok(())
        }
        .await;

        if let Some(s) = store.data_mut().http_stream.as_mut() {
            s.res_body_tx.take();
        }
        let legacy_kv = HashMap::<String, String>::new();
        let responded = store
            .data()
            .http_stream
            .as_ref()
            .map(|s| s.responded)
            .unwrap_or(false);
        let remaining_head_tx = store
            .data_mut()
            .http_stream
            .as_mut()
            .and_then(|s| s.res_head_tx.take());
        drop(store);
        drop(cancel_tx);
        let _ = fs::remove_dir_all(&tmp_dir);

        let mut final_head_tx = remaining_head_tx;
        let mut legacy_kv = legacy_kv;
        if !responded {
            let stdout = stdio.stdout.contents();
            if run_res.is_ok() && !stdout.is_empty() {
                if let Ok(out) = serde_json::from_slice::<WasmOutput>(&stdout) {
                    legacy_kv = out.kv.clone();
                    if let Some(tx) = final_head_tx.take() {
                        let _ = tx.send(http_stream::StreamHead {
                            status: out.status,
                            headers: out
                                .headers
                                .iter()
                                .map(|(k, v)| (k.clone(), v.clone()))
                                .collect(),
                            legacy_body: out.body().ok(),
                            legacy_kv: legacy_kv.clone(),
                        });
                    }
                    return (None, legacy_kv, true, String::new());
                }
                if let Some(tx) = final_head_tx.take() {
                    let _ = tx.send(http_stream::StreamHead {
                        status: 200,
                        headers: vec![(
                            "content-type".to_string(),
                            "application/octet-stream".to_string(),
                        )],
                        legacy_body: Some(stdout.to_vec()),
                        legacy_kv: HashMap::new(),
                    });
                }
                return (None, legacy_kv, true, String::new());
            }
            if let Some(tx) = final_head_tx.take() {
                let msg = run_res
                    .err()
                    .unwrap_or_else(|| "worker produced no output".to_string());
                return (Some(tx), legacy_kv, false, msg);
            }
            return (None, legacy_kv, false, String::new());
        }

        (None, legacy_kv, run_res.is_ok(), String::new())
    }
}
