// Copyright 2022-2023 VMware, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::errors::Result;
use crate::features::http_requests::HttpRequestsConfig;
use crate::features::wasi_nn::WasiNnConfig;
use crate::features::{data::ConfigData, folders::Folder};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use toml::from_str;
use wws_data_kv::KVConfigData;

/// List all available features for a worker
#[derive(Deserialize, Clone, Default)]
#[serde(default)]
pub struct Features {
    /// Allow to perform http requests from a worker
    pub http_requests: HttpRequestsConfig,
    /// Enables WASI-NN bindings for Machine Learning inference
    pub wasi_nn: WasiNnConfig,
    /// Named database connection targets available through `wws_db`.
    #[serde(default)]
    pub connections: HashMap<String, ConnectionConfig>,
}

#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionKind {
    Postgres,
    Redis,
}

impl Default for ConnectionKind {
    fn default() -> Self {
        Self::Postgres
    }
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(default)]
pub struct ConnectionConfig {
    pub kind: ConnectionKind,
    pub host: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    pub tls: bool,
    pub tls_insecure: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<String>,
    pub pool_size: usize,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            kind: ConnectionKind::Postgres,
            host: String::new(),
            port: 5432,
            database: None,
            username: None,
            password: None,
            tls: false,
            tls_insecure: false,
            tls_server_name: None,
            pool_size: 8,
        }
    }
}

/// Workers configuration. These files are optional when no configuration change is required.
#[derive(Deserialize, Clone, Default)]
pub struct Config {
    /// Worker name. For logging purposes
    pub name: Option<String>,
    /// Mandatory version of the file
    pub version: String,
    /// List of features. By default, all will be inactive
    #[serde(default)]
    pub features: Features,
    /// Optional data configuration
    pub data: Option<ConfigData>,
    /// Optional folders
    pub folders: Option<Vec<Folder>>,
    /// Optional environment configuration. Values referencing `$ENV_NAME` are
    /// resolved per execution so they are scoped to each WASI instance.
    #[serde(default)]
    pub vars: HashMap<String, String>,
    /// Optional execution resource limits.
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Optional sandboxed `/data` directory configuration.
    #[serde(default)]
    pub storage: StorageConfig,
}

#[derive(Deserialize, Clone, Default)]
#[serde(default)]
pub struct StorageConfig {
    /// Subdirectory name under `<project_root>/.wws/data/` for the persistent `/data`
    /// preopen. Defaults to the worker `name` (or wasm file stem when unnamed).
    pub data_dir: Option<String>,
}

#[derive(Deserialize, Clone)]
#[serde(default)]
pub struct LimitsConfig {
    pub request_timeout_ms: u64,
    pub max_memory_bytes: usize,
    pub max_output_bytes: usize,
    pub max_fuel: u64,
    pub max_request_bytes: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            request_timeout_ms: 10_000,
            max_memory_bytes: 256 * 1024 * 1024,
            max_output_bytes: 8 * 1024 * 1024,
            max_fuel: 50_000_000_000,
            max_request_bytes: 1024 * 1024 * 1024,
        }
    }
}

impl Config {
    /// Try to read the configuration from a TOML file. The path contains the local path
    /// to the worker configuration. The file should use the same name as the worker,
    /// with the .toml extension
    ///
    /// # Examples
    ///
    /// ```toml
    /// name = "todos"
    /// version = "1"
    ///
    /// [data]
    ///
    /// [data.kv]
    /// namespace = "todos"
    /// ```
    pub fn try_from_file(path: PathBuf) -> Result<Self> {
        Ok(from_str(&fs::read_to_string(path).map_err(|_| {
            crate::errors::WorkerError::CannotLoadConfig
        })?)?)
    }

    /// Returns a data Key/Value configuration if available
    pub fn data_kv_config(&self) -> Option<&KVConfigData> {
        self.data.as_ref()?.kv.as_ref()
    }

    /// Returns the data Key/Value namespace if available
    pub fn data_kv_namespace(&self) -> Option<String> {
        Some(self.data_kv_config()?.namespace.clone())
    }
}
