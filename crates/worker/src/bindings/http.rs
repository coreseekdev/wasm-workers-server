// Copyright 2023 VMware, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::features::http_requests::HttpRequestsConfig;
use crate::Host;
use actix_web::http::Uri;
use reqwest::Method;
use tokio::runtime::Builder;
use wasmtime::{Caller, Error, Linker, Memory, TypedFunc};

pub fn add_to_linker(linker: &mut Linker<Host>) -> wasmtime::Result<()> {
    linker.func_wrap_async(
        "http",
        "send-http-request",
        move |mut caller: Caller<'_, Host>,
              (
            body_kind,
            body_ptr,
            body_len,
            headers_ptr,
            headers_len,
            method,
            _params_ptr,
            _params_len,
            uri_ptr,
            uri_len,
            retptr,
        ): (i32, i32, i32, i32, i32, i32, i32, i32, i32, i32, i32)| {
            Box::new(async move {
                let memory = caller
                    .get_export("memory")
                    .and_then(|export| export.into_memory())
                    .ok_or_else(|| Error::msg("worker is missing memory export"))?;
                let realloc = caller
                    .get_export("canonical_abi_realloc")
                    .and_then(|export| export.into_func())
                    .ok_or_else(|| Error::msg("worker is missing canonical_abi_realloc export"))?
                    .typed::<(i32, i32, i32, i32), i32>(&caller)?;

                let body = match body_kind {
                    0 => None,
                    1 => Some(read_bytes(&memory, &caller, body_ptr, body_len)?),
                    _ => return Err(Error::msg("invalid option discriminant for HTTP body")),
                };
                let headers = read_string_pairs(&memory, &caller, headers_ptr, headers_len)?;
                let method = match method {
                    0 => HttpMethod::Get,
                    1 => HttpMethod::Post,
                    2 => HttpMethod::Put,
                    3 => HttpMethod::Patch,
                    4 => HttpMethod::Delete,
                    5 => HttpMethod::Options,
                    6 => HttpMethod::Head,
                    _ => return Err(Error::msg("invalid HTTP method discriminant")),
                };
                let uri = read_string(&memory, &caller, uri_ptr, uri_len)?;
                check_retptr(&memory, &caller, retptr)?;

                let request = HttpRequest {
                    body,
                    headers,
                    method,
                    uri,
                };
                let result = caller
                    .data_mut()
                    .http
                    .as_mut()
                    .ok_or_else(|| Error::msg("HTTP bindings are not initialized"))?
                    .send_http_request(request);

                match result {
                    Ok(response) => {
                        write_u8(&memory, &mut caller, retptr, 0)?;
                        match response.body {
                            Some(body) => {
                                write_u8(&memory, &mut caller, retptr + 4, 1)?;
                                let ptr =
                                    write_bytes(&mut caller, &memory, &realloc, &body).await?;
                                write_i32(&memory, &mut caller, retptr + 8, ptr)?;
                                write_i32(&memory, &mut caller, retptr + 12, body.len() as i32)?;
                            }
                            None => write_u8(&memory, &mut caller, retptr + 4, 0)?,
                        }

                        let headers_len = response.headers.len();
                        let headers_ptr = realloc
                            .call_async(&mut caller, (0, 0, 4, headers_len as i32 * 16))
                            .await?;
                        for (index, (key, value)) in response.headers.into_iter().enumerate() {
                            let entry_offset = headers_ptr + index as i32 * 16;
                            let key_ptr =
                                write_bytes(&mut caller, &memory, &realloc, key.as_bytes()).await?;
                            write_i32(&memory, &mut caller, entry_offset, key_ptr)?;
                            write_i32(&memory, &mut caller, entry_offset + 4, key.len() as i32)?;
                            let value_ptr =
                                write_bytes(&mut caller, &memory, &realloc, value.as_bytes())
                                    .await?;
                            write_i32(&memory, &mut caller, entry_offset + 8, value_ptr)?;
                            write_i32(&memory, &mut caller, entry_offset + 12, value.len() as i32)?;
                        }
                        write_i32(&memory, &mut caller, retptr + 16, headers_ptr)?;
                        write_i32(&memory, &mut caller, retptr + 20, headers_len as i32)?;
                        let status_offset = (retptr + 24) as usize;
                        memory
                            .write(&mut caller, status_offset, &response.status.to_le_bytes())
                            .map_err(|err| Error::msg(err.to_string()))?;
                    }
                    Err(error) => {
                        write_u8(&memory, &mut caller, retptr, 1)?;
                        write_u8(&memory, &mut caller, retptr + 4, error.error as u8)?;
                        let message_ptr =
                            write_bytes(&mut caller, &memory, &realloc, error.message.as_bytes())
                                .await?;
                        write_i32(&memory, &mut caller, retptr + 8, message_ptr)?;
                        write_i32(
                            &memory,
                            &mut caller,
                            retptr + 12,
                            error.message.len() as i32,
                        )?;
                    }
                }

                Ok(())
            })
        },
    )?;

    Ok(())
}

fn check_offset(offset: i32, size: usize, memory_size: usize) -> wasmtime::Result<usize> {
    let start = usize::try_from(offset).map_err(|_| Error::msg("negative memory offset"))?;
    let end = start
        .checked_add(size)
        .ok_or_else(|| Error::msg("memory offset overflow"))?;
    if end > memory_size {
        return Err(Error::msg("HTTP binding read out of bounds"));
    }
    Ok(start)
}

fn check_retptr(memory: &Memory, caller: &Caller<'_, Host>, retptr: i32) -> wasmtime::Result<()> {
    check_offset(retptr, 28, memory.data_size(caller))?;
    Ok(())
}

fn read_bytes(
    memory: &Memory,
    caller: &Caller<'_, Host>,
    ptr: i32,
    len: i32,
) -> wasmtime::Result<Vec<u8>> {
    let len = usize::try_from(len).map_err(|_| Error::msg("negative buffer length"))?;
    let start = check_offset(ptr, len, memory.data_size(caller))?;
    Ok(memory.data(caller)[start..start + len].to_vec())
}

fn read_string(
    memory: &Memory,
    caller: &Caller<'_, Host>,
    ptr: i32,
    len: i32,
) -> wasmtime::Result<String> {
    String::from_utf8(read_bytes(memory, caller, ptr, len)?)
        .map_err(|err| Error::msg(format!("invalid UTF-8 string in HTTP binding: {err}")))
}

fn read_i32(memory: &Memory, caller: &Caller<'_, Host>, offset: i32) -> wasmtime::Result<i32> {
    let bytes = read_bytes(memory, caller, offset, 4)?;
    Ok(i32::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_string_pairs(
    memory: &Memory,
    caller: &Caller<'_, Host>,
    base: i32,
    len: i32,
) -> wasmtime::Result<Vec<(String, String)>> {
    let count = usize::try_from(len).map_err(|_| Error::msg("negative list length"))?;
    let byte_len = count
        .checked_mul(16)
        .and_then(|size| i32::try_from(size).ok())
        .ok_or_else(|| Error::msg("list byte size overflow"))?;
    check_offset(base, byte_len as usize, memory.data_size(caller))?;

    let mut pairs = Vec::with_capacity(count);
    for index in 0..count {
        let entry = base + (index * 16) as i32;
        let key_ptr = read_i32(memory, caller, entry)?;
        let key_len = read_i32(memory, caller, entry + 4)?;
        let value_ptr = read_i32(memory, caller, entry + 8)?;
        let value_len = read_i32(memory, caller, entry + 12)?;
        pairs.push((
            read_string(memory, caller, key_ptr, key_len)?,
            read_string(memory, caller, value_ptr, value_len)?,
        ));
    }
    Ok(pairs)
}

fn write_u8(
    memory: &Memory,
    caller: &mut Caller<'_, Host>,
    offset: i32,
    value: u8,
) -> wasmtime::Result<()> {
    let offset = usize::try_from(offset).map_err(|_| Error::msg("negative memory offset"))?;
    memory
        .write(&mut *caller, offset, &[value])
        .map_err(|err| Error::msg(err.to_string()))
}

fn write_i32(
    memory: &Memory,
    caller: &mut Caller<'_, Host>,
    offset: i32,
    value: i32,
) -> wasmtime::Result<()> {
    let offset = usize::try_from(offset).map_err(|_| Error::msg("negative memory offset"))?;
    memory
        .write(&mut *caller, offset, &value.to_le_bytes())
        .map_err(|err| Error::msg(err.to_string()))
}

async fn write_bytes(
    caller: &mut Caller<'_, Host>,
    memory: &Memory,
    realloc: &TypedFunc<(i32, i32, i32, i32), i32>,
    bytes: &[u8],
) -> wasmtime::Result<i32> {
    let ptr = realloc
        .call_async(&mut *caller, (0, 0, 1, bytes.len() as i32))
        .await?;
    let offset = usize::try_from(ptr).map_err(|_| Error::msg("negative realloc pointer"))?;
    memory
        .write(caller, offset, bytes)
        .map_err(|err| Error::msg(err.to_string()))?;
    Ok(ptr)
}

#[repr(u8)]
#[derive(Clone, Copy)]
enum HttpError {
    InvalidRequest,
    InvalidRequestBody,
    InvalidResponseBody,
    NotAllowed,
    InternalError,
    Timeout,
    RedirectLoop,
}

#[derive(Clone, Copy)]
enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Options,
    Head,
}

struct HttpRequest {
    body: Option<Vec<u8>>,
    headers: Vec<(String, String)>,
    method: HttpMethod,
    uri: String,
}

struct HttpResponse {
    body: Option<Vec<u8>>,
    headers: Vec<(String, String)>,
    status: u16,
}

struct HttpRequestError {
    error: HttpError,
    message: String,
}

pub struct HttpBindings {
    pub http_config: HttpRequestsConfig,
}

impl From<HttpMethod> for Method {
    fn from(value: HttpMethod) -> Self {
        match value {
            HttpMethod::Get => Method::GET,
            HttpMethod::Post => Method::POST,
            HttpMethod::Put => Method::PUT,
            HttpMethod::Patch => Method::PATCH,
            HttpMethod::Delete => Method::DELETE,
            HttpMethod::Options => Method::OPTIONS,
            HttpMethod::Head => Method::HEAD,
        }
    }
}

impl From<reqwest::Error> for HttpError {
    fn from(value: reqwest::Error) -> Self {
        if value.is_timeout() {
            HttpError::Timeout
        } else if value.is_redirect() {
            HttpError::RedirectLoop
        } else if value.is_request() {
            HttpError::InvalidRequest
        } else if value.is_body() {
            HttpError::InvalidRequestBody
        } else if value.is_decode() {
            HttpError::InvalidResponseBody
        } else {
            HttpError::InternalError
        }
    }
}

impl HttpBindings {
    fn send_http_request(&mut self, req: HttpRequest) -> Result<HttpResponse, HttpRequestError> {
        let mut headers = Vec::new();
        let url = req.uri;
        let body = req.body.unwrap_or_default();
        let uri = url.parse::<Uri>().map_err(|e| HttpRequestError {
            error: HttpError::InvalidRequest,
            message: e.to_string(),
        })?;
        let method: Method = req.method.into();

        if uri.host().is_some()
            && !self
                .http_config
                .allowed_hosts
                .contains(&uri.host().unwrap().to_string())
        {
            return Err(HttpRequestError {
                error: HttpError::NotAllowed,
                message: format!(
                    "The host '{}' is not allowed for this worker. Please, update the worker configuration.",
                    uri.host().unwrap()
                ),
            });
        }

        if uri.scheme().is_some()
            && (!self.http_config.allow_http && uri.scheme_str().unwrap() == "http")
        {
            return Err(HttpRequestError {
                error: HttpError::NotAllowed,
                message:
                    "The URI must use HTTPS. You can allow http requests in the worker configuration"
                        .to_string(),
            });
        }

        if !self
            .http_config
            .allowed_methods
            .contains(&method.to_string())
        {
            return Err(HttpRequestError {
                error: HttpError::NotAllowed,
                message: format!(
                    "The method '{}' is not allowed for this worker. Please, update the configuration.",
                    method.as_str()
                ),
            });
        }

        for (key, value) in req.headers {
            headers.push((key, value));
        }

        let thread_result = std::thread::spawn(move || {
            Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let client = reqwest::Client::new();
                    let mut builder = client.request(method, url);

                    for (key, value) in headers {
                        builder = builder.header(key, value);
                    }

                    builder = builder.body(body);

                    match builder.send().await {
                        Ok(res) => {
                            let mut headers = Vec::new();
                            let status = res.status().as_u16();

                            for (name, value) in res.headers().iter() {
                                headers
                                    .push((name.to_string(), value.to_str().unwrap().to_string()));
                            }

                            let body = res.bytes().await;

                            Ok(HttpResponse {
                                headers,
                                status,
                                body: Some(body.unwrap().to_vec()),
                            })
                        }
                        Err(e) => {
                            let message = e.to_string();
                            Err(HttpRequestError {
                                error: e.into(),
                                message,
                            })
                        }
                    }
                })
        })
        .join();

        match thread_result {
            Ok(res) => res,
            Err(_) => Err(HttpRequestError {
                error: HttpError::InternalError,
                message: "There was an error processing the request on the host side.".to_string(),
            }),
        }
    }
}
