use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wws_runtimes::CtxBuilder;

// MemoryOutputPipe requires a capacity limit, which also caps the maximum
// output size a worker can produce.

/// A library to configure the stdio of the WASI context.
/// Note that currently, wws relies on stdin and stdout
/// to send and read data from the worker.
pub struct Stdio {
    /// Input bytes sent to the worker over stdin.
    pub stdin: Vec<u8>,
    /// Output buffer shared by the WASI context and the host.
    pub stdout: MemoryOutputPipe,
}

impl Stdio {
    /// Initialize the stdio. The stdin will contain the input data.
    pub fn new(input: &str, max_output_bytes: usize) -> Self {
        Self {
            stdin: Vec::from(input),
            stdout: MemoryOutputPipe::new(max_output_bytes.max(1024)),
        }
    }

    pub fn configure_wasi_ctx(&self, mut builder: CtxBuilder) -> CtxBuilder {
        match builder {
            CtxBuilder::Preview1(ref mut wasi_builder)
            | CtxBuilder::Preview2(ref mut wasi_builder) => {
                wasi_builder
                    .stdin(MemoryInputPipe::new(self.stdin.clone()))
                    .stdout(self.stdout.clone())
                    .inherit_stderr();
            }
        }
        builder
    }
}
