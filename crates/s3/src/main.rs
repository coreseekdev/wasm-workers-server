use wasm_workers_rs::stream_worker;
use wws_s3::S3Server;

#[stream_worker]
fn handle(req: wasm_workers_rs::web::Request) -> wasm_workers_rs::web::Response {
    let server = S3Server::from_env();
    server.handle(req)
}
