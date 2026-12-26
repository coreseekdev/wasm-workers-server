use std::process::Command;

// Build the client admin panel.
fn main() {
    if !std::path::Path::new("client/node_modules").exists() {
        match Command::new("npm")
            .current_dir("client")
            .arg("install")
            .status()
        {
            Ok(s) if s.success() => {}
            _ => eprintln!("Failed to install admin panel npm dependencies"),
        }
    }

    match Command::new("npm")
        .current_dir("client")
        .args(["run", "build"])
        .status()
    {
        Ok(s) if s.success() => {}
        Ok(s) => panic!("admin panel npm build failed with status {s}"),
        Err(e) => eprintln!("Failed to run npm build: {e}"),
    }

    println!("cargo:rerun-if-changed=client/src");
    println!("cargo:rerun-if-changed=client/public");
    println!("cargo:rerun-if-changed=client/index.html");
    println!("cargo:rerun-if-changed=client/vite.config.js");
}
