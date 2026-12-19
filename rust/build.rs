use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=RdpManager.ico");
    println!("cargo:rerun-if-changed=app.manifest");

    let mut res = winres::WindowsResource::new();
    res.set_icon("RdpManager.ico");
    res.set_manifest_file("app.manifest");
    match res.compile() {
        Ok(_) => {}
        Err(e) => {
            println!("cargo:warning=winres 资源嵌入跳过: {e}");
        }
    }
}
