fn main() -> std::io::Result<()> {
    const ICON: &str = "assets/xget-proxy.ico";
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={ICON}");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut resources = winresource::WindowsResource::new();
        resources.set_icon(ICON);
        for binary in ["xget-proxy", "xget-proxy-gui"] {
            resources.compile_for(binary)?;
        }
    }
    Ok(())
}
