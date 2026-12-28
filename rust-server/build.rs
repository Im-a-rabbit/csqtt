fn main() {
    println!("cargo::rerun-if-env-changed=CARGO_CFG_TARGET_OS");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "linux" {
        println!("cargo::error=CSQTT-Server is Linux-only (target: {target_os}).");
        std::process::exit(0)
    }
}
