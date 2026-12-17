fn main() {
    #[cfg(target_os = "macos")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=../../macos/Broker/client.m");
        println!("cargo:rerun-if-changed=../../macos/Broker/protocol.h");
        cc::Build::new()
            .file("../../macos/Broker/client.m")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .flag("-mmacosx-version-min=14.0")
            .compile("riegel_client");
    }
}
