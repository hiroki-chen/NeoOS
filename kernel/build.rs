fn main() {
    println!("cargo:rerun-if-env-changed=OS_LOG_LEVEL");
    println!("cargo:rerun-if-env-changed=RUST_BACKTRACE");
    println!("cargo:rerun-if-changed=build.rs");

    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    if arch == "aarch64" {
        let virt = std::env::var_os("CARGO_FEATURE_QEMU_VIRT").is_some();
        let apple = std::env::var_os("CARGO_FEATURE_APPLE").is_some();
        assert!(
            virt != apple,
            "select one AArch64 board: qemu-virt or apple"
        );
        let script = "src/arch/aarch64/linker.ld";
        println!("cargo:rerun-if-changed={script}");
        println!(
            "cargo:rustc-link-arg-bin=kernel=-T{}/{script}",
            env!("CARGO_MANIFEST_DIR")
        );
        println!("cargo:rustc-link-arg-bin=kernel=-pie");
        println!("cargo:rustc-link-arg-bin=kernel=--no-dynamic-linker");
        return;
    }
    if arch == "x86_64" {
        // Compile trampoline for APs.
        println!("cargo:rerun-if-changed=src/arch/x86_64/boot/ap_trampoline.S");

        let ret = std::process::Command::new("nasm")
            .arg("-f")
            .arg("bin")
            .arg("-o")
            .arg(format!("{}/ap_trampoline", env!("CARGO_MANIFEST_DIR")))
            .arg("src/arch/x86_64/boot/ap_trampoline.S")
            .status()
            .expect("build.rs: fatal error when building nasm!");

        if !ret.success() {
            panic!("build.rs: nasm returned {}", ret.code().unwrap());
        }
    }

    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=Cargo.toml");
    if std::env::var("TARGET").as_deref() == Ok("x86_64-unknown-none") {
        let dir = env!("CARGO_MANIFEST_DIR");
        println!("cargo:rustc-link-arg-bin=kernel=-T{dir}/linker.ld");
        println!("cargo:rustc-link-arg-bin=kernel=-export-dynamic");
    }

    let metadata = rustc_version::version_meta().unwrap();
    let output_path = format!("{}/{}", env!("CARGO_MANIFEST_DIR"), "meta");
    let output_data = format!(
        "Rust Compiler version: {}\nLLVM version: {}",
        metadata.short_version_string,
        metadata.llvm_version.unwrap()
    );

    std::fs::write(output_path, output_data).unwrap();
}
