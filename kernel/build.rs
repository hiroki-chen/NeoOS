// Build PID 1 with the same compiler and preinstalled core as the kernel.
// Keeping it in OUT_DIR avoids a nested Cargo invocation and a disk upgrade.
fn build_init() {
    println!("cargo:rerun-if-changed=../init");
    let file = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("init");
    let status = std::process::Command::new(std::env::var_os("RUSTC").unwrap())
        .args([
            "--edition=2021",
            "--crate-name=init",
            "--target=x86_64-unknown-none",
            "-Cpanic=abort",
            "-Copt-level=s",
            "-Crelocation-model=static",
            "-Cstrip=symbols",
            "../init/main.rs",
            "-o",
        ])
        .arg(file)
        .status()
        .expect("could not run rustc for init");
    assert!(status.success(), "failed to build init");

    // The trusted login helper is static. Never load its code or a dynamic
    // interpreter from a guest-writable filesystem.
    println!("cargo:rerun-if-env-changed=MUSL_CC");
    let cc = std::env::var_os("MUSL_CC").unwrap_or_else(|| {
        if cfg!(target_os = "macos") {
            "x86_64-linux-musl-gcc"
        } else {
            "musl-gcc"
        }
        .into()
    });
    for program in ["auth", "launcher"] {
        let path = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join(program);
        let status = std::process::Command::new(&cc)
            .args([
                "-static",
                "-m64",
                "-Os",
                "-s",
                "-fstack-protector-strong",
                "-Wall",
                "-Wextra",
            ])
            .arg(format!("../init/{program}.c"))
            .arg("-o")
            .arg(path)
            .status()
            .expect("building the authentication helper requires MUSL_CC");
        assert!(status.success(), "failed to build {program}");
    }
}

fn main() {
    build_init();
    println!("cargo:rerun-if-env-changed=OS_LOG_LEVEL");
    println!("cargo:rerun-if-env-changed=RUST_BACKTRACE");
    println!("cargo:rerun-if-changed=build.rs");

    if cfg!(target_arch = "x86_64") {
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
