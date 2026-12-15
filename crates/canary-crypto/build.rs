fn main() {
    println!("cargo:rerun-if-changed=vendor");
    // One copy. Both Falcon variants call these symbols; compiling the file
    // into each library would duplicate them at link time.
    let mut shake = cc::Build::new();
    shake.include("vendor");
    shake.file("vendor/fips202.c");
    shake.warnings(false);
    shake.extra_warnings(false);
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if env != "msvc" {
        shake.flag("-O2");
        shake.flag("-std=c99");
    }
    shake.compile("pqclean_fips202");
    build("falcon512_clean", "vendor/falcon-512");
    build("falcon1024_clean", "vendor/falcon-1024");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if os != "windows" {
        println!("cargo:rustc-link-lib=m");
    }
}

fn build(name: &str, dir: &str) {
    let mut b = cc::Build::new();
    b.include(dir);
    b.include("vendor");
    b.warnings(false);
    b.extra_warnings(false);
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if env != "msvc" {
        b.flag("-O2");
        b.flag("-std=c99");
    }
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("c") {
            b.file(path);
        }
    }
    b.compile(name);
}
