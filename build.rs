fn main() {
    // UniFFI 0.28+ generates metadata automatically from macros
    // No manual scaffolding needed - the setup_scaffolding! macro handles it
    println!("cargo:rerun-if-changed=src/");
    println!("cargo:rustc-check-cfg=cfg(catbird_mls_xctest_fixture, catbird_mls_release_profile)");
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        println!("cargo:rustc-cfg=catbird_mls_release_profile");
    }
}
