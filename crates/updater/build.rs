fn main() {
    println!("cargo:rerun-if-env-changed=WEIR_BUILD_CHANNEL");
    println!("cargo:rerun-if-env-changed=WEIR_BUILD_FEED_DEV");
    println!("cargo:rerun-if-env-changed=WEIR_BUILD_FEED_STABLE");
    println!("cargo:rerun-if-env-changed=WEIR_BUILD_FEED_NIGHTLY");
    println!("cargo:rerun-if-env-changed=WEIR_BUILD_PUBKEY");
}
