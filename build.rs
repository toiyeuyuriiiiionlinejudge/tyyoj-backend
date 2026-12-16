//! Build script triggering Cargo rebuilds when SQLx migrations change.

fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
