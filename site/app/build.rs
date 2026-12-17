// `include_dir!` does not track content changes on stable Rust.
fn main() {
    for path in ["content", "site.toml"] {
        println!("cargo:rerun-if-changed={path}");
    }
}
