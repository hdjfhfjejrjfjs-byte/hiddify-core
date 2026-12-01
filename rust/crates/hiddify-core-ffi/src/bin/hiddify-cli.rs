//! Pure-Rust `HiddifyCli` standalone binary entrypoint.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(err) = hiddify_core_runtime::parse_cli(&args) {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
