#![forbid(unsafe_code)]

fn main() {
    let code = gram_cli_v1::run_from(std::env::args_os().skip(1));
    std::process::exit(code);
}
