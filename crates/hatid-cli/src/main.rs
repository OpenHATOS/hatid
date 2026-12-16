use clap::Parser;

/// Command-line client for hatid.
#[derive(Parser)]
#[command(name = "hatid", version, about)]
struct Cli {}

fn main() {
    Cli::parse();
}
