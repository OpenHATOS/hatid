use clap::Parser;

/// Identity provider server for hatid.
#[derive(Parser)]
#[command(name = "hatid-server", version, about)]
struct Cli {}

fn main() {
    Cli::parse();
}
