//! `spq-devnet`: one block producer of a Starknet L1 development network. See `spq-devnet --help`.

use std::process::ExitCode;

use starknet_pq_devnet::cli::{Command, USAGE, parse_args};
use starknet_pq_devnet::devnet_producer::run;
use tracing::Level;

fn main() -> ExitCode {
    match parse_args(std::env::args_os().skip(1)) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Command::Run(config)) => {
            // Status lines take stdout; logs go to stderr so that neither waits on the other.
            tracing_subscriber::fmt()
                .with_max_level(if config.verbose {
                    Level::DEBUG
                } else {
                    Level::INFO
                })
                .with_writer(std::io::stderr)
                .init();
            let runtime = match tokio::runtime::Runtime::new() {
                Ok(runtime) => runtime,
                Err(error) => {
                    eprintln!("runtime failed to start: {error}");
                    return ExitCode::FAILURE;
                }
            };
            match runtime.block_on(run(&config, &mut std::io::stdout())) {
                Ok(_status) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("producer failed: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(error) => {
            eprintln!("{error}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
