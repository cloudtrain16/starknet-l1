//! `spq-prover`: a proving worker of a StarknetPQ development network. See `spq-prover --help`.

use std::process::ExitCode;

use prover_node::cli::{ProverCommand, USAGE, parse_args};
use prover_node::worker_process::run_worker;
use tracing::Level;

fn main() -> ExitCode {
    match parse_args(std::env::args_os().skip(1)) {
        Ok(ProverCommand::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(ProverCommand::Work(config)) => {
            tracing_subscriber::fmt()
                .with_max_level(Level::INFO)
                .with_writer(std::io::stderr)
                .init();
            let runtime = match tokio::runtime::Runtime::new() {
                Ok(runtime) => runtime,
                Err(error) => {
                    eprintln!("runtime failed to start: {error}");
                    return ExitCode::FAILURE;
                }
            };
            // A worker runs until it is stopped; it returns only on a fault.
            let error = runtime.block_on(run_worker(&config));
            eprintln!("proving worker failed: {error}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("{error}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
