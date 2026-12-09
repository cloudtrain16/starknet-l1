//! `spq-prover`: a prover of a Starknet L1 development network, or one of its proving workers.
//! See `spq-prover --help`.

use std::process::ExitCode;

use prover_node::cli::{ProverCommand, USAGE, parse_args};
use prover_node::prover_process;
use prover_node::worker_process::run_worker;
use tracing::Level;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

fn main() -> ExitCode {
    match parse_args(std::env::args_os().skip(1)) {
        Ok(ProverCommand::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(ProverCommand::Prove(config)) => on_runtime(|runtime| {
            match runtime.block_on(prover_process::run(&config, &mut std::io::stdout())) {
                Ok(_) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("prover failed: {error}");
                    ExitCode::FAILURE
                }
            }
        }),
        Ok(ProverCommand::Work(config)) => on_runtime(|runtime| {
            // A worker runs until it is stopped; it returns only on a fault.
            let error = runtime.block_on(run_worker(&config));
            eprintln!("proving worker failed: {error}");
            ExitCode::FAILURE
        }),
        Err(error) => {
            eprintln!("{error}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Runs `process` on a new runtime, with its logs on stderr at info level, but stwo's own
/// lines below warn: it reports the progress of every proof it makes, some 550 lines for a
/// range, which would bury the process's own.
fn on_runtime(process: impl FnOnce(&tokio::runtime::Runtime) -> ExitCode) -> ExitCode {
    tracing_subscriber::fmt()
        .with_max_level(Level::INFO)
        .with_writer(std::io::stderr)
        .finish()
        .with(
            Targets::new()
                .with_default(Level::INFO)
                .with_target("stwo", Level::WARN),
        )
        .init();
    match tokio::runtime::Runtime::new() {
        Ok(runtime) => process(&runtime),
        Err(error) => {
            eprintln!("runtime failed to start: {error}");
            ExitCode::FAILURE
        }
    }
}
