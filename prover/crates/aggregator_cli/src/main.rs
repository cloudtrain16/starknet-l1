//! `pq-aggregator`: runs the StarknetPQ aggregator. See `pq-aggregator --help`.

use std::process::ExitCode;

use aggregator_cli::{Command, USAGE, parse_args, run_demo};

fn main() -> ExitCode {
    match parse_args(std::env::args_os().skip(1)) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Command::Demo(config)) => match run_demo(&config, &mut std::io::stdout().lock()) {
            Ok(_summary) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("demo failed: {error}");
                ExitCode::FAILURE
            }
        },
        Err(error) => {
            eprintln!("{error}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
