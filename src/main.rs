use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use php2shell::{meets_threshold, render_markdown, scan_path, Severity};
use std::{
    fs,
    path::PathBuf,
    process::{Command, ExitCode},
};

#[derive(Parser)]
#[command(
    name = "php2shell",
    version,
    about = "Defensive PHP source analyzer and isolated behavior simulator"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Scan {
        path: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long, value_enum)]
        fail_on: Option<Severity>,
    },
    Lab {
        #[command(subcommand)]
        action: LabAction,
    },
}

#[derive(Subcommand)]
enum LabAction {
    Up,
    Down,
    Status,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Commands::Scan {
            path,
            output,
            fail_on,
        } => {
            let report = scan_path(&path)?;
            let markdown = render_markdown(&report);
            println!("{markdown}");

            if let Some(output_path) = output {
                let data = if output_path
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
                {
                    serde_json::to_string_pretty(&report)
                        .context("failed to serialize JSON report")?
                } else {
                    markdown
                };
                fs::write(&output_path, data)
                    .with_context(|| format!("cannot write report {}", output_path.display()))?;
                eprintln!("Report written: {}", output_path.display());
            }

            let threshold_met =
                fail_on.is_some_and(|threshold| meets_threshold(&report, threshold));
            Ok(if threshold_met {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            })
        }
        Commands::Lab { action } => {
            let compose_file = PathBuf::from("lab/docker-compose.yml");
            let compose_action = match action {
                LabAction::Up => ["up", "--build", "-d"],
                LabAction::Down => ["down", "--remove-orphans", ""],
                LabAction::Status => ["ps", "", ""],
            };
            let mut command = Command::new("docker");
            command
                .arg("compose")
                .arg("-f")
                .arg(&compose_file)
                .args(compose_action.into_iter().filter(|arg| !arg.is_empty()));
            let status = command
                .status()
                .context("unable to execute Docker; install Docker Engine with Compose")?;
            if status.success() {
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!("Docker Compose exited with {status}");
                Ok(ExitCode::FAILURE)
            }
        }
    }
}
