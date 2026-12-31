mod apk_version;
mod config;
mod i18n;
mod makefile_parser;
mod makefile_updater;
mod upstream;
mod reporter;
mod snapshot;
mod interactive;
mod batch;
mod textwidth;

use anyhow::Result;
use colored::Colorize;

use crate::i18n::{Lang, BANNER_SUBTITLE};

#[tokio::main]
async fn main() -> Result<()> {
    println!(
        "{}",
        r#"
  __  __       _         __ _ _        ____ _               _
 |  \/  | __ _| | _____ / _(_) | ___  / ___| |__   ___  ___| | _____ _ __
 | |\/| |/ _` | |/ / _ \ |_| | |/ _ \| |   | '_ \ / _ \/ __| |/ / _ \ '__|
 | |  | | (_| |   <  __/  _| | |  __/| |___| | | |  __/ (__|   <  __/ |
 |_|  |_|\__,_|_|\_\___|_| |_|_|\___| \____|_| |_|\___|\___|_|\_\___|_|
"#
        .cyan()
        .bold()
    );

    // Show subtitle in both languages before config is loaded
    println!(
        "  {}  {}\n  {}  {}\n",
        BANNER_SUBTITLE.get(Lang::En).white(),
        format!("v{}", env!("CARGO_PKG_VERSION")).dimmed(),
        BANNER_SUBTITLE.get(Lang::Zh).white(),
        format!("v{}", env!("CARGO_PKG_VERSION")).dimmed(),
    );

    // Non-interactive batch mode: --apply / --batch
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--apply" || a == "--batch") {
        return run_batch(args).await;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return Ok(());
    }

    interactive::run().await
}

fn print_usage() {
    println!(
        "Usage:\n  makefile_checker                 interactive mode\n  makefile_checker --apply [OPTIONS]   batch mode: check and write updates without prompting\n\nBatch options:\n  --path <dir>     scan this directory instead of configured search paths (repeatable)\n  --pkg <name>     only process these packages, exact name or folder (repeatable, comma-separated)\n  --dry-run        print what would be written without modifying any Makefile\n"
    );
}

async fn run_batch(args: Vec<String>) -> Result<()> {
    let mut paths = Vec::new();
    let mut pkgs = Vec::new();
    let mut dry_run = false;
    let mut it = args.iter().skip_while(|a| *a != "--apply" && *a != "--batch").skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--path" | "-p" => {
                let Some(v) = it.next() else { anyhow::bail!("--path needs a value") };
                paths.push(v.clone());
            }
            "--pkg" => {
                let Some(v) = it.next() else { anyhow::bail!("--pkg needs a value") };
                pkgs.extend(v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
            }
            "--dry-run" => dry_run = true,
            other => anyhow::bail!("unknown batch option: {}", other),
        }
    }
    batch::run(batch::BatchOptions { paths, pkgs, dry_run }).await
}
