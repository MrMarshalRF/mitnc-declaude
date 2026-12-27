use mitnc_net::sync::{synchronize, Source};
use std::{path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("mitnc-sync: {message}");
            ExitCode::from(1)
        }
    }
}
fn run() -> Result<(), String> {
    let mut output = None;
    let mut date = None;
    let mut sources = Vec::new();
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                println!("mitnc-sync --output PATH --snapshot-date YYYY-MM-DD [--source outbound|bots|sail]...\nDefault sources: outbound and bots. Explicit HTTPS operation; every selected feed must succeed. SAIL is optional and may be unavailable or have an unsupported format.");
                return Ok(());
            }
            Some("--output") if output.is_none() => {
                output = Some(PathBuf::from(args.next().ok_or("missing output path")?))
            }
            Some("--snapshot-date") if date.is_none() => {
                date = Some(
                    args.next()
                        .ok_or("missing snapshot date")?
                        .into_string()
                        .map_err(|_| "invalid snapshot date")?,
                )
            }
            Some("--source") => {
                let value = args.next().ok_or("missing source name")?;
                sources.push(match value.to_str() {
                    Some("outbound") => Source::Outbound,
                    Some("bots") => Source::Bots,
                    Some("sail") => Source::Sail,
                    _ => return Err("unsupported source name".into()),
                });
            }
            _ => return Err("unknown or duplicate option; use --help".into()),
        }
    }
    let output = output.ok_or("--output is required")?;
    let date = date
        .ok_or("--snapshot-date is required (feed retrieval date, not proof of source currency)")?;
    if sources.is_empty() {
        sources = vec![Source::Outbound, Source::Bots];
    }
    let cache = synchronize(&output, &date, &sources)?;
    println!(
        "Updated CIDR cache: {} prefixes from {} sources",
        cache.cidrs.len(),
        cache.sources.len()
    );
    Ok(())
}
