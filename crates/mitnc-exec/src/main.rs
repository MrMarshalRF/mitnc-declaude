use mitnc::{Config, Guard, PolicyMode};
use std::{ffi::OsString, process::Command};

fn usage() {
    eprintln!("Usage: mitnc-exec [--config FILE] [--mode enforce|audit|strict] [--check] [--json] -- PROGRAM [ARG ...]");
}

fn run() -> Result<i32, (i32, &'static str)> {
    let mut args = std::env::args_os().skip(1);
    let mut config = Config::default();
    let mut config_file = None;
    let mut mode = None;
    let mut check = false;
    let mut json = false;
    let mut target: Vec<OsString> = Vec::new();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--") => {
                target.extend(args);
                break;
            }
            Some("--help" | "-h") => {
                usage();
                return Ok(0);
            }
            Some("--version") => {
                println!("mitnc-exec {}", env!("CARGO_PKG_VERSION"));
                return Ok(0);
            }
            Some("--check") => check = true,
            Some("--json") => json = true,
            Some("--config") => {
                if config_file.is_some() {
                    return Err((64, "duplicate config option"));
                }
                config_file = Some(args.next().ok_or((64, "missing config path"))?);
            }
            Some("--mode") => {
                if mode.is_some() {
                    return Err((64, "duplicate mode option"));
                }
                mode = Some(match args.next().as_deref().and_then(|s| s.to_str()) {
                    Some("enforce") => PolicyMode::Enforce,
                    Some("audit") => PolicyMode::Audit,
                    Some("strict") => PolicyMode::Strict,
                    _ => return Err((64, "invalid policy mode")),
                });
            }
            _ => return Err((64, "unknown option; target program must follow --")),
        }
    }
    if check && !target.is_empty() {
        return Err((64, "--check cannot launch a target"));
    }
    if !check && target.is_empty() {
        return Err((64, "target program required"));
    }
    if let Some(path) = config_file {
        let file = std::fs::File::open(path).map_err(|_| (64, "cannot open config"))?;
        use std::io::Read;
        let mut bytes = Vec::new();
        file.take(1_048_577)
            .read_to_end(&mut bytes)
            .map_err(|_| (64, "cannot read config"))?;
        if bytes.len() > 1_048_576 {
            return Err((64, "config exceeds size limit"));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| (64, "config must be UTF-8"))?;
        config = Config::from_toml(text).map_err(|_| (64, "invalid or unsupported config"))?;
    }
    if let Some(mode) = mode {
        config.mode = mode;
    }
    let decision = Guard::new(config).check_local();
    if json {
        // A launched target owns stdout. Keep wrapper diagnostics on stderr in that case.
        let text =
            serde_json::to_string(&decision).map_err(|_| (70, "cannot serialize decision"))?;
        if check {
            println!("{text}");
        } else {
            eprintln!("{text}");
        }
    }
    if !decision.allowed {
        if !json {
            eprintln!(
                "MITNC: execution refused (score={}, rules={})",
                decision.total_score,
                decision
                    .matched_rules
                    .iter()
                    .map(|r| r.id.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
        return Ok(77);
    }
    if check {
        return Ok(0);
    }
    let mut command = Command::new(&target[0]);
    command.args(&target[1..]);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let error = command.exec();
        Err((
            if error.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                126
            },
            "target execution failed",
        ))
    }
    #[cfg(not(unix))]
    {
        let status = command.status().map_err(|e| {
            (
                if e.kind() == std::io::ErrorKind::NotFound {
                    127
                } else {
                    126
                },
                "target execution failed",
            )
        })?;
        Ok(status.code().unwrap_or(1))
    }
}

fn main() {
    let code = match run() {
        Ok(code) => code,
        Err((code, message)) => {
            eprintln!("MITNC: {message}");
            code
        }
    };
    std::process::exit(code);
}
