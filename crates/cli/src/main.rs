//! `cipherproof` command-line tool.

mod site;

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "\
cipherproof: check whether your code, sites, keys and coins are ready for a cryptographic break

Usage:
  cipherproof <command> [args]

Commands:
  site <host[:port]>...   Does the server negotiate post-quantum key exchange?
                          Options: --timeout <seconds> (default 5)
  help                    Show this message
  version                 Print the version

Exit status: 0 all ready, 1 something needs action, 2 usage error,
3 a check could not complete.

More commands land as they ship: btc, keys, scan.
";

const EXIT_NEEDS_ACTION: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_INCOMPLETE: u8 = 3;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    // A missing command shows help; a non-UTF-8 one is unknown, not help.
    let command = command.as_deref().map(|c| c.to_str().unwrap_or("\u{fffd}"));
    let out = io::stdout();
    let mut out = out.lock();

    let result = match command {
        None | Some("help" | "-h" | "--help") => out.write_all(USAGE.as_bytes()).map(|()| 0),
        Some("version" | "-V" | "--version") => {
            writeln!(out, "cipherproof {}", env!("CARGO_PKG_VERSION")).map(|()| 0)
        }
        Some("site") => run_site(&mut out, args.collect()),
        Some(other) => Err(usage_error(&format!("unknown command '{other}'"))),
    };

    match result {
        Ok(code) => ExitCode::from(code),
        // A closed pipe (e.g. `cipherproof help | head -1`) is not an error.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => ExitCode::from(EXIT_USAGE),
        Err(_) => ExitCode::FAILURE,
    }
}

fn usage_error(msg: &str) -> io::Error {
    let _ = writeln!(io::stderr(), "cipherproof: {msg}\n\n{USAGE}");
    io::Error::from(io::ErrorKind::InvalidInput)
}

fn run_site(out: &mut impl Write, args: Vec<OsString>) -> io::Result<u8> {
    let mut timeout = Duration::from_secs(5);
    let mut targets = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let Some(arg) = arg.to_str() else {
            return Err(usage_error("arguments must be valid UTF-8"));
        };
        if arg == "--timeout" {
            let secs = args
                .next()
                .and_then(|v| v.to_str().and_then(|s| s.parse::<u64>().ok()))
                .filter(|s| (1..=120).contains(s))
                .ok_or_else(|| usage_error("--timeout takes 1 to 120 seconds"))?;
            timeout = Duration::from_secs(secs);
        } else if arg.starts_with('-') {
            return Err(usage_error(&format!("unknown option '{arg}'")));
        } else {
            targets.push(arg.to_owned());
        }
    }
    if targets.is_empty() {
        return Err(usage_error("site needs at least one host"));
    }

    let mut code = 0;
    for target in &targets {
        match site::check(target, timeout) {
            Ok(report) => {
                site::print(out, &report)?;
                if report.verdict().needs_action() && code == 0 {
                    code = EXIT_NEEDS_ACTION;
                }
            }
            Err(e) => {
                writeln!(out, "{target:<32} {:<19} {e}", "error")?;
                code = EXIT_INCOMPLETE;
            }
        }
    }
    Ok(code)
}
