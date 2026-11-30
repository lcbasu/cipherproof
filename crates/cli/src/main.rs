//! `cipherproof` command-line tool.

use std::io::{self, Write};
use std::process::ExitCode;

const USAGE: &str = "\
cipherproof: check whether your code, sites, keys and coins are ready for a cryptographic break

Usage:
  cipherproof <command> [args]

Commands:
  help       Show this message
  version    Print the version

More commands land as they ship: site, btc, keys, scan.
";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    let out = io::stdout();
    let mut out = out.lock();

    // A missing command shows help; a non-UTF-8 one is unknown, not help.
    let command = command.as_deref().map(|c| c.to_str().unwrap_or("\u{fffd}"));
    let result = match command {
        None | Some("help" | "-h" | "--help") => out.write_all(USAGE.as_bytes()),
        Some("version" | "-V" | "--version") => {
            writeln!(out, "cipherproof {}", env!("CARGO_PKG_VERSION"))
        }
        Some(other) => {
            let _ = writeln!(
                io::stderr(),
                "cipherproof: unknown command '{other}'\n\n{USAGE}"
            );
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        // A closed pipe (e.g. `cipherproof help | head -1`) is not an error.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
