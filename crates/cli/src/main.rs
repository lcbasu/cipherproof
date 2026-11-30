//! `cipherproof` command-line tool.

mod btc;
mod keys;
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
  btc <address>...        Is this Bitcoin address's public key exposed?
                          Offline by default: decides Taproot, flags the rest.
                          --online         look up history (needs curl)
                          --esplora <url>  your own Esplora API (implies --online)
                          Never asks for, or accepts, a key or seed phrase.
  keys [file...]          Are my SSH and OpenPGP public keys still safe?
                          No files: ~/.ssh/*.pub, ~/.ssh/authorized_keys and
                          your own gpg keys (--no-gpg to skip, --gpg-all for
                          every key in the keyring). --tsv for scripts.
                          Reads public keys only; private keys are refused.
  help                    Show this message
  version                 Print the version

Exit status: 0 all ready, 1 something needs action, 2 usage error,
3 a check could not complete.

More commands land as they ship: scan.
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
        Some("btc") => run_btc(&mut out, args.collect()),
        Some("keys") => run_keys(&mut out, args.collect()),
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

fn run_btc(out: &mut impl Write, args: Vec<OsString>) -> io::Result<u8> {
    let mut timeout = Duration::from_secs(15);
    let mut esplora: Option<String> = None;
    let mut addresses = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let Some(arg) = arg.to_str() else {
            return Err(usage_error("arguments must be valid UTF-8"));
        };
        match arg {
            "--online" => {
                esplora.get_or_insert_with(|| btc::DEFAULT_ESPLORA.to_owned());
            }
            "--esplora" => {
                let url = args
                    .next()
                    .and_then(|v| v.into_string().ok())
                    .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
                    .ok_or_else(|| usage_error("--esplora takes an http(s) URL"))?;
                esplora = Some(url);
            }
            "--timeout" => {
                let secs = args
                    .next()
                    .and_then(|v| v.to_str().and_then(|s| s.parse::<u64>().ok()))
                    .filter(|s| (1..=120).contains(s))
                    .ok_or_else(|| usage_error("--timeout takes 1 to 120 seconds"))?;
                timeout = Duration::from_secs(secs);
            }
            a if a.starts_with('-') => return Err(usage_error(&format!("unknown option '{a}'"))),
            a => addresses.push(a.to_owned()),
        }
    }
    if addresses.is_empty() {
        return Err(usage_error("btc needs at least one address"));
    }
    if let Some(url) = &esplora {
        // Looking an address up tells that server you care about it.
        let _ = writeln!(
            io::stderr(),
            "cipherproof: asking {url} about {} address(es); that server can see which.",
            addresses.len()
        );
    }

    let mut code = 0;
    for address in &addresses {
        match btc::check(address, esplora.as_deref(), timeout) {
            Ok(report) => {
                btc::print(out, &report)?;
                // "unknown" (e.g. offline P2PKH) also needs a look, so it fails
                // a CI gate just like a vulnerable address.
                let v = report.assessment.verdict;
                if code == 0 && (v.needs_action() || v == cipherproof_core::Verdict::Unknown) {
                    code = EXIT_NEEDS_ACTION;
                }
            }
            Err(e) => {
                writeln!(out, "{address:<62} {:<19} {e}", "error")?;
                code = EXIT_INCOMPLETE;
            }
        }
    }
    Ok(code)
}

fn run_keys(out: &mut impl Write, args: Vec<OsString>) -> io::Result<u8> {
    let mut use_gpg = None;
    let mut gpg_all = false;
    let mut tsv = false;
    let mut files = Vec::new();
    for arg in args {
        match arg.to_str() {
            Some("--no-gpg") => use_gpg = Some(false),
            Some("--gpg") => use_gpg = Some(true),
            Some("--tsv") => tsv = true,
            Some("--gpg-all") => {
                use_gpg = Some(true);
                gpg_all = true;
            }
            Some(a) if a.starts_with('-') => {
                return Err(usage_error(&format!("unknown option '{a}'")));
            }
            _ => files.push(std::path::PathBuf::from(arg)),
        }
    }
    // With no files, check the usual places; with files, only those (plus
    // the keyring if --gpg is given).
    let defaults = files.is_empty();
    if defaults {
        files = keys::default_ssh_files();
    }
    let mut scan = keys::Scan::default();
    for f in &files {
        keys::scan_file(f, &mut scan);
    }
    if use_gpg.unwrap_or(defaults) {
        keys::scan_gpg(&mut scan, gpg_all);
    }
    if scan.keys.is_empty() && scan.problems.is_empty() {
        // Scripts reading --tsv get no lines, not a sentence.
        if !tsv {
            writeln!(out, "no public keys found")?;
        }
        return Ok(0);
    }
    let act = if tsv {
        keys::print_tsv(out, &scan)?
    } else {
        keys::print(out, &scan)?
    };
    Ok(if !scan.problems.is_empty() {
        EXIT_INCOMPLETE
    } else if act {
        EXIT_NEEDS_ACTION
    } else {
        0
    })
}
