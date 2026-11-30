//! `cipherproof keys`: are my SSH and OpenPGP public keys still safe?
//!
//! Reads public keys only. A file that starts like a private key is refused
//! after its first 64 bytes, before any key material is read.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use cipherproof_core::Verdict;
use cipherproof_core::keys::{
    Algorithm, Curve, KeyError, KeyInfo, PgpItem, PgpPackets, Role, assess_key, dearmor,
    parse_ssh_line,
};

/// Largest key file we'll read.
const MAX_FILE: u64 = 1 << 20;

/// One key found somewhere.
pub(crate) struct Found {
    pub(crate) source: String,
    pub(crate) key: KeyInfo,
    pub(crate) ssh: bool,
    /// For an OpenPGP primary key: its first user id, shown after the line.
    pub(crate) owner: Option<String>,
}

/// Where a check came from and what went wrong.
pub(crate) struct Problem {
    pub(crate) source: String,
    pub(crate) why: String,
}

/// Results for one run.
#[derive(Default)]
pub(crate) struct Scan {
    pub(crate) keys: Vec<Found>,
    pub(crate) problems: Vec<Problem>,
}

/// Does this look like a private key? Only the first bytes are needed.
fn looks_private(head: &[u8]) -> bool {
    head.windows(11).any(|w| w == b"PRIVATE KEY")
        // Binary OpenPGP secret-key packets: old format tag 5 or 7, new format.
        || matches!(head.first(), Some(0x94..=0x97 | 0x9c..=0x9f | 0xc5 | 0xc7))
}

fn read_public(path: &Path) -> Result<Vec<u8>, String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let mut head = [0u8; 64];
    let n = f.read(&mut head).map_err(|e| e.to_string())?;
    let head = head.get(..n).unwrap_or_default();
    if looks_private(head) {
        return Err("refused: this is a private key; cipherproof only reads public keys".into());
    }
    let mut data = head.to_vec();
    f.take(MAX_FILE)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() as u64 >= MAX_FILE {
        return Err("file too large to be a key file".into());
    }
    Ok(data)
}

/// Checks one file: OpenPGP (armored or binary) or OpenSSH lines.
pub(crate) fn scan_file(path: &Path, scan: &mut Scan) {
    let name = path.display().to_string();
    let data = match read_public(path) {
        Ok(d) => d,
        Err(why) => {
            scan.problems.push(Problem { source: name, why });
            return;
        }
    };
    if data.windows(15).any(|w| w == b"BEGIN PGP PUBLI") {
        scan_pgp_armored(&name, &data, scan);
    } else if data.first().is_some_and(|b| b & 0x80 != 0) {
        scan_pgp_binary(&name, &data, scan);
    } else {
        scan_ssh(&name, &data, scan);
    }
}

fn scan_ssh(name: &str, data: &[u8], scan: &mut Scan) {
    let text = String::from_utf8_lossy(data);
    let mut scratch = vec![0u8; 8192];
    for (i, line) in text.lines().enumerate() {
        let source = format!("{name}:{}", i + 1);
        match parse_ssh_line(line, &mut scratch) {
            Ok(Some(key)) => scan.keys.push(Found {
                source,
                key,
                ssh: true,
                owner: None,
            }),
            Ok(None) => {}
            Err(e) => scan.problems.push(Problem {
                source,
                why: key_error(e),
            }),
        }
    }
}

fn scan_pgp_armored(name: &str, data: &[u8], scan: &mut Scan) {
    let mut buf = vec![0u8; data.len()];
    match dearmor(data, &mut buf) {
        Ok(n) => scan_pgp_binary(name, buf.get(..n).unwrap_or_default(), scan),
        Err(e) => scan.problems.push(Problem {
            source: name.to_owned(),
            why: key_error(e),
        }),
    }
}

/// Walks OpenPGP packets: each key is labelled with its certificate's first
/// user id, and key flags from binding signatures refine its role.
fn scan_pgp_binary(name: &str, data: &[u8], scan: &mut Scan) {
    let mut uid = String::new();
    let mut cert_start = scan.keys.len();
    let mut index = 0;
    for item in PgpPackets::new(data) {
        match item {
            Ok(PgpItem::Key { info, primary }) => {
                if primary {
                    uid.clear();
                    cert_start = scan.keys.len();
                    index = 0;
                }
                index += 1;
                let source = if primary {
                    format!("{name} primary")
                } else {
                    format!("{name} subkey {index}")
                };
                scan.keys.push(Found {
                    source,
                    key: info,
                    ssh: false,
                    owner: None,
                });
            }
            Ok(PgpItem::UserId(id)) => {
                if uid.is_empty() {
                    uid = String::from_utf8_lossy(id).into_owned();
                    if let Some(primary) = scan.keys.get_mut(cert_start) {
                        primary.owner = Some(uid.clone());
                    }
                }
            }
            Ok(PgpItem::KeyFlags(f)) => {
                if let Some(last) = scan
                    .keys
                    .get_mut(cert_start..)
                    .and_then(<[Found]>::last_mut)
                {
                    if f & 0x0c != 0 {
                        last.key.role = Role::Encryption;
                    } else if f & 0x22 != 0 {
                        last.key.role = Role::Signing;
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                scan.problems.push(Problem {
                    source: name.to_owned(),
                    why: key_error(e),
                });
                return;
            }
        }
    }
}

/// Fingerprints of keys whose secret half is in the gpg keyring: your own.
fn own_fingerprints() -> Vec<String> {
    let Ok(o) = Command::new("gpg")
        .args(["--batch", "--no-tty", "--with-colons", "--list-secret-keys"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    // "sec" starts a key; the "fpr" line right after it is its fingerprint.
    let text = String::from_utf8_lossy(&o.stdout);
    let mut fprs = Vec::new();
    let mut want = false;
    for line in text.lines() {
        let mut fields = line.split(':');
        match fields.next() {
            Some("sec") => want = true,
            Some("fpr") if want => {
                if let Some(f) = fields
                    .nth(8)
                    .filter(|f| f.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    fprs.push(f.to_owned());
                }
                want = false;
            }
            _ => {}
        }
    }
    fprs
}

/// Public keys from the system `gpg`, if it's installed: by default only
/// your own (keys you hold the secret half of), or the whole keyring with
/// `all`. Only public keys are ever exported.
pub(crate) fn scan_gpg(scan: &mut Scan, all: bool) {
    let mut cmd = Command::new("gpg");
    cmd.args(["--batch", "--no-tty", "--export"]);
    if !all {
        let fprs = own_fingerprints();
        if fprs.is_empty() {
            return; // no keys of your own: nothing to check
        }
        cmd.arg("--").args(fprs);
    }
    let out = cmd.stdin(Stdio::null()).stderr(Stdio::null()).output();
    match out {
        Ok(o) if o.status.success() && !o.stdout.is_empty() => {
            if looks_private(o.stdout.get(..64).unwrap_or(&o.stdout)) {
                return; // never happens with --export; refuse anyway
            }
            scan_pgp_binary("gpg", &o.stdout, scan);
        }
        _ => {} // no gpg, or nothing exported
    }
}

/// `~/.ssh/*.pub` and `~/.ssh/authorized_keys`. Nothing else in `~/.ssh`
/// is opened.
pub(crate) fn default_ssh_files() -> Vec<PathBuf> {
    let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) else {
        return Vec::new();
    };
    let dir = Path::new(&home).join(".ssh");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "pub"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    let ak = dir.join("authorized_keys");
    if ak.is_file() {
        files.push(ak);
    }
    files
}

fn key_error(e: KeyError) -> String {
    match e {
        KeyError::PrivateKey => {
            "refused: this is a private key; cipherproof only reads public keys".into()
        }
        KeyError::TooLarge => "key too large".into(),
        _ => "not a valid public key".into(),
    }
}

fn curve(c: Curve) -> &'static str {
    match c {
        Curve::P256 => "P-256",
        Curve::P384 => "P-384",
        Curve::P521 => "P-521",
        Curve::Brainpool256 => "brainpoolP256r1",
        Curve::Brainpool384 => "brainpoolP384r1",
        Curve::Brainpool512 => "brainpoolP512r1",
        Curve::Secp256k1 => "secp256k1",
        Curve::Ed25519 => "Ed25519",
        Curve::Curve25519 => "Curve25519",
        _ => "unknown curve",
    }
}

fn describe(a: Algorithm) -> String {
    match a {
        Algorithm::Rsa { bits } => format!("RSA-{bits}"),
        Algorithm::Dsa { bits } => format!("DSA-{bits}"),
        Algorithm::ElGamal { bits } => format!("ElGamal-{bits}"),
        Algorithm::Ecdsa(c) => format!("ECDSA {}", curve(c)),
        Algorithm::Ecdh(c) => format!("ECDH {}", curve(c)),
        Algorithm::EdDsa(Curve::Ed25519) => "Ed25519".into(),
        Algorithm::EdDsa(c) => format!("EdDSA {}", curve(c)),
        Algorithm::Ed448 => "Ed448".into(),
        Algorithm::X25519 => "X25519".into(),
        Algorithm::X448 => "X448".into(),
        Algorithm::SecurityKey(c) => format!("FIDO {}", curve(c)),
        Algorithm::PostQuantum(8) => "ML-KEM hybrid (GnuPG)".into(),
        Algorithm::PostQuantum(30) => "ML-DSA-65+Ed25519".into(),
        Algorithm::PostQuantum(31) => "ML-DSA-87+Ed448".into(),
        Algorithm::PostQuantum(32..=34) => "SLH-DSA".into(),
        Algorithm::PostQuantum(35) => "ML-KEM-768+X25519".into(),
        Algorithm::PostQuantum(36) => "ML-KEM-1024+X448".into(),
        _ => "unknown algorithm".into(),
    }
}

fn advice(f: &Found) -> &'static str {
    let a = assess_key(f.key);
    match (a.verdict, a.harvestable, f.ssh) {
        (Verdict::Weak, _, _) => match f.key.algorithm {
            Algorithm::Dsa { .. } => "weak today (OpenSSH 10 removed DSA): replace now",
            _ => "weak today: replace now",
        },
        (Verdict::Ready, _, _) => "post-quantum",
        (_, true, _) => {
            "encryption: messages to it can be recorded now and read later; add an ML-KEM subkey (GnuPG 2.5+)"
        }
        (Verdict::QuantumVulnerable, false, true) => {
            "fine until a quantum computer exists; OpenSSH has no post-quantum keys yet"
        }
        (Verdict::QuantumVulnerable, false, false) => {
            "signing: forgeable only once a quantum computer exists; no harvest risk"
        }
        _ => "not interpreted yet",
    }
}

fn verdict_label(v: Verdict) -> &'static str {
    match v {
        Verdict::Ready => "ready",
        Verdict::Weak => "weak",
        Verdict::QuantumVulnerable => "quantum-vulnerable",
        _ => "unknown",
    }
}

/// One tab-separated line per key, for scripts: source, verdict, algorithm,
/// role (`sign` or `encrypt`), and whether it needs action now (`yes` or
/// `no`). Problems are lines with verdict `error` and the reason. Tabs and
/// newlines inside fields become spaces.
pub(crate) fn print_tsv(out: &mut impl Write, scan: &Scan) -> io::Result<bool> {
    let clean = |s: &str| s.replace(['\t', '\n', '\r'], " ");
    let mut act = false;
    for f in &scan.keys {
        let a = assess_key(f.key);
        act |= a.act_now();
        let role = match f.key.role {
            Role::Signing => "sign",
            Role::Encryption => "encrypt",
        };
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            clean(&f.source),
            verdict_label(a.verdict),
            describe(f.key.algorithm),
            role,
            if a.act_now() { "yes" } else { "no" }
        )?;
    }
    for p in &scan.problems {
        writeln!(out, "{}\terror\t{}\t\t", clean(&p.source), clean(&p.why))?;
    }
    Ok(act)
}

/// Prints every key and problem, and returns whether anything needs action
/// now.
pub(crate) fn print(out: &mut impl Write, scan: &Scan) -> io::Result<bool> {
    let width = scan
        .keys
        .iter()
        .map(|k| k.source.len())
        .chain(scan.problems.iter().map(|p| p.source.len()))
        .max()
        .unwrap_or(0)
        .min(72);
    let mut act = false;
    for f in &scan.keys {
        let a = assess_key(f.key);
        act |= a.act_now();
        let verdict = match a.verdict {
            Verdict::Ready => "ready",
            Verdict::Weak => "weak",
            Verdict::QuantumVulnerable => "quantum-vulnerable",
            _ => "unknown",
        };
        let role = match f.key.role {
            Role::Signing => "sign",
            Role::Encryption => "encrypt",
        };
        let owner = f
            .owner
            .as_deref()
            .map(|o| format!("  [{o}]"))
            .unwrap_or_default();
        writeln!(
            out,
            "{:<width$}  {:<18}  {:<22} {:<7}  {}{owner}",
            f.source,
            verdict,
            describe(f.key.algorithm),
            role,
            advice(f)
        )?;
    }
    for p in &scan.problems {
        writeln!(out, "{:<width$}  {:<18}  {}", p.source, "error", p.why)?;
    }
    Ok(act)
}

#[cfg(test)]
mod tests {
    use super::looks_private;

    #[test]
    fn private_keys_are_spotted_from_the_header() {
        assert!(looks_private(
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn"
        ));
        assert!(looks_private(b"-----BEGIN RSA PRIVATE KEY-----"));
        assert!(looks_private(b"-----BEGIN PGP PRIVATE KEY BLOCK-----"));
        assert!(looks_private(&[0xc5, 0x00]));
        assert!(looks_private(&[0x95, 0x01, 0xd8]));
        assert!(!looks_private(b"ssh-ed25519 AAAAC3Nza"));
        assert!(!looks_private(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        assert!(!looks_private(&[0xc6, 0x33]));
    }
}
