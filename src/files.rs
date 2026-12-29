//! File screening: content sniffing, safe names, sensitive-path refusal and an external malware scan.
//! Everything here streams, so files of any size are checked without loading them into memory.
use crate::config::FilesCfg;
use anyhow::{Result, bail};
use blake2::{Blake2s256, Digest};
use data_encoding::HEXLOWER;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Text is checked and masked in blocks of about this size, cut at line ends.
const BLOCK: usize = 4 << 20;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Text,
    Data,
    Container,
    Executable,
    Unknown,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Text => "text",
            Kind::Data => "data",
            Kind::Container => "document/archive",
            Kind::Executable => "executable",
            Kind::Unknown => "unknown binary",
        }
    }
}

/// True if this cannot be UTF-8 text. A character cut off at the end does not count.
fn binary(b: &[u8]) -> bool {
    b.contains(&0) || std::str::from_utf8(b).is_err_and(|e| e.error_len().is_some())
}

/// Common video, audio and image containers, by signature. A text that merely starts like one ("ID3 tags are ...")
/// stays text, so it is still checked for secrets.
fn media(b: &[u8]) -> bool {
    let at = |i: usize, any: &[&[u8; 4]]| b.get(i..i + 4).is_some_and(|x| any.iter().any(|m| x == *m));
    // MPEG audio, layer III, with a possible bit rate and sample rate.
    let mp3 = matches!(b, [0xff, v, r, ..] if v & 0xe6 == 0xe2 && v & 0x18 != 0x08 && r >> 4 != 15 && r & 0x0c != 0x0c);
    // MP4, MOV and M4A name their first box after its length; 1A 45 DF A3 is MKV and WebM.
    let known = at(4, &[b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip"])
        || at(0, &[b"\x1a\x45\xdf\xa3", b"fLaC", b"OggS"])
        || (at(0, &[b"RIFF"]) && at(8, &[b"AVI ", b"WAVE", b"WEBP"]))
        || b.starts_with(b"ID3")
        || mp3;
    known && binary(b)
}

pub fn classify(b: &[u8]) -> Kind {
    let has = |m: &[u8]| b.starts_with(m);
    let exe: [&[u8]; 9] = [
        b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
        b"\x4c\x00\x00\x00\x01\x14\x02\x00", b"\0asm",
    ];
    let container: [&[u8]; 12] = [
        b"%PDF", b"PK\x03\x04", b"PK\x05\x06", b"\xd0\xcf\x11\xe0", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!", b"BZh",
        b"\xfd7zXZ", b"\x28\xb5\x2f\xfd", b"{\\rtf", b"MSCF",
    ];
    let data: [&[u8]; 11] = [
        b"\x89PNG", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"\x89HDF\r\n\x1a\n", b"CDF\x01", b"CDF\x02", b"\x93NUMPY", b"II*\0",
        b"MM\0*", b"%!PS",
    ];
    if exe.iter().any(|m| has(m)) {
        Kind::Executable
    } else if container.iter().any(|m| has(m)) || b.get(257..262) == Some(b"ustar") {
        Kind::Container
    } else if data.iter().any(|m| has(m)) || media(b) {
        Kind::Data
    } else if !b.contains(&0) && std::str::from_utf8(b).is_ok() {
        Kind::Text
    } else {
        Kind::Unknown
    }
}

const RESERVED: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4",
    "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Extensions a desktop may run or interpret on double-click.
const RISKY_EXT: &[&str] = &[
    "exe", "com", "scr", "bat", "cmd", "pif", "vbs", "vbe", "vb", "js", "jse", "wsf", "wsh", "ws", "wsc", "sct", "shb", "shs", "hta", "cpl",
    "msc", "msi", "msp", "msix", "msixbundle", "appx", "appxbundle", "appinstaller", "lnk", "url", "scf", "reg", "ps1", "psm1", "psd1",
    "ps1xml", "py", "pyw", "pyz", "pyzw", "jar", "jnlp", "application", "gadget", "desktop", "library-ms", "settingcontent-ms",
    "appref-ms", "searchconnector-ms", "diagcab", "xll", "rdp", "theme", "themepack", "iso", "img", "vhd", "vhdx", "chm", "inf",
    "command", "tool", "terminal", "fileloc", "sh",
];

pub fn safe_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let s: String = base.chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect();
    let mut s = s.trim_start_matches('.').trim_end_matches('.').to_string();
    s.truncate(100);
    if s.is_empty() {
        s = "file".into();
    }
    if RESERVED.contains(&s.split('.').next().unwrap_or("").to_ascii_uppercase().as_str()) {
        s.insert(0, '_');
    }
    if s.rsplit_once('.').is_some_and(|(_, e)| RISKY_EXT.contains(&e.to_ascii_lowercase().as_str())) {
        s.push_str(".txt");
    }
    s
}

/// Credentials and keys that must never leave the machine, whatever an agent is told.
pub fn sensitive(p: &Path) -> bool {
    const DIRS: [&str; 14] = [".ssh", ".gnupg", ".aws", ".azure", ".kube", ".agentcourier", ".agentwire", ".agora", ".docker", "gcloud", ".password-store", ".vault-token", ".terraform.d", ".config/gh"];
    const FILES: [&str; 8] = [".netrc", ".pgpass", ".git-credentials", ".npmrc", ".pypirc", "credentials", "credentials.json", "secrets.json"];
    const EXT: [&str; 9] = ["pem", "key", "p12", "pfx", "keystore", "jks", "kdbx", "ppk", "gpg"];
    let lower = p.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let comps: Vec<&str> = lower.split('/').collect();
    let name = comps.last().copied().unwrap_or("");
    comps.iter().any(|c| DIRS.contains(c))
        || DIRS.iter().any(|d| d.contains('/') && lower.contains(d))
        || FILES.contains(&name)
        || name == ".env"
        || name == ".envrc"
        || name.starts_with(".env.")
        || name.ends_with(".env")
        || name.ends_with(".tfstate")
        || ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"].iter().any(|k| name.starts_with(k))
        || name.rsplit_once('.').is_some_and(|(_, e)| EXT.contains(&e))
}

fn which(cmd: &str, path: &OsStr) -> Option<PathBuf> {
    let exts: &[&str] = if cfg!(windows) { &[".exe", ".bat", ".cmd"] } else { &[""] };
    search_path(path).flat_map(|d| exts.iter().map(move |e| d.join(format!("{cmd}{e}")))).find(|p| p.is_file())
}

/// The folders of a PATH. An empty or relative entry would mean the current folder, where anyone could put a program.
pub fn search_path(path: &OsStr) -> impl Iterator<Item = PathBuf> {
    std::env::split_paths(path).filter(|d| d.is_absolute()).collect::<Vec<_>>().into_iter()
}

/// MpCmdRun exits 2 both for "threat found" and "Defender disabled", so only use it while the service runs.
fn defender_running() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        return std::process::Command::new("sc.exe")
            .args(["query", "WinDefend"])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(0x0800_0000)
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("RUNNING"));
    }
    #[allow(unreachable_code)]
    false
}

/// clamdscan is quick but needs the service clamd; if that does not answer, clamscan does the work itself.
fn clamav(path: &OsStr) -> Vec<Vec<String>> {
    let found = |cmd: &str, args: &[&str]| which(cmd, path).map(|p| [&[p.to_string_lossy().as_ref()], args].concat().into_iter().map(String::from).collect());
    [found("clamdscan", &["--no-summary", "--fdpass", "{}"]), found("clamscan", &["--no-summary", "{}"])].into_iter().flatten().collect()
}

fn switched_off(cfg: &FilesCfg) -> bool {
    cfg.scanner.first().is_some_and(|s| s == "off")
}

/// The commands to try, in this order.
fn scanners(cfg: &FilesCfg) -> Vec<Vec<String>> {
    if switched_off(cfg) {
        return vec![];
    }
    if !cfg.scanner.is_empty() {
        return vec![cfg.scanner.clone()];
    }
    if cfg!(windows) {
        let pf = std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| "C:\\Program Files".into());
        let mp = pf.join("Windows Defender").join("MpCmdRun.exe");
        if mp.is_file() && defender_running() {
            return vec![[mp.to_string_lossy().as_ref(), "-Scan", "-ScanType", "3", "-File", "{}", "-DisableRemediation"].map(String::from).to_vec()];
        }
        return vec![];
    }
    clamav(&std::env::var_os("PATH").unwrap_or_default())
}

fn program(argv: &[String]) -> String {
    Path::new(&argv[0]).file_stem().map(|s| s.to_string_lossy().chars().take(40).collect()).unwrap_or_default()
}

pub fn scanner_name(cfg: &FilesCfg) -> Option<String> {
    scanners(cfg).first().map(|a| program(a))
}

/// What the malware scan of a received file came to, if it did not refuse the file.
#[derive(Debug, PartialEq)]
pub enum Scan {
    /// This scanner checked it and found nothing.
    Clean(String),
    /// Nothing could check it, for this reason.
    Not(String),
}

/// How every refusal starts. The sender reads it, and has to know where to look (the sender shows 300 characters at most).
const REFUSED: &str = "refused by agentcourier on the receiving machine, not by a firewall:";

/// Tries the scanners in turn. Errors if one found something, or may have.
async fn scan(path: &Path, scanners: &[Vec<String>], none: &str) -> Result<Scan> {
    let mut why = none.to_string();
    for argv in scanners {
        match run_scanner(argv, path).await? {
            Scan::Not(w) => why = w,
            clean => return Ok(clean),
        }
    }
    Ok(Scan::Not(why))
}

async fn run_scanner(argv: &[String], path: &Path) -> Result<Scan> {
    use std::process::Stdio;
    let name = program(argv);
    // ClamAV has separate exit codes for a finding (1) and for a failure (2). Others may not: Defender ends with 2 for both.
    let clam = ["clamscan", "clamdscan"].contains(&name.to_ascii_lowercase().as_str());
    let args = argv[1..].iter().map(|a| if a == "{}" { path.to_string_lossy().into_owned() } else { a.clone() });
    let mut cmd = tokio::process::Command::new(&argv[0]);
    cmd.args(args).stdin(Stdio::null()).stdout(if clam { Stdio::piped() } else { Stdio::null() }).stderr(Stdio::null()).kill_on_drop(true);
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Scan::Not(format!("{name} was not found"))),
        // It never ran, so it cannot have found anything.
        Err(_) => return Ok(Scan::Not(format!("{name} could not start"))),
    };
    // Large files take longer: 5 minutes plus one per GiB.
    let limit = Duration::from_secs(300 + 60 * (std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) >> 30));
    let out = match tokio::time::timeout(limit, child.wait_with_output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => bail!("{REFUSED} its malware scan failed: {e}"),
        Err(_) => bail!("{REFUSED} its malware scan with {name} took too long."),
    };
    let code = out.status.code();
    if clam && (code == Some(1) || String::from_utf8_lossy(&out.stdout).lines().any(|l| l.trim_end().ends_with(" FOUND"))) {
        bail!("{REFUSED} its scanner {name} found malware in it.");
    }
    match code {
        Some(0) => Ok(Scan::Clean(name)),
        Some(2) if clam => Ok(Scan::Not(format!("{name} could not scan it ({})", if name.eq_ignore_ascii_case("clamdscan") { "is clamd running?" } else { "no virus database?" }))),
        c => bail!(
            "{REFUSED} its scanner {} found a threat or could not scan the file. {} means either, so agentcourier has to refuse it. Its user can check whether that scanner works.",
            if name == "MpCmdRun" { "Windows Defender (MpCmdRun)" } else { &name },
            c.map_or("Ending without an exit code".to_string(), |c| format!("Exit code {c}"))
        ),
    }
}

/// Decides whether a received file may be kept. One in which a scanner found something, or may have, never is. If
/// nothing could scan it, it is kept and has to be reported as not scanned, unless the user asked for more.
pub async fn screen(path: &Path, kind: Kind, cfg: &FilesCfg) -> Result<Scan> {
    if kind == Kind::Executable && !cfg.allow_executables {
        bail!("{REFUSED} it is a program, judged by its content and not by its name. Its user can allow programs with allow_executables = true in config.toml.");
    }
    let none = match (switched_off(cfg), cfg!(windows)) {
        (true, _) => "scanning is turned off",
        (_, true) => "Windows Defender is not running",
        _ => "no ClamAV was found (clamscan or clamdscan)",
    };
    let res = scan(path, &scanners(cfg), none).await?;
    match &res {
        Scan::Not(why) if cfg.require_scan || kind == Kind::Executable => bail!("{}", unscanned(why, cfg)),
        _ => Ok(res),
    }
}

/// Why a file was refused although nothing was found in it, and what would help on this machine.
fn unscanned(why: &str, cfg: &FilesCfg) -> String {
    let (what, or) = if cfg.require_scan { ("files need a malware scan there (require_scan)", " or turn require_scan off") } else { ("programs need a malware scan there", "") };
    let fix = match (cfg.scanner.is_empty(), cfg!(windows)) {
        (false, _) => "fix the scanner setting",
        (_, true) => "start Windows Defender",
        _ => "install ClamAV",
    };
    format!("{REFUSED} {what}, but {why}. Its user can {fix}{or}. Products such as CrowdStrike are not used as a scanner.")
}

/// The kind of a file on disk: magic bytes from its start; text must be UTF-8 without NUL and with lines of at most LINE_MAX.
pub fn inspect(path: &Path) -> Result<Kind> {
    let mut head = Vec::with_capacity(4096);
    std::fs::File::open(path)?.take(4096).read_to_end(&mut head)?;
    let k = classify(&head);
    if matches!(k, Kind::Executable | Kind::Container | Kind::Data) {
        return Ok(k);
    }
    let mut r = BufReader::with_capacity(1 << 20, std::fs::File::open(path)?);
    let mut line = Vec::new();
    loop {
        match next_line(&mut r, &mut line)? {
            Line::End => return Ok(Kind::Text),
            Line::Text(_) => {}
            Line::Binary => return Ok(Kind::Unknown),
        }
    }
}

/// Longest line still treated as text. Longer lines make a file binary, so reading lines never needs more memory than this.
const LINE_MAX: usize = 1 << 20;

enum Line<'a> {
    Text(&'a str),
    Binary,
    End,
}

fn next_line<'a>(r: &mut impl BufRead, line: &'a mut Vec<u8>) -> Result<Line<'a>> {
    line.clear();
    if r.take(LINE_MAX as u64 + 1).read_until(b'\n', line)? == 0 {
        return Ok(Line::End);
    }
    if line.len() > LINE_MAX || line.contains(&0) {
        return Ok(Line::Binary);
    }
    Ok(std::str::from_utf8(line).map_or(Line::Binary, Line::Text))
}

/// Collects text lines into blocks of about BLOCK bytes, cut only where no guard pattern can span the cut:
/// never inside a private key block, and never where a `key = value` pair could continue on the next line.
#[derive(Default)]
struct Blocks {
    block: String,
    open: bool,
    continues: bool,
    /// A block had to be cut at an unsafe place, because the text never offered a safe one.
    forced: bool,
}

impl Blocks {
    fn push(&mut self, s: &str) -> Option<String> {
        let t = s.trim();
        let mut done = None;
        let safe = !t.is_empty() && !self.open && !self.continues && !t.starts_with([':', '=']);
        if (self.block.len() >= BLOCK && safe) || self.block.len() >= 2 * BLOCK {
            self.forced |= !safe;
            done = Some(std::mem::take(&mut self.block));
        }
        if !t.is_empty() {
            self.continues = t.ends_with([':', '=']);
            // Only private-key markers count, and the last one on the line wins.
            for (i, _) in s.match_indices("PRIVATE KEY-----") {
                if let Some(j) = s[..i].rfind("-----") {
                    let tag = &s[j + 5..i];
                    if tag.starts_with("BEGIN ") {
                        self.open = true;
                    } else if tag.starts_with("END ") {
                        self.open = false;
                    }
                }
            }
        }
        self.block.push_str(s);
        done
    }

    fn finish(&mut self) -> Option<String> {
        Some(std::mem::take(&mut self.block)).filter(|b| !b.is_empty())
    }
}

/// Hands a text file to `f` in blocks (see `Blocks`). Returns true if a block had to be cut at an unsafe place.
pub fn text_blocks(path: &Path, mut f: impl FnMut(&str) -> Result<()>) -> Result<bool> {
    let mut r = BufReader::with_capacity(1 << 20, std::fs::File::open(path)?);
    let (mut line, mut b) = (Vec::new(), Blocks::default());
    loop {
        match next_line(&mut r, &mut line)? {
            Line::Text(s) => {
                if let Some(block) = b.push(s) {
                    f(&block)?;
                }
            }
            Line::Binary => bail!("not a text file"),
            Line::End => {
                if let Some(block) = b.finish() {
                    f(&block)?;
                }
                return Ok(b.forced);
            }
        }
    }
}

pub struct Prepared {
    pub hash: String,
    pub kind: Kind,
    /// What the guard found, for text.
    pub hits: Vec<&'static str>,
    /// The text could only be checked with an unsafe block cut.
    pub uncertain: bool,
    /// For text: a private copy of exactly the checked bytes, to be sent instead of the original.
    pub snapshot: Option<PathBuf>,
}

/// One pass over the first `size` bytes of a file to be sent: hashes them, finds the kind, and for text checks every
/// block with `find` while writing a private copy to `snap`. The bytes checked are then exactly the bytes sent.
pub fn prepare(path: &Path, size: u64, snap: &Path, find: impl Fn(&str) -> Vec<&'static str>) -> Result<Prepared> {
    let mut r = BufReader::with_capacity(1 << 20, std::fs::File::open(path)?.take(size));
    let mut h = Blake2s256::new();
    let (mut head, mut line, mut total) = (Vec::with_capacity(4096), Vec::new(), 0u64);
    let mut out = Some(std::io::BufWriter::new(crate::config::open_private_append(snap)?));
    let (mut blocks, mut hits) = (Blocks::default(), Vec::<&'static str>::new());
    let note = |hits: &mut Vec<&'static str>, b: &str| {
        for k in find(b) {
            if !hits.contains(&k) {
                hits.push(k);
            }
        }
    };
    loop {
        let n = if out.is_some() {
            line.clear();
            (&mut r).take(LINE_MAX as u64 + 1).read_until(b'\n', &mut line)?
        } else {
            line.resize(1 << 20, 0);
            let n = r.read(&mut line)?;
            line.truncate(n);
            n
        };
        if n == 0 {
            break;
        }
        total += n as u64;
        h.update(&line);
        if head.len() < 4096 {
            head.extend_from_slice(&line[..n.min(4096 - head.len())]);
        }
        if let Some(o) = out.as_mut() {
            match std::str::from_utf8(&line) {
                Ok(s) if line.len() <= LINE_MAX && !line.contains(&0) => {
                    if let Some(b) = blocks.push(s) {
                        note(&mut hits, &b);
                    }
                    o.write_all(&line)?;
                }
                _ => out = None,
            }
        }
    }
    if total != size {
        bail!("the file changed while it was being read");
    }
    let magic = classify(&head);
    let text = out.is_some() && !matches!(magic, Kind::Executable | Kind::Container | Kind::Data);
    let kind = if text { Kind::Text } else if matches!(magic, Kind::Executable | Kind::Container | Kind::Data) { magic } else { Kind::Unknown };
    let snapshot = match out.take() {
        Some(mut o) if text => {
            if let Some(b) = blocks.finish() {
                note(&mut hits, &b);
            }
            o.flush()?;
            Some(snap.to_path_buf())
        }
        _ => {
            let _ = std::fs::remove_file(snap);
            None
        }
    };
    Ok(Prepared { hash: HEXLOWER.encode(&h.finalize()), kind, hits, uncertain: blocks.forced, snapshot })
}

pub fn hash_file(path: &Path) -> Result<String> {
    let mut r = std::fs::File::open(path)?;
    let mut h = Blake2s256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            return Ok(HEXLOWER.encode(&h.finalize()));
        }
        h.update(&buf[..n]);
    }
}

/// Masks a received text file in place with `clean`; returns what was masked. The file is rewritten only if something was.
pub fn clean_text_file(path: &Path, clean: impl Fn(&str) -> (String, Vec<&'static str>)) -> Result<Vec<&'static str>> {
    // Partials are named without an extension, so this name can never be another transfer's file.
    let tmp = path.with_extension("cleaning");
    let mut out = std::io::BufWriter::new(std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?);
    let mut hits: Vec<&'static str> = vec![];
    let res = text_blocks(path, |b| {
        let (c, h) = clean(b);
        for k in h {
            if !hits.contains(&k) {
                hits.push(k);
            }
        }
        out.write_all(c.as_bytes())?;
        Ok(())
    })
    // A text that cannot be cut safely could hide a secret from the masking; refuse it.
    .and_then(|forced| if forced { Err(anyhow::anyhow!("{REFUSED} this text file could not be checked for secrets reliably.")) } else { Ok(()) })
    .and_then(|_| Ok(out.flush()?))
    .and_then(|_| Ok(crate::config::on_disk(out.get_ref())?));
    drop(out);
    if res.is_err() || hits.is_empty() {
        let _ = std::fs::remove_file(&tmp);
        res?;
        return Ok(hits);
    }
    std::fs::rename(&tmp, path)?;
    Ok(hits)
}

/// Stops the stored file from being executed or trusted by the desktop.
pub fn quarantine(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        let mut ads = path.as_os_str().to_owned();
        ads.push(":Zone.Identifier");
        std::fs::write(ads, "[ZoneTransfer]\r\nZoneId=3\r\n")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_content_not_names() {
        assert_eq!(classify(b"MZ\x90\0"), Kind::Executable);
        assert_eq!(classify(b"\x7fELF\x02"), Kind::Executable);
        assert_eq!(classify(b"%PDF-1.7"), Kind::Container);
        assert_eq!(classify(b"PK\x03\x04rest"), Kind::Container);
        assert_eq!(classify(b"\x89HDF\r\n\x1a\nxx"), Kind::Data);
        assert_eq!(classify("#!/bin/sh\necho hi ü\n".as_bytes()), Kind::Text);
        assert_eq!(classify(b""), Kind::Text);
        assert_eq!(classify(b"\x00\x01\x02\xff"), Kind::Unknown);
    }

    #[test]
    fn video_and_audio_count_as_data() {
        let samples: [(&str, &[u8]); 14] = [
            ("mp4", b"\0\0\0\x20ftypisom\0\0\x02\0isomiso2avc1mp41"),
            ("mov", b"\0\0\0\x14ftypqt  \0\0\x02\0qt  "),
            ("old mov", b"\0\0\0\x08wide\0\x01\x4f\x33mdat"),
            ("mkv", b"\x1a\x45\xdf\xa3\x93\x42\x82\x88matroska\x42\x87\x81\x01"),
            ("webm", b"\x1a\x45\xdf\xa3\x01\0\0\0\0\0\0\x1f\x42\x86\x81\x01"),
            ("avi", b"RIFF\x24\x10\0\0AVI LIST"),
            ("wav", b"RIFF\x24\x10\0\0WAVEfmt \x10\0\0\0"),
            ("webp", b"RIFF\x24\x10\0\0WEBPVP8 "),
            ("mp3 with tags", b"ID3\x04\0\0\0\0\x01\x7fTIT2"),
            ("mp3, MPEG 1", b"\xff\xfb\x90\x64\0\0"),
            ("mp3, MPEG 2", b"\xff\xf3\x40\xc4\0\0"),
            ("mp3, MPEG 2.5", b"\xff\xe3\x18\xc4\0\0"),
            ("flac", b"fLaC\0\0\0\x22\x10\0"),
            ("ogg", b"OggS\0\x02\0\0\0\0"),
        ];
        for (what, b) in samples {
            assert_eq!(classify(b), Kind::Data, "{what}");
        }
        // Programs are found first, and what only looks similar is not taken for media.
        assert_eq!(classify(b"MZ\x90\0ftypisom\0"), Kind::Executable);
        assert_eq!(classify(b"\xff\xfeh\0i\0"), Kind::Unknown, "UTF-16 text");
        assert_eq!(classify(b"\xff\xfb\xf0\x64\0"), Kind::Unknown, "no such bit rate");
        assert_eq!(classify(b"RIFF\x24\x10\0\0XXXX"), Kind::Unknown);
        // A text that starts like a media file stays text: otherwise its secrets would leave unchecked.
        for t in ["ID3 tags are listed here: password=x", "OggS", "fLaC notes", "0000ftyp password=x", "RIFFabcdWAVE", "tax-free offer", "\u{1a}E\u{7e3} x"] {
            assert_eq!(classify(t.as_bytes()), Kind::Text, "{t}");
        }
        // Also when the first 4 KiB end inside a character; the rest of the file then decides.
        let cut = [b"ID3 ".as_slice(), "ü".repeat(3000).as_bytes()].concat();
        assert_ne!(classify(&cut[..4095]), Kind::Data);
    }

    #[test]
    fn names_cannot_escape_or_run() {
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name("..\\..\\x.txt"), "x.txt");
        assert_eq!(safe_name("CON.txt"), "_CON.txt");
        assert_eq!(safe_name("run me.bat"), "run_me.bat.txt");
        assert_eq!(safe_name("evil.PS1"), "evil.PS1.txt");
        assert_eq!(safe_name("..."), "file");
        assert_eq!(safe_name("résumé\u{202e}fdp.exe"), "r_sum__fdp.exe.txt");
        assert_eq!(safe_name("results.h5"), "results.h5");
        assert_eq!(safe_name("helper.py"), "helper.py.txt");
        assert_eq!(safe_name("setup.pyw"), "setup.pyw.txt");
    }

    #[test]
    fn refuses_credentials() {
        for p in ["/home/u/.ssh/config", "C:\\Users\\u\\.aws\\credentials", "proj/.env", "proj/.env.local", "proj/prod.env", "proj/.envrc", "infra/terraform.tfstate", "k/id_ed25519", "a/server.pem", "/u/.config/gh/hosts.yml"] {
            assert!(sensitive(Path::new(p)), "{p}");
        }
        for p in ["proj/src/main.rs", "proj/data/run.h5", "proj/environment.yml", "proj/keys.md"] {
            assert!(!sensitive(Path::new(p)), "{p}");
        }
    }

    const ALL: [Kind; 4] = [Kind::Text, Kind::Data, Kind::Container, Kind::Unknown];

    /// The sender cuts a longer explanation off.
    fn refusal(r: Result<Scan>) -> String {
        let e = r.unwrap_err().to_string();
        assert!(e.starts_with(REFUSED) && e.len() <= 300, "{} bytes: {e}", e.len());
        e
    }

    #[tokio::test]
    async fn without_a_scanner_files_are_kept_and_marked() {
        let cfg = FilesCfg { scanner: vec!["off".into()], ..FilesCfg::default() };
        let p = Path::new("unused");
        for kind in ALL {
            assert_eq!(screen(p, kind, &cfg).await.unwrap(), Scan::Not("scanning is turned off".into()), "{kind:?}");
        }
        // A scanner that is set but not there is the same; programs are refused either way.
        let gone = FilesCfg { scanner: vec!["no-such-scanner".into(), "{}".into()], ..FilesCfg::default() };
        assert_eq!(screen(p, Kind::Container, &gone).await.unwrap(), Scan::Not("no-such-scanner was not found".into()));
        for cfg in [&cfg, &gone] {
            assert!(refusal(screen(p, Kind::Executable, cfg).await).contains("allow_executables"));
            let allowed = FilesCfg { allow_executables: true, ..cfg.clone() };
            assert!(refusal(screen(p, Kind::Executable, &allowed).await).contains("programs need a malware scan"));
        }
    }

    #[tokio::test]
    async fn require_scan_accepts_nothing_unscanned() {
        let p = Path::new("unused");
        for scanner in [vec!["off".to_string()], vec!["no-such-scanner".into()]] {
            let strict = FilesCfg { require_scan: true, scanner, ..FilesCfg::default() };
            for kind in ALL {
                let e = refusal(screen(p, kind, &strict).await);
                assert!(e.contains("require_scan") && e.contains("CrowdStrike"), "{e}");
            }
        }
        let clean = FilesCfg { require_scan: true, scanner: stand_in(0), ..FilesCfg::default() };
        assert!(matches!(screen(p, Kind::Container, &clean).await.unwrap(), Scan::Clean(_)));
        // The longest reasons on every system still fit.
        for scanner in [vec![], vec!["x".into()]] {
            for why in ["clamscan could not scan it (no virus database?)", "no ClamAV was found (clamscan or clamdscan)", &format!("{} could not start", "x".repeat(40))] {
                let e = unscanned(why, &FilesCfg { require_scan: true, scanner: scanner.clone(), ..FilesCfg::default() });
                assert!(e.len() <= 300, "{} bytes: {e}", e.len());
            }
        }
    }

    fn stand_in(code: u8) -> Vec<String> {
        let (shell, flag) = if cfg!(windows) { ("cmd", "/c") } else { ("sh", "-c") };
        vec![shell.into(), flag.into(), format!("exit {code}")]
    }

    /// Defender ends with the same code for a threat and for a failed scan, so every file has to be refused then.
    #[tokio::test]
    async fn a_scanner_with_an_unclear_result_refuses_every_file() {
        let p = Path::new("unused");
        for kind in ALL {
            let with = |code| FilesCfg { scanner: stand_in(code), ..FilesCfg::default() };
            assert!(matches!(screen(p, kind, &with(0)).await.unwrap(), Scan::Clean(_)));
            for code in [1, 2, 3] {
                assert!(refusal(screen(p, kind, &with(code)).await).contains(&format!("Exit code {code}")));
            }
        }
    }

    /// A program called like one of ClamAV's that prints `says` and ends with `code`.
    fn clam(dir: &Path, name: &str, code: u8, says: &str) -> Vec<String> {
        #[cfg(windows)]
        let (file, args) = {
            let file = dir.join(format!("{name}.cmd"));
            std::fs::write(&file, "@echo %~2\r\n@exit /b %1\r\n").unwrap();
            (file, vec![])
        };
        #[cfg(unix)]
        let (file, args) = {
            let file = dir.join(name);
            let _ = std::os::unix::fs::symlink("/bin/sh", &file);
            (file, vec!["-c".to_string(), "echo \"$1\"; exit $0".to_string()])
        };
        [vec![file.to_string_lossy().into_owned()], args, vec![code.to_string(), says.to_string()]].concat()
    }

    /// ClamAV tells a finding (1) from a failure (2): the first always refuses the file, the second leads to the next
    /// scanner. That matters with clamdscan, which is often installed without its service running.
    #[tokio::test]
    async fn clamav_that_cannot_scan_is_no_scanner() {
        let dir = std::env::temp_dir().join(format!("agentcourier-clam-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = Path::new("unused");
        let (quick, thorough) = (|code, says| clam(&dir, "clamdscan", code, says), |code, says| clam(&dir, "clamscan", code, says));
        let run = async |all: &[Vec<String>]| scan(p, all, "none").await;

        assert_eq!(run(&[quick(0, "x: OK"), thorough(1, "")]).await.unwrap(), Scan::Clean("clamdscan".into()));
        assert_eq!(run(&[quick(2, "ERROR"), thorough(0, "x: OK")]).await.unwrap(), Scan::Clean("clamscan".into()));
        assert!(refusal(run(&[quick(2, "ERROR"), thorough(1, "x: Some.Name FOUND")]).await).contains("clamscan found malware"));
        assert!(refusal(run(&[quick(1, "x: Some.Name FOUND"), thorough(0, "")]).await).contains("clamdscan found malware"));
        // A failure must not hide a finding.
        assert!(refusal(run(&[quick(2, "x: Some.Name FOUND"), thorough(0, "")]).await).contains("found malware"));
        assert!(refusal(run(&[thorough(40, "")]).await).contains("Exit code 40"));
        assert_eq!(run(&[quick(2, "")]).await.unwrap(), Scan::Not("clamdscan could not scan it (is clamd running?)".into()));
        assert_eq!(run(&[quick(2, ""), thorough(2, "")]).await.unwrap(), Scan::Not("clamscan could not scan it (no virus database?)".into()));
        assert_eq!(run(&[]).await.unwrap(), Scan::Not("none".into()));
        for (require_scan, kept) in [(false, true), (true, false)] {
            let cfg = FilesCfg { require_scan, scanner: thorough(2, ""), ..FilesCfg::default() };
            assert_eq!(screen(p, Kind::Container, &cfg).await.is_ok(), kept);
        }

        // Both are looked up in this order.
        let names: Vec<String> = clamav(dir.as_os_str()).iter().map(|a| program(a)).collect();
        assert_eq!(names, ["clamdscan", "clamscan"]);
        assert!(clamav(OsStr::new("")).is_empty());
        // Empty and relative entries of PATH would look in the current folder.
        let odd = std::env::join_paths(["", ".", "bin"]).unwrap();
        assert_eq!(search_path(&odd).count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_files_are_checked_in_blocks() {
        let dir = std::env::temp_dir().join(format!("agentcourier-files-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Text larger than two blocks, with a key block right at the first cut.
        let p = dir.join("big.txt");
        let mut s = String::new();
        while s.len() < BLOCK - 40 {
            s.push_str("line ü with text\n");
        }
        s.push_str("-----BEGIN PRIVATE KEY-----\n");
        for _ in 0..1000 {
            s.push_str("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n");
        }
        s.push_str("-----END PRIVATE KEY-----\nmail jane.doe@example.org\n");
        while s.len() < 2 * BLOCK + 1000 {
            s.push_str("more text\n");
        }
        std::fs::write(&p, &s).unwrap();
        assert_eq!(inspect(&p).unwrap(), Kind::Text);
        let mut total = 0;
        text_blocks(&p, |b| {
            assert!(!b.contains("-----BEGIN") || b.contains("-----END"), "key block split");
            total += b.len();
            Ok(())
        })
        .unwrap();
        assert_eq!(total, s.len());
        let g = crate::guard::Guard::new(crate::config::GuardCfg::default());
        let hits = clean_text_file(&p, |b| g.clean(b)).unwrap();
        assert!(hits.contains(&"private_key") && hits.contains(&"email"), "{hits:?}");
        let out = std::fs::read_to_string(&p).unwrap();
        assert!(!out.contains("MIIEvQ") && !out.contains("jane.doe"));
        assert_eq!(hash_file(&p).unwrap(), HEXLOWER.encode(&Blake2s256::digest(out.as_bytes())));
        // A NUL byte far beyond the first 4 KiB still makes it binary.
        let b = dir.join("bin.dat");
        std::fs::write(&b, [s.as_bytes(), b"\0"].concat()).unwrap();
        assert_eq!(inspect(&b).unwrap(), Kind::Unknown);
        // A huge file without line breaks is binary, read with bounded memory.
        let flat = dir.join("flat.txt");
        std::fs::write(&flat, vec![b'a'; 3 * LINE_MAX]).unwrap();
        assert_eq!(inspect(&flat).unwrap(), Kind::Unknown);
        // A key = value pair across the point where a block would be cut is still found.
        let kv = dir.join("kv.txt");
        let mut t = "x,1,2\n".repeat(BLOCK / 6);
        t.push_str("password\n=hunter22secret\n");
        t.push_str(&"y,3,4\n".repeat(BLOCK / 6));
        std::fs::write(&kv, &t).unwrap();
        let mut found = vec![];
        assert!(!text_blocks(&kv, |b| {
            found.extend(g.redact(b).1);
            Ok(())
        })
        .unwrap());
        assert!(found.contains(&"secret"), "{found:?}");
        // One pass: the copy to be sent is exactly the checked bytes, and the hash covers exactly them.
        let snap = dir.join("snap");
        let p2 = prepare(&kv, t.len() as u64, &snap, |b| g.redact(b).1).unwrap();
        assert_eq!((p2.kind, p2.uncertain), (Kind::Text, false));
        assert!(p2.hits.contains(&"secret"));
        assert_eq!(std::fs::read(&snap).unwrap(), t.as_bytes());
        assert_eq!(p2.hash, HEXLOWER.encode(&Blake2s256::digest(t.as_bytes())));
        let p3 = prepare(&flat, 3 * LINE_MAX as u64, &dir.join("snap2"), |b| g.redact(b).1).unwrap();
        assert!(p3.kind == Kind::Unknown && p3.snapshot.is_none() && !dir.join("snap2").exists());
        // Only blank lines: blocks stay bounded, and the unsafe cut is reported.
        let blank = dir.join("blank.txt");
        std::fs::write(&blank, vec![b'\n'; 2 * BLOCK + BLOCK / 2]).unwrap();
        let mut biggest = 0;
        assert!(text_blocks(&blank, |b| {
            biggest = biggest.max(b.len());
            Ok(())
        })
        .unwrap());
        assert!(biggest <= 2 * BLOCK + 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
