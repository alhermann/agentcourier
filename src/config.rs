use anyhow::{Context, Result, anyhow, bail};
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

pub fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) && !s.bytes().all(|b| b == b'.')
}

/// Set by `--home`: programs started by an editor or a hook do not see the environment of the shell that set them up.
static HOME: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

pub fn set_home(h: &str) {
    let _ = HOME.set(std::path::absolute(h).unwrap_or_else(|_| h.into()));
}

/// The home folder if it is not the default one; whatever we start must be told about it.
pub fn custom_home() -> Option<PathBuf> {
    HOME.get().cloned().or_else(|| std::env::var_os("AGENTCOURIER_HOME").map(PathBuf::from))
}

pub fn home() -> PathBuf {
    if let Some(h) = custom_home() {
        return h;
    }
    let base = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).unwrap_or_else(|| ".".into());
    PathBuf::from(base).join(".agentcourier")
}

/// The same for as long as this process runs: a Mac can get another name with every network it joins.
pub fn hostname() -> String {
    static NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let find = || {
        let h = std::env::var("COMPUTERNAME")
            .ok()
            .or_else(|| fs::read_to_string("/proc/sys/kernel/hostname").ok())
            .or_else(|| std::process::Command::new("hostname").output().ok().and_then(|o| String::from_utf8(o.stdout).ok()))
            .unwrap_or_default();
        let h: String = h.trim().chars().filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c)).take(64).collect();
        if h.is_empty() { "localhost".into() } else { h }
    };
    NAME.get_or_init(find).clone()
}

/// A folder in a form that can be compared: editors report C:\x\ and c:/x for the same one.
pub fn same_folder(p: &str) -> String {
    let p = p.replace('\\', "/");
    let p = p.trim_end_matches('/');
    if cfg!(windows) { p.to_lowercase() } else { p.to_string() }
}

pub const LOCK_FRESH_SECS: u64 = 30;

/// On clusters the home folder is shared between login nodes; only one node may own it.
/// Returns the other host if its node is alive (heartbeat younger than LOCK_FRESH_SECS).
pub fn node_elsewhere() -> Option<String> {
    lock_holder().map(|(host, _)| host).filter(|h| *h != hostname())
}

/// Whether a node runs on this machine, or is just starting.
pub fn node_here() -> bool {
    lock_holder().is_some_and(|(host, pid)| host == hostname() && crate::proc::running(pid))
}

/// Host and process id in a lock that is not too old.
fn lock_holder() -> Option<(String, u32)> {
    let s = fs::read_to_string(home().join("node.lock")).ok()?;
    let mut it = s.split_whitespace();
    let (host, ts) = (it.next()?.to_string(), it.next()?.parse::<u64>().ok()?);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    (now.saturating_sub(ts) < LOCK_FRESH_SECS).then(|| (host, it.next().and_then(|p| p.parse().ok()).unwrap_or(0)))
}

pub fn write_lock() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let _ = write_private(&home().join("node.lock"), format!("{} {now} {}\n", hostname(), std::process::id()).as_bytes());
}

#[cfg(unix)]
pub fn socket_path(host: &str) -> PathBuf {
    let h = home();
    h.join(socket_name(&h, host))
}

/// Systems allow only about 100 bytes for the path of a socket. A long host name in a deep home folder gets a short name
/// instead, which must be the same for a relative and an absolute home folder.
#[cfg(any(unix, test))]
fn socket_name(home: &Path, host: &str) -> String {
    use blake2::{Blake2s256, Digest};
    let max = if cfg!(target_os = "linux") { 107 } else { 103 };
    let name = format!("node-{host}.sock");
    let full = std::path::absolute(home).unwrap_or_else(|_| home.into()).join(&name);
    if full.as_os_str().len() <= max { name } else { format!("node-{}.sock", HEXLOWER.encode(&Blake2s256::digest(host)[..4])) }
}

/// Moves data from the project's former names (~/.agentwire, ~/.agora) once, keeping keys and pairings.
fn migrate_old_home(h: &Path) -> Result<()> {
    if custom_home().is_some() {
        return Ok(());
    }
    let Some(parent) = h.parent() else { return Ok(()) };
    for old in [parent.join(".agentwire"), parent.join(".agora")] {
        if !old.join("key").is_file() {
            continue;
        }
        stop_old_node(&old);
        let mut moved = fs::rename(&old, h);
        for _ in 0..20 {
            if moved.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
            moved = fs::rename(&old, h);
        }
        // Starting with a fresh key instead would silently lose every pairing.
        moved.map_err(|e| anyhow!("could not move {} to {} ({e}); stop the old version (agentwire stop) and try again", old.display(), h.display()))?;
        log!("agentcourier: moved {} to {}", old.display(), h.display());
        return Ok(());
    }
    Ok(())
}

/// A node of the former version would keep the peer port and its files open.
fn stop_old_node(old: &Path) {
    let Ok(s) = fs::read_to_string(old.join("node.lock")) else { return };
    let mut it = s.split_whitespace();
    let (Some(host), Some(ts), Some(pid)) = (it.next(), it.next().and_then(|t| t.parse::<u64>().ok()), it.next()) else { return };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    // Only a fresh heartbeat proves the pid is still that node and not a reused number.
    let Ok(pid) = pid.parse::<u32>() else { return };
    if host != hostname() || now.saturating_sub(ts) >= LOCK_FRESH_SECS || pid <= 1 || pid == std::process::id() {
        return;
    }
    let pid = pid.to_string();
    let mut c = if cfg!(windows) {
        let mut c = std::process::Command::new("taskkill");
        c.args(["/PID", &pid, "/F"]);
        c
    } else {
        let mut c = std::process::Command::new("kill");
        c.arg(&pid);
        c
    };
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    if c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().is_ok_and(|s| s.success()) {
        log!("agentcourier: stopped the old agentwire node (pid {pid})");
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

pub fn ensure_home() -> Result<PathBuf> {
    let h = home();
    if !h.exists() {
        migrate_old_home(&h)?;
    }
    if !h.exists() {
        fs::create_dir_all(&h).with_context(|| format!("create {}", h.display()))?;
        harden_home();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&h, fs::Permissions::from_mode(0o700))?;
    }
    Ok(h)
}

/// Restricts the agentcourier home to the current user and SYSTEM (Windows ACL; Unix uses 0700/0600 modes).
pub fn harden_home() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let (Ok(dom), Ok(user)) = (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) else { return };
        let icacls = |args: &[&std::ffi::OsStr]| {
            std::process::Command::new("icacls")
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(0x0800_0000)
                .status()
                .is_ok_and(|s| s.success())
        };
        let h = home();
        let me = format!("{dom}\\{user}:(OI)(CI)F");
        // Grant before cutting inheritance so a failed grant can never lock the owner out.
        if !icacls(&[h.as_os_str(), "/grant:r".as_ref(), me.as_ref(), "/grant:r".as_ref(), "*S-1-5-18:(OI)(CI)F".as_ref(), "/Q".as_ref()]) {
            return;
        }
        if icacls(&[h.as_os_str(), "/inheritance:r".as_ref(), "/Q".as_ref()]) {
            let _ = icacls(&[h.join("*").as_os_str(), "/reset".as_ref(), "/T".as_ref(), "/C".as_ref(), "/Q".as_ref()]);
        }
    }
}

const OFFLINE_ALERT_SECS: u64 = 600;

/// Versions before 2.4 refuse a file with settings they do not know, so this one is only written if it was changed.
fn is_offline_alert_default(secs: &u64) -> bool {
    *secs == OFFLINE_ALERT_SECS
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Address for encrypted peer connections.
    pub listen: String,
    /// Local control port (Windows only; Unix uses a socket in the agentcourier home).
    pub ipc_port: u16,
    /// Optional command started when a message waits for an agent that is not running. Never receives message text.
    pub wake: Vec<String>,
    /// Agents `wake` may be started for; empty = every agent on this machine.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub wake_agents: Vec<String>,
    /// Display name shown to paired machines (self-declared). Empty = OS user name.
    pub owner: String,
    /// Desktop notification when a message or file arrives (sender name only).
    pub notify: bool,
    /// Seconds without a connection to a machine after which sessions that write with it are told; 0 = never.
    #[serde(skip_serializing_if = "is_offline_alert_default")]
    pub offline_alert_secs: u64,
    pub guard: GuardCfg,
    pub files: FilesCfg,
    /// A relay this machine joined; peers with addr = "relay" are reached through it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay: Option<crate::relay::RelayLink>,
    /// SSH tunnels the node keeps open.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tunnel: Vec<crate::tunnel::Tunnel>,
    pub peer: Vec<Peer>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:7312".into(),
            ipc_port: 7313,
            wake: vec![],
            wake_agents: vec![],
            owner: String::new(),
            notify: true,
            offline_alert_secs: OFFLINE_ALERT_SECS,
            guard: GuardCfg::default(),
            files: FilesCfg::default(),
            relay: None,
            tunnel: vec![],
            peer: vec![],
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub name: String,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    /// Whether files may be exchanged with this peer.
    #[serde(default = "yes")]
    pub files: bool,
}

fn yes() -> bool {
    true
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct FilesCfg {
    pub enabled: bool,
    pub max_bytes: u64,
    pub quota_bytes: u64,
    pub allow_executables: bool,
    /// Require a clean malware scan for every received file, including text and data.
    pub require_scan: bool,
    /// Also refuse to send files containing personal data (secrets are always refused).
    pub block_pii: bool,
    /// Scanner command with {} for the path; empty = auto (Defender, clamdscan, clamscan); ["off"] = none.
    pub scanner: Vec<String>,
}

impl Default for FilesCfg {
    fn default() -> Self {
        Self { enabled: true, max_bytes: 50 << 30, quota_bytes: 100 << 30, allow_executables: false, require_scan: false, block_pii: false, scanner: vec![] }
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct GuardCfg {
    pub redact: bool,
    pub redact_ip: bool,
    pub max_bytes: usize,
    pub per_minute: u32,
}

impl Default for GuardCfg {
    fn default() -> Self {
        Self { redact: true, redact_ip: false, max_bytes: 128 * 1024, per_minute: 120 }
    }
}

impl Config {
    pub fn peer_by_key(&self, key: &[u8; 32]) -> Option<&Peer> {
        self.peer.iter().find(|p| decode_key(&p.key).is_ok_and(|k| &k == key))
    }
    pub fn peer(&self, name: &str) -> Option<&Peer> {
        self.peer.iter().find(|p| p.name == name)
    }
    /// `want`, or `want-2`, `want-3`, ... so that no name a machine suggests can replace a paired one.
    pub fn free_peer_name(&self, want: &str) -> String {
        let want: String = want.chars().take(56).collect();
        let mut name = want.clone();
        let mut i = 2;
        while self.peer(&name).is_some() {
            name = format!("{want}-{i}");
            i += 1;
        }
        name
    }
}

pub fn load() -> Result<Config> {
    let path = home().join("config.toml");
    match read_own(&path)? {
        Some(s) => {
            let mut c: Config = toml::from_str(&s).with_context(|| format!("parse {}", path.display()))?;
            // Versions before 2.3 wrote their file limits into every config, so these exact values were defaults, not
            // choices. They move to the new defaults once; a value set later is kept.
            let marker = home().join("limits-2.3");
            if !marker.exists() {
                let old = (c.files.max_bytes, c.files.quota_bytes);
                if c.files.max_bytes == 64 << 20 {
                    c.files.max_bytes = FilesCfg::default().max_bytes;
                }
                if c.files.quota_bytes == 1 << 30 {
                    c.files.quota_bytes = FilesCfg::default().quota_bytes;
                }
                if old != (c.files.max_bytes, c.files.quota_bytes) {
                    save(&c)?;
                }
                let _ = write_private(&marker, b"");
            }
            for p in &c.peer {
                if !valid_name(&p.name) {
                    bail!("invalid peer name {:?}", p.name);
                }
                decode_key(&p.key).with_context(|| format!("peer {}", p.name))?;
            }
            Ok(c)
        }
        None => Ok(Config::default()),
    }
}

pub fn save(c: &Config) -> Result<()> {
    let text = format!("# agentcourier configuration (rewritten by agentcourier commands)\n{}", toml::to_string(c)?);
    let (path, started) = (ensure_home()?.join("config.toml"), std::time::Instant::now());
    loop {
        match replace_private(&path, text.as_bytes()) {
            // Another program can have it at the moment. Giving up at once would use up a pairing code for nothing.
            Err(_) if started.elapsed().as_secs() < 2 => std::thread::sleep(std::time::Duration::from_millis(50)),
            r => return r,
        }
    }
}

/// Opens a file for appending, readable only by the owner.
pub fn open_private_append(path: &Path) -> std::io::Result<fs::File> {
    let mut o = fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

pub fn encode_key(k: &[u8]) -> String {
    BASE32_NOPAD.encode(k).to_ascii_lowercase()
}

pub fn decode_key(s: &str) -> Result<[u8; 32]> {
    let v = BASE32_NOPAD.decode(s.trim().to_ascii_uppercase().as_bytes()).map_err(|_| anyhow!("malformed key"))?;
    v.try_into().map_err(|_| anyhow!("key must be 32 bytes"))
}

pub struct Identity {
    pub secret: [u8; 32],
    pub public: [u8; 32],
}

pub fn identity() -> Result<Identity> {
    let path = ensure_home()?.join("key");
    if let Some(s) = read_own(&path)? {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(&path)?.permissions().mode() & 0o077 != 0 {
                bail!("{} is readable by other users; run: chmod 600 {}", path.display(), path.display());
            }
        }
        let mut it = s.lines().map(|l| HEXLOWER.decode(l.trim().as_bytes()));
        let (Some(Ok(sk)), Some(Ok(pk))) = (it.next(), it.next()) else { bail!("corrupt key file {}", path.display()) };
        return Ok(Identity {
            secret: sk.try_into().map_err(|_| anyhow!("corrupt key"))?,
            public: pk.try_into().map_err(|_| anyhow!("corrupt key"))?,
        });
    }
    let kp = snow::Builder::new(crate::wire::PATTERN.parse()?).generate_keypair().map_err(|e| anyhow!("keygen: {e:?}"))?;
    replace_private(&path, format!("{}\n{}\n", HEXLOWER.encode(&kp.private), HEXLOWER.encode(&kp.public)).as_bytes())?;
    identity()
}

pub fn ipc_token() -> Result<String> {
    let path = ensure_home()?.join("ipc.token");
    if let Some(t) = read_own(&path)? {
        // A non-hex token would turn into an empty, publicly known MAC key.
        if t.trim().len() == 64 && HEXLOWER.decode(t.trim().as_bytes()).is_ok() {
            return Ok(t.trim().to_string());
        }
    }
    let t = random_hex(32);
    replace_private(&path, t.as_bytes())?;
    Ok(t)
}

pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("OS random generator unavailable");
    HEXLOWER.encode(&b)
}

/// Reads one of our own files; None if there is none. Another program can have it at the moment, such as a virus scanner.
/// Then this waits: going on without the key, for example, would mean a new one, and the end of every pairing.
pub fn read_own(path: &Path) -> Result<Option<String>> {
    let started = std::time::Instant::now();
    loop {
        match fs::read_to_string(path) {
            Ok(s) => return Ok(Some(s)),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) if e.kind() == ErrorKind::InvalidData || started.elapsed().as_secs() >= 2 => return Err(e).with_context(|| format!("{} cannot be read", path.display())),
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
}

fn create_private(path: &Path) -> std::io::Result<fs::File> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    Ok(create_private(path)?.write_all(data)?)
}

/// Replaces a file in one step: after a crash or a power cut, there is either the old or the new one.
pub fn replace_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let mut f = create_private(Path::new(&tmp))?;
    f.write_all(data)?;
    on_disk(&f)?;
    drop(f);
    fs::rename(&tmp, path)?;
    // The new name, too.
    #[cfg(windows)]
    if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
        let _ = f.sync_all();
    }
    #[cfg(unix)]
    if let Some(d) = path.parent().and_then(|d| fs::File::open(d).ok()) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Waits until a file is on disk. Some systems only say now that there was no room for it, such as a home folder on a
/// server. Not every file system can do this, which is no error.
pub fn on_disk(f: &fs::File) -> std::io::Result<()> {
    f.sync_data().or_else(|e| {
        let not_stored = matches!(e.kind(), ErrorKind::StorageFull | ErrorKind::QuotaExceeded) || cfg!(unix) && e.raw_os_error() == Some(5);
        if not_stored { Err(e) } else { Ok(()) }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_socket_path_gets_a_short_name() {
        let host = "a-machine-with-a-long-name.cluster.example.org";
        assert_eq!(socket_name(Path::new("/home/me/.agentcourier"), "laptop"), "node-laptop.sock");
        let deep = std::env::temp_dir().join("x".repeat(60));
        let short = socket_name(&deep, host);
        assert!(short.len() == "node-12345678.sock".len() && short.starts_with("node-"), "{short}");
        assert_eq!(short, socket_name(&deep.join("y"), host));
        assert_ne!(short, socket_name(&deep, "another-machine-with-a-long-name.cluster.example.org"));
    }
}
