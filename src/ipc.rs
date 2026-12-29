//! Client side of the local control connection (used by `agentcourier mcp` and the CLI).
use crate::config;
use crate::node::{LINE_MAX, LOG_MAX, ct_eq, mac, read_json};
use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Value>>>>;

/// How long a node that ends at once is started again: its port may have belonged to one that was just ending.
const START_AGAIN: Duration = Duration::from_secs(3);
/// How long a new node may take. Longer than it waits for its state file (see `load_state` in node.rs).
const START_WAIT: Duration = Duration::from_secs(12);

/// Marks an error: the node ended before it answered, so nobody knows whether it did what was asked.
#[derive(Debug)]
pub struct Closed;

impl std::fmt::Display for Closed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("agentcourier ended on this machine before it answered; try again")
    }
}

impl std::error::Error for Closed {}

/// Asks again if the node ended before it answered; connecting starts the next one. Only for requests that may be repeated:
/// a message or file needs the same id every time (see `send` in node.rs).
pub async fn insist<T, F: Future<Output = Result<T>>>(ask: impl Fn() -> F) -> Result<T> {
    for _ in 0..5 {
        match ask().await {
            Err(e) if e.is::<Closed>() => tokio::time::sleep(Duration::from_millis(200)).await,
            r => return r,
        }
    }
    ask().await.map_err(|e| if e.is::<Closed>() { anyhow!("{e}. The reason may be at the end of {}", log_file().display()) } else { e })
}

pub struct Client {
    out: mpsc::UnboundedSender<String>,
    pending: Pending,
    rid: AtomicU64,
    dead: Arc<AtomicBool>,
    reader: tokio::task::JoinHandle<()>,
    /// The node knows the id of a message or file, so it can be asked twice (see `send`).
    ids: bool,
    pub agent: String,
}

impl Drop for Client {
    // Both halves must go for the socket to close and the node to release this session's name.
    fn drop(&mut self) {
        self.reader.abort();
    }
}

#[cfg(unix)]
type Stream = tokio::net::UnixStream;
#[cfg(windows)]
type Stream = tokio::net::TcpStream;

#[cfg(unix)]
async fn dial() -> Result<Stream> {
    let own = Stream::connect(config::socket_path(&config::hostname())).await;
    match config::node_elsewhere() {
        // This machine can have had another name when the node started. One that really runs elsewhere does not answer here.
        Some(h) if own.is_err() => Ok(Stream::connect(config::socket_path(&h)).await?),
        _ => Ok(own?),
    }
}

#[cfg(windows)]
async fn dial() -> Result<Stream> {
    Ok(Stream::connect(("127.0.0.1", config::load()?.ipc_port)).await?)
}

/// A node that runs takes the connection at once, while Windows needs two seconds to say that there is none.
async fn dial_soon() -> Result<Stream> {
    tokio::time::timeout(Duration::from_millis(300), dial()).await.unwrap_or_else(|_| Err(anyhow!("no answer")))
}

/// Connects to the node, and starts it if it does not run.
async fn dial_or_start() -> Result<Stream> {
    if let Ok(s) = dial_soon().await {
        return Ok(s);
    }
    if let Some(h) = config::node_elsewhere() {
        bail!(elsewhere(&h));
    }
    let started = Instant::now();
    let ((mut child, mut log), mut tries) = (spawn_node()?, 1);
    loop {
        tokio::time::sleep(Duration::from_millis(100 * tries)).await;
        // Asked before dialing: if it ended because another session's node was faster, that one answers.
        let ended = matches!(child.try_wait(), Ok(Some(_)));
        let e = match dial_soon().await {
            Ok(s) => {
                // Without this it would stay in the list of processes after its end, as if it still ran.
                #[cfg(unix)]
                std::thread::spawn(move || child.wait());
                return Ok(s);
            }
            Err(e) => e,
        };
        if started.elapsed() > START_WAIT {
            bail!(not_there(&e));
        }
        // Another one can be there that is not ready yet.
        if ended && !config::node_here() {
            if started.elapsed() > START_AGAIN {
                bail!("agentcourier node could not start: {}", last_words(log));
            }
            ((child, log), tries) = (spawn_node()?, tries + 1);
        }
    }
}

fn elsewhere(host: &str) -> String {
    format!("agentcourier runs on {host}, which shares this home folder with {}; start this agent on {host} (e.g. ssh {host})", config::hostname())
}

fn not_there(e: &anyhow::Error) -> String {
    config::node_elsewhere().map_or_else(|| format!("agentcourier node not reachable ({e:#}); see {}", log_file().display()), |h| elsewhere(&h))
}

fn log_file() -> PathBuf {
    config::home().join("node.log")
}

/// Why a node that was just started has ended. `from`: the length of the log before.
fn last_words(from: u64) -> String {
    let log = std::fs::read(log_file()).unwrap_or_default();
    let new = String::from_utf8_lossy(log.get(from as usize..).unwrap_or_default()).into_owned();
    // An error can have several lines, such as one in config.toml.
    let why: String = new.rsplit("agentcourier: ").next().unwrap_or("").trim().chars().take(1000).collect();
    if why.is_empty() { format!("it wrote no reason into {} (is the disk full?)", log_file().display()) } else { why }
}

/// Starts a node. Returns the length of its log, too.
fn spawn_node() -> Result<(std::process::Child, u64)> {
    config::ensure_home()?;
    if std::fs::metadata(log_file()).is_ok_and(|m| m.len() > LOG_MAX) {
        let _ = std::fs::rename(log_file(), log_file().with_extension("log.1"));
    }
    let log = config::open_private_append(&log_file())?;
    let before = log.metadata().map_or(0, |m| m.len());
    let mut c = std::process::Command::new(std::env::current_exe()?);
    c.arg("node").stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(log);
    if let Some(h) = config::custom_home() {
        c.env("AGENTCOURIER_HOME", h);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        unsafe extern "system" {
            fn GetStdHandle(n: u32) -> isize;
            fn SetHandleInformation(h: isize, mask: u32, flags: u32) -> i32;
        }
        // The long-lived node must not inherit our stdio pipes, or the MCP client never sees them close.
        for n in [-10i32, -11, -12] {
            unsafe {
                let h = GetStdHandle(n as u32);
                if h != 0 && h != -1 {
                    SetHandleInformation(h, 1, 0);
                }
            }
        }
        const NO_WINDOW: u32 = 0x0800_0000;
        const NEW_GROUP: u32 = 0x0000_0200;
        const BREAKAWAY: u32 = 0x0100_0000;
        // Leave the client's job object so closing the editor does not kill the node.
        if let Ok(child) = c.creation_flags(NO_WINDOW | NEW_GROUP | BREAKAWAY).spawn() {
            return Ok((child, before));
        }
        c.creation_flags(NO_WINDOW | NEW_GROUP);
    }
    Ok((c.spawn()?, before))
}

impl Client {
    /// `mode`: "push" (events streamed), "pull" (read via inbox), "none" (send only, not registered).
    /// `exact`: fail if `agent` is in use instead of registering as `agent-2`, `agent-3`, ...
    /// Client and node prove knowledge of the local token to each other without sending it.
    pub async fn connect(
        agent: &str,
        mode: &str,
        exact: bool,
        root: Option<&str>,
        about: Option<&str>,
        events: Option<mpsc::UnboundedSender<Value>>,
        autostart: bool,
    ) -> Result<Client> {
        Self::connect_as(agent, mode, exact, root, about, events, autostart, Value::Null).await
    }

    /// `client`: which program this session belongs to, for the local node only (see `Who` in node.rs).
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_as(
        agent: &str,
        mode: &str,
        exact: bool,
        root: Option<&str>,
        about: Option<&str>,
        events: Option<mpsc::UnboundedSender<Value>>,
        autostart: bool,
        client: Value,
    ) -> Result<Client> {
        let s = if autostart { dial_or_start().await? } else { dial().await.map_err(|e| anyhow!(not_there(&e)))? };
        Self::start(s, agent, mode, exact, root, about, events, client).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static>(
        s: S,
        agent: &str,
        mode: &str,
        exact: bool,
        root: Option<&str>,
        about: Option<&str>,
        events: Option<mpsc::UnboundedSender<Value>>,
        client: Value,
    ) -> Result<Client> {
        let Some(token) = config::read_own(&config::home().join("ipc.token"))? else { bail!("ipc.token is missing in {}", config::home().display()) };
        let token = token.trim().to_string();
        let (r, mut w) = tokio::io::split(s);
        let mut r = BufReader::new(r);
        let challenge = match tokio::time::timeout(Duration::from_secs(10), read_json(&mut r)).await {
            Ok(Ok(Some(v))) => v["challenge"].as_str().unwrap_or("").to_string(),
            Ok(Err(e)) if !e.is::<std::io::Error>() => bail!("the process on the agentcourier port is not your node"),
            Ok(_) => return Err(Closed.into()),
            Err(_) => bail!("agentcourier node did not answer"),
        };
        if challenge.len() != 32 {
            bail!("agentcourier node sent an invalid challenge");
        }
        let nonce = config::random_hex(16);
        let (out, mut out_rx) = mpsc::unbounded_channel::<String>();
        let pending: Pending = Arc::default();
        let dead = Arc::new(AtomicBool::new(false));
        tokio::spawn(async move {
            while let Some(l) = out_rx.recv().await {
                if w.write_all(l.as_bytes()).await.is_err() {
                    break;
                }
            }
        });
        let (p, d) = (pending.clone(), dead.clone());
        let reader = tokio::spawn(async move {
            while let Ok(Some(v)) = read_json(&mut r).await {
                if v.get("ev").is_some() {
                    if let Some(e) = &events {
                        let _ = e.send(v);
                    }
                } else if let Some(tx) = v["rid"].as_u64().and_then(|rid| p.lock().unwrap().remove(&rid)) {
                    let _ = tx.send(v);
                }
            }
            d.store(true, Ordering::Relaxed);
            p.lock().unwrap().clear();
        });
        let mut c = Client { out, pending, rid: AtomicU64::new(1), dead, reader, ids: false, agent: String::new() };
        let proof = mac(&token, &["client", &challenge, &nonce]);
        let hello = c.call(json!({"op": "hello", "agent": agent, "mode": mode, "exact": exact, "root": root, "about": about, "client": client, "nonce": nonce, "proof": proof})).await?;
        // Reject an impostor that grabbed the port: only the real node knows the token.
        if !hello["proof"].as_str().is_some_and(|p| ct_eq(p, &mac(&token, &["node", &challenge, &nonce]))) {
            bail!("the process on the agentcourier port is not your node");
        }
        c.ids = hello["ids"] == true;
        c.agent = hello["agent"].as_str().unwrap_or(agent).to_string();
        Ok(c)
    }

    pub fn alive(&self) -> bool {
        !self.dead.load(Ordering::Relaxed) && !self.out.is_closed()
    }

    /// Versions before per-host sockets listened on node.sock; such a node would block the peer port forever.
    #[cfg(unix)]
    pub async fn stop_outdated_node() {
        let legacy = config::home().join("node.sock");
        let Ok(s) = tokio::net::UnixStream::connect(&legacy).await else { return };
        if let Ok(c) = Self::start(s, "cli", "none", false, None, None, None, Value::Null).await {
            if c.call(json!({"op": "stop"})).await.is_ok() {
                log!("agentcourier: stopped an outdated node from a previous version");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        let _ = std::fs::remove_file(legacy);
    }

    pub async fn call(&self, req: Value) -> Result<Value> {
        Self::answer(self.ask(req)?.await)
    }

    /// Sends a message or file. If the node ends before it answers, `insist` asks the next one, with the same id. A node that
    /// does not know ids (before 2.4) would send it a second time.
    pub async fn send(&self, req: Value) -> Result<Value> {
        self.call(req).await.map_err(|e| match e.is::<Closed>() && !self.ids {
            true => anyhow!("agentcourier ended on this machine before it answered, so this may have been sent or not. Ask the other agent before you send it again"),
            false => e,
        })
    }

    /// Sends a request that needs no answer. It takes effect before any later one.
    pub fn post(&self, req: Value) {
        let _ = self.out.send(format!("{req}\n"));
    }

    /// Sends a request. What comes out of the returned end goes through `answer`.
    pub fn ask(&self, mut req: Value) -> Result<oneshot::Receiver<Value>> {
        let rid = self.rid.fetch_add(1, Ordering::Relaxed);
        req["rid"] = rid.into();
        let line = format!("{req}\n");
        // The node would end the connection.
        if line.len() as u64 > LINE_MAX {
            bail!("the text is too long; send it as a file");
        }
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(rid, tx);
        // A connection that ended has dropped its pending requests already; one added after that would wait forever.
        if !self.alive() || self.out.send(line).is_err() {
            self.pending.lock().unwrap().remove(&rid);
            return Err(Closed.into());
        }
        Ok(rx)
    }

    pub fn answer(v: std::result::Result<Value, oneshot::error::RecvError>) -> Result<Value> {
        let mut v = v.map_err(|_| Closed)?;
        if v["ok"].as_bool() != Some(true) {
            bail!("{}", v["error"].as_str().unwrap_or("request failed"));
        }
        if let Some(o) = v.as_object_mut() {
            o.remove("rid");
            o.remove("ok");
        }
        Ok(v)
    }
}
