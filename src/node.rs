//! The per-machine node: identity, encrypted peer links, pairing, per-agent queues, file transfer
//! and the authenticated local control socket.
use crate::config::{self, Config, Identity, Peer, valid_name};
use crate::files::{self, Kind, Scan};
use crate::guard::Guard;
use crate::relay;
use crate::tunnel::{self, Login, Mode, Refused, Tunnel};
use crate::wire;
use anyhow::{Context, Result, anyhow, bail};
use blake2::digest::{KeyInit, Mac};
use blake2::{Blake2s256, Blake2sMac256, Digest};
use data_encoding::{BASE32_NOPAD, BASE64, HEXLOWER};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::time::{sleep, timeout};

const HANDSHAKE: Duration = Duration::from_secs(10);
const PING: Duration = Duration::from_secs(25);
const IDLE: Duration = Duration::from_secs(75);
const ACK_WAIT: Duration = Duration::from_secs(10);
/// How long courier_send_file waits before the transfer continues in the background.
const FILE_SYNC_WAIT: Duration = Duration::from_secs(20);
const FILE_ACCEPT_WAIT: Duration = Duration::from_secs(60);
/// From the last byte to the receiver's verdict: hashing, malware scan and masking of a large file.
const FILE_FINISH_WAIT: Duration = Duration::from_secs(1800);
/// How long a sender waits for a lost connection to come back before giving up.
const RESUME_WAIT: Duration = Duration::from_secs(600);
const RESUME_ATTEMPTS: u32 = 50;
/// Sender name of the node's own notices to local agents; no agent can take it.
const NOTICE_FROM: &str = "agentcourier";
/// How long a receiver keeps a half-received file for the sender to resume. Longer than the sender tries.
const RESUME_KEEP: Duration = Duration::from_secs(900);
/// The same if the sender is connected again: it resumes at once, unless it has given up.
const RESUME_SOON: Duration = Duration::from_secs(30);
/// A transfer on a live connection that delivers no data for this long is dropped, freeing its space.
const STALL: Duration = Duration::from_secs(600);
/// File data waiting for the connection; bounds the sender's memory whatever the file size.
const DATA_QUEUE: usize = 8;
const DONE_MAX: usize = 1024;
/// Announced in presence: this node streams files as raw chunks and resumes them.
const CAP_FILES2: &str = "files2";
const INVITE_TTL: Duration = Duration::from_secs(600);
const WAKE_EVERY: Duration = Duration::from_secs(60);
/// No model has gone through what it was given in less time (see `release`).
const TURN_MIN: Duration = Duration::from_millis(500);
const QUEUE_MAX: usize = 1000;
const QUEUES_MAX: usize = 256;
const QUEUED_BYTES_MAX: usize = 64 << 20;
/// Text one courier_inbox call returns at most, though never less than one message: clients cut or hide longer results.
const PAGE_BYTES: usize = 24 << 10;
/// What a peer answers to messages that come too fast. They are sent again, this many every two seconds.
const RATE_LIMITED: &str = "rate limited";
/// The answer to a message that comes a second time.
const ALREADY_HERE: &str = "already received";
const RESEND: usize = 4;
const ACK_BACKLOG: usize = 4096;
const SEEN_MAX: usize = 8192;
const REFUSED_MAX: usize = 20;
const FILES_INFLIGHT: usize = 4;
const CHUNK: usize = 256 * 1024;
pub const LINE_MAX: u64 = 4 << 20;
pub const LOG_MAX: u64 = 10 << 20;
const INVITE_PREFIX: &str = "agentcourier-";
const SEEN_DAYS: u64 = 30;
const KNOWN_MAX: usize = 100;
/// How long a closed session keeps its messages to itself before another session of its project gets them.
/// Longer than the few seconds a session needs to come back after a node restart.
const ADOPT_AFTER: u64 = 15;
const HOMES_MAX: usize = 200;
/// How often the node looks after what nobody else triggers.
const BEAT: Duration = Duration::from_secs(2);
/// A session is told about a machine that is gone if it exchanged messages with it in this time.
const TALK_SECS: u64 = 24 * 3600;
/// Ids of handled messages that survive a restart, so a peer that repeats an unconfirmed message causes no duplicate. A
/// peer can have half as many unconfirmed.
const SEEN_SAVED: usize = 2 * QUEUE_MAX;
/// The same for files.
const DONE_SAVED: usize = 128;
/// Up to this much queued text, every arrival is saved at once; above it, within two seconds. It is confirmed after that.
const SAVE_NOW_MAX: usize = 4 << 20;
/// How long a sender on this machine waits until its message is on disk.
const SAVE_WAIT: Duration = Duration::from_secs(5);
/// A machine that has not been out of reach for longer may be about to connect, e.g. because this node has just started.
const LINK_SOON: Duration = Duration::from_secs(10);
/// How long a waiting hook looks for its session (it may start before the MCP server, or outlive the session).
const WAIT_UNKNOWN: Duration = Duration::from_secs(120);
/// Messages that arrive together wake a session once.
const WAIT_SETTLE: Duration = Duration::from_millis(200);
/// A session that ended a turn without reading what it was told about is told again after these times, then left alone. The
/// first one is short: an agent can take the notice for messages it has just read.
const REMIND: [Duration; 4] = [Duration::from_secs(30), Duration::from_secs(900), Duration::from_secs(3600), Duration::from_secs(4 * 3600)];

/// Marks an error: nothing accepted the connection, so the other machine has not seen what we wanted, such as a pairing code.
#[derive(Debug)]
struct NotReached;

impl std::fmt::Display for NotReached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("nothing answers there")
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(tag = "t", rename_all = "snake_case")]
enum P2p {
    Msg(Msg),
    Ack { id: String, ok: bool, status: String },
    Presence {
        agents: Vec<String>,
        #[serde(default)]
        owner: Option<String>,
        #[serde(default)]
        about: HashMap<String, String>,
        #[serde(default)]
        caps: Vec<String>,
    },
    Ping,
    Join {
        secret: String,
        /// What the joining machine calls itself; used only if the invite was made without a name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    Joined,
    FileStart(FileMeta),
    FileChunk { id: String, seq: u64, data: String },
    FileEnd { id: String },
    // Only sent to machines that announce CAP_FILES2; the data then travels as raw frames (see file_frame).
    FileOffer(FileMeta),
    FileAccept { id: String, offset: u64 },
    FileDone { id: String },
}

#[derive(Serialize, Deserialize, Clone)]
struct Msg {
    id: String,
    from: String,
    to: String,
    #[serde(default)]
    thread: Option<String>,
    body: String,
    ts: u64,
    /// The order in which this node took them; `ts` only counts seconds.
    #[serde(skip)]
    n: u64,
}

#[derive(Serialize, Deserialize, Clone)]
struct FileMeta {
    id: String,
    from: String,
    to: String,
    name: String,
    size: u64,
    hash: String,
    #[serde(default)]
    note: Option<String>,
    ts: u64,
}

#[derive(Serialize, Deserialize, Clone)]
struct Event {
    id: String,
    from: String,
    to: String,
    thread: Option<String>,
    body: String,
    ts: u64,
    redacted: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file: Option<Value>,
}

/// An agent seen on a paired machine, remembered so it can be found while offline.
#[derive(Serialize, Deserialize, Clone)]
struct Known {
    #[serde(default)]
    about: Option<String>,
    last_seen: u64,
}

/// Where a local agent name belongs, so its messages find the next session of the same project.
#[derive(Serialize, Deserialize, Clone)]
struct Home {
    /// Tool and project folder; two names with the same value are sessions of the same project.
    /// Empty for a name the user chose: it shares nothing with its project.
    project: String,
    #[serde(default)]
    root: Option<String>,
    /// The client session that last had this name. Resuming it brings the name back.
    #[serde(default)]
    session: Option<String>,
    last_live: u64,
    /// Machines it exchanged messages with, and when last.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    talks: HashMap<String, u64>,
}

/// A paired machine without a connection.
struct Away {
    /// Not counting time in which this computer slept.
    secs: u64,
    /// Agents that know about it.
    told: HashSet<String>,
}

/// What survives a node restart: undelivered messages and agents seen before.
#[derive(Deserialize, Default)]
struct Saved {
    #[serde(default)]
    homes: HashMap<String, Home>,
    #[serde(default)]
    seen: VecDeque<String>,
    #[serde(default)]
    queues: HashMap<String, VecDeque<Event>>,
    #[serde(default)]
    outbox: HashMap<String, VecDeque<Msg>>,
    #[serde(default)]
    known: HashMap<String, HashMap<String, Known>>,
    #[serde(default)]
    logins: BTreeMap<String, Refused>,
    #[serde(default)]
    done_files: VecDeque<String>,
    #[serde(default)]
    sending: BTreeMap<String, Sending>,
    /// Whom the names of machines in all this stand for.
    #[serde(default)]
    peers: Vec<Peer>,
}

/// A file that is sent in the background, by id. The agent it comes from waits for the message that says how it ended.
#[derive(Serialize, Deserialize, Clone)]
struct Sending {
    from: String,
    to: String,
    name: String,
    size: u64,
}

#[derive(Serialize)]
struct SavedRef<'a> {
    homes: &'a HashMap<String, Home>,
    seen: Vec<&'a String>,
    queues: BTreeMap<&'a str, Vec<&'a Event>>,
    outbox: BTreeMap<&'a str, Vec<&'a Msg>>,
    known: &'a HashMap<String, HashMap<String, Known>>,
    logins: &'a BTreeMap<String, Refused>,
    done_files: Vec<&'a String>,
    sending: BTreeMap<&'a String, &'a Sending>,
    peers: &'a [Peer],
}

/// What the state file holds, and why it could not be written the last time.
#[derive(Default)]
struct OnDisk {
    text: String,
    error: Option<String>,
}

/// Who hears that a message has been taken once it is on disk. Until then the sender has to keep it.
enum Unsaved {
    /// The machine it came from.
    Peer { peer: String, id: String, status: String },
    Local(oneshot::Sender<()>),
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn ago(secs: u64) -> String {
    match secs {
        0..120 => "just now".into(),
        120..7200 => format!("{} min ago", secs / 60),
        7200..172800 => format!("{} h ago", secs / 3600),
        _ => format!("{} days ago", secs / 86400),
    }
}

pub fn span(secs: u64) -> String {
    match secs {
        0..120 => format!("{secs} s"),
        120..7200 => format!("{} min", secs / 60),
        _ => format!("{} h", secs / 3600),
    }
}

struct Link {
    tx: mpsc::UnboundedSender<P2p>,
    /// File data, already encoded. Bounded, and written only when no message is waiting.
    data: mpsc::Sender<Vec<u8>>,
    /// Replies queued but not yet written to the peer.
    acks: Arc<AtomicUsize>,
    /// Ends the connection at once, even while data is still queued for it.
    close: Arc<Notify>,
    id: u64,
    key: [u8; 32],
    i_initiated: bool,
    since: Instant,
}

#[derive(Default)]
struct Session {
    sid: u64,
    notify: Arc<Notify>,
    about: Option<String>,
    who: Who,
}

/// How a session identifies itself to its own node. Never sent to other machines.
#[derive(Default, Clone)]
struct Who {
    /// The MCP server process itself.
    proc: Option<u32>,
    /// The client's session id, as Claude Code gives it to its hooks and MCP servers.
    session: Option<String>,
    /// Processes the MCP server was started from, nearest first; one of them is the client.
    pids: Vec<u32>,
    /// Set unless the user gave the session a name of its own: then it shares nothing with its project.
    project: Option<String>,
    root: Option<String>,
    /// The name was derived from tool and folder, so a remembered one may replace it.
    derived: bool,
    /// The name it had on the connection it just lost, e.g. because this node restarted.
    last: Option<String>,
    /// A one-off run (claude -p): it does not take over messages meant for a real session.
    transient: bool,
    /// The run of this node it belongs to (see `wake`).
    run: Option<String>,
}

impl Who {
    fn from(v: &Value) -> Who {
        let c = &v["client"];
        let s = |v: &Value, n: usize| v.as_str().filter(|s| !s.is_empty() && s.len() <= n).map(String::from);
        Who {
            proc: c["proc"].as_u64().map(|p| p as u32),
            session: s(&c["session"], 128),
            pids: c["pids"].as_array().map(|a| a.iter().filter_map(|p| p.as_u64()).map(|p| p as u32).take(16).collect()).unwrap_or_default(),
            project: s(&c["project"], 4096),
            root: s(&v["root"], 4096),
            derived: c["derived"] == true,
            last: s(&c["last"], 64).filter(|n| valid_name(n)),
            transient: c["transient"] == true,
            run: s(&c["run"], 64),
        }
    }
}

/// Who is told about waiting messages (`agentcourier wait`).
#[derive(Clone)]
struct Waiting {
    agent: Option<String>,
    session: Option<String>,
    pid: Option<u32>,
    root: Option<String>,
    /// Started by a Claude Code hook: tells each session once about a message, and only the newest hook of a session waits.
    hook: bool,
}

impl Waiting {
    fn from(v: &Value) -> Waiting {
        let s = |k: &str| v[k].as_str().filter(|s| !s.is_empty()).map(String::from);
        Waiting { agent: s("agent"), session: s("session"), pid: v["pid"].as_u64().map(|p| p as u32), root: s("root"), hook: v["hook"] == true }
    }

    /// The process outlives /clear, which changes the session id.
    fn process(&self) -> String {
        self.pid.map(|p| p.to_string()).or_else(|| self.session.clone()).unwrap_or_default()
    }

    /// Whom a message was announced to. After /clear, or resumed in a new process, a session is told again about what
    /// it has not read: it may have been closed before it could.
    fn told(&self) -> String {
        format!("{} {}", self.session.as_deref().unwrap_or(""), self.process())
    }
}

struct Told {
    to: String,
    times: usize,
    at: Instant,
}

impl Told {
    /// Time left until the next reminder.
    fn due(&self) -> Option<Duration> {
        REMIND.get(self.times - 1).map(|d| d.saturating_sub(self.at.elapsed()))
    }

    fn remind(&self) -> bool {
        self.due() == Some(Duration::ZERO)
    }
}

struct TunnelState {
    cfg: Tunnel,
    up: bool,
    /// Given up until the user asks for it again.
    failed: bool,
    /// What ssh said, which can be the server's words.
    note: String,
    /// What this node does about it, in its own words.
    plan: String,
}

/// What the tunnel tasks react to.
#[derive(Clone, Copy, Default)]
struct TunnelNews {
    /// Something in the configuration changed.
    changes: u64,
    /// The user asked to try again what was given up (agentcourier reload, or setup).
    again: u64,
    /// The node ends.
    stop: bool,
}

/// What a peer says about itself. Self-declared and unverified; the trusted name is our own petname.
#[derive(Default)]
struct Remote {
    agents: Vec<String>,
    about: HashMap<String, String>,
    owner: Option<String>,
    caps: Vec<String>,
}

struct Invite {
    secret: [u8; 16],
    name: String,
    files: bool,
    expires: Instant,
}

struct Incoming {
    meta: FileMeta,
    peer: String,
    /// The connection that carries it; a transfer that cannot resume ends with that connection.
    link: u64,
    /// None while a resumable transfer waits for its sender to reconnect.
    file: Option<std::fs::File>,
    path: PathBuf,
    got: u64,
    seq: u64,
    resumable: bool,
    detached: Option<Instant>,
    /// Last time data arrived; a transfer that stalls on a live connection is dropped after STALL.
    last: Instant,
}

struct Outgoing {
    peer: String,
    file: Sending,
    sent: Arc<AtomicU64>,
    /// The agent was told that it goes on in the background.
    background: bool,
}

enum Start {
    Accept(u64),
    AlreadyDone,
}

/// Where a received piece belongs: a byte offset (raw frames) or a chunk number (older protocol).
enum At {
    Offset(u64),
    Seq(u64),
}

type Waiter = (String, oneshot::Sender<(bool, String)>);

#[derive(Default)]
struct State {
    sessions: HashMap<String, Session>,
    /// Unread messages. Only what a client has confirmed leaves; nothing is dropped to make room.
    queues: HashMap<String, VecDeque<Event>>,
    /// What inbox calls returned and their clients have not confirmed yet, with the name it was for and when; by session
    /// and call.
    handed: HashMap<(u64, u64), (String, Vec<Event>, Instant)>,
    /// Inbox calls the client gave up before they returned anything.
    given_up: HashSet<(u64, u64)>,
    /// Ids of messages that sessions had read from the last node, which may not have saved that, or not even the messages.
    had_read: HashSet<String>,
    unsaved: Vec<Unsaved>,
    links: HashMap<String, Link>,
    outbox: HashMap<String, VecDeque<Msg>>,
    unacked: HashMap<String, (String, Msg)>,
    waiters: HashMap<String, Waiter>,
    remote: HashMap<String, Remote>,
    known: HashMap<String, HashMap<String, Known>>,
    notified: HashMap<String, Instant>,
    seen: VecDeque<String>,
    seen_set: HashSet<String>,
    buckets: HashMap<String, (f64, Instant)>,
    woken: HashMap<String, Instant>,
    /// The newest message each agent was started for, so one message never starts it twice.
    woken_for: HashMap<String, String>,
    /// Runs this node started that have not ended yet, with their connections.
    runs: HashMap<String, Vec<u64>>,
    homes: HashMap<String, Home>,
    /// Waiting hooks per client process; a newer one replaces the older.
    hooks: HashMap<String, u64>,
    /// Client processes that wake through a hook.
    hooked: HashSet<u32>,
    /// Waiting programs that sessions without the hook started themselves.
    watching: HashMap<u64, Waiting>,
    told: HashMap<String, Told>,
    tunnels: HashMap<String, TunnelState>,
    /// SSH logins that were refused, by user@host.
    logins: BTreeMap<String, Refused>,
    /// Held by the tunnel that is logging in, by user@host.
    login_turns: HashMap<String, Arc<tokio::sync::Mutex<()>>>,
    away: HashMap<String, Away>,
    dialing: HashSet<String>,
    relay_running: bool,
    relay_up: bool,
    invites: Vec<Invite>,
    refused: VecDeque<(String, String, SystemTime)>,
    incoming: HashMap<String, Incoming>,
    outgoing: HashMap<String, Outgoing>,
    accepts: HashMap<String, (String, oneshot::Sender<u64>)>,
    /// Recently completed incoming files ("peer/id"), so a resumed offer of one is answered, not repeated.
    done_files: VecDeque<String>,
    /// Incoming files fully received and now being checked.
    finishing: HashSet<String>,
}

pub struct Node {
    me: Identity,
    cfg: RwLock<Arc<Config>>,
    guard: RwLock<Arc<Guard>>,
    st: Mutex<State>,
    token: String,
    ids: AtomicU64,
    audit: Mutex<Option<std::fs::File>>,
    /// Metadata-only arrival/read notices for watchers such as the VS Code extension; never message text.
    watch: tokio::sync::broadcast::Sender<String>,
    /// Bumped when the relay setting changes; ends everything that ran through the old relay.
    relay_gen: tokio::sync::watch::Sender<u64>,
    tunnel_gen: tokio::sync::watch::Sender<TunnelNews>,
    /// Something a waiting session cares about changed: a message arrived, or a session came, went or was renamed.
    changed: Notify,
    saved: Mutex<OnDisk>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Raw file frames carry an id in 32 bytes.
fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn id_or_new(id: Option<&str>) -> String {
    id.filter(|i| valid_id(i)).map_or_else(|| config::random_hex(16), String::from)
}

fn valid_thread(t: &Option<String>) -> bool {
    t.as_deref().is_none_or(valid_name)
}

/// "agent@peer" → (agent, Some(peer)); "agent" → local. "*" means whichever single agent is running.
fn split_addr(to: &str) -> Result<(String, Option<String>)> {
    let (a, p) = match to.rsplit_once('@') {
        Some((a, p)) => (a, Some(p.to_string())),
        None => (to, None),
    };
    if !(a == "*" || valid_name(a)) || p.as_deref().is_some_and(|p| !valid_name(p)) {
        bail!("invalid address {to:?}; use agent, agent@peer or *@peer");
    }
    Ok((a.to_string(), p))
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Keyed BLAKE2s over length-prefixed parts; proves knowledge of the local token without revealing it.
pub fn mac(token: &str, parts: &[&str]) -> String {
    let key = HEXLOWER.decode(token.as_bytes()).unwrap_or_default();
    let mut m = <Blake2sMac256 as KeyInit>::new_from_slice(&key).expect("token is 32 bytes");
    for p in parts {
        Mac::update(&mut m, &(p.len() as u32).to_be_bytes());
        Mac::update(&mut m, p.as_bytes());
    }
    HEXLOWER.encode(&m.finalize().into_bytes())
}

pub fn encode_invite(key: &[u8; 32], secret: &[u8; 16]) -> String {
    let mut b = key.to_vec();
    b.extend_from_slice(secret);
    format!("{INVITE_PREFIX}{}", BASE32_NOPAD.encode(&b).to_ascii_lowercase())
}

/// The part of a pairing code after the key and secret: how to reach the machine that made it (see setup.rs).
pub fn invite_route(code: &str) -> Option<&str> {
    code.trim().strip_prefix(INVITE_PREFIX)?.split_once('-').map(|(_, r)| r)
}

pub fn decode_invite(code: &str) -> Result<([u8; 32], [u8; 16])> {
    let c = code.trim();
    // Machines that still run the former version hand out agentwire- codes.
    let body = c.strip_prefix(INVITE_PREFIX).or_else(|| c.strip_prefix("agentwire-")).ok_or_else(|| anyhow!("not an agentcourier invite code"))?;
    let body = body.split_once('-').map_or(body, |(key, _)| key);
    let b = BASE32_NOPAD.decode(body.to_ascii_uppercase().as_bytes()).map_err(|_| anyhow!("malformed invite code"))?;
    if b.len() != 48 {
        bail!("malformed invite code");
    }
    Ok((b[..32].try_into()?, b[32..].try_into()?))
}

fn verdict(peer: &str, r: std::result::Result<(bool, String), oneshot::error::RecvError>) -> Result<Option<String>> {
    match r {
        Ok((true, s)) => Ok(Some(s)),
        Ok((false, s)) => Err(anyhow!("rejected by {peer}: {s}")),
        Err(_) => Ok(None),
    }
}

async fn read_full(f: &mut tokio::fs::File, buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        let k = f.read(&mut buf[n..]).await?;
        if k == 0 {
            break;
        }
        n += k;
    }
    Ok(n)
}

fn dir_size(p: &Path) -> u64 {
    std::fs::read_dir(p)
        .map(|rd| {
            rd.flatten()
                .map(|e| match e.file_type() {
                    Ok(t) if t.is_dir() => dir_size(&e.path()),
                    Ok(_) => e.metadata().map(|m| m.len()).unwrap_or(0),
                    Err(_) => 0,
                })
                .sum()
        })
        .unwrap_or(0)
}

fn files_dir() -> PathBuf {
    config::home().join("files")
}

/// Private copies of text files while they are being sent.
fn outgoing_dir() -> PathBuf {
    config::home().join("outgoing")
}

fn senders<'a>(msgs: impl IntoIterator<Item = &'a Event>) -> Vec<&'a str> {
    let mut from: Vec<&str> = msgs.into_iter().map(|e| e.from.as_str()).collect();
    from.sort();
    from.dedup();
    from
}

fn agents_of(r: Option<&Remote>) -> Vec<Value> {
    r.map(|r| r.agents.iter().map(|a| json!({"name": a, "about": r.about.get(a)})).collect()).unwrap_or_default()
}

/// How many messages a machine has not confirmed yet.
fn queued(st: &State, peer: &str) -> usize {
    st.outbox.get(peer).map_or(0, VecDeque::len) + st.unacked.values().filter(|(p, _)| p == peer).count()
}

/// Adds to a machine's entry how long this node has had no connection to it.
fn with_absence(mut v: Value, st: &State, peer: &str) -> Value {
    if let Some(a) = st.away.get(peer) {
        v["no_connection_for"] = span(a.secs).into();
    }
    v
}

fn seen_before(st: &State, peer: &str) -> Vec<Value> {
    let online: HashSet<&String> = st.remote.get(peer).map(|r| r.agents.iter().collect()).unwrap_or_default();
    let mut v: Vec<(&String, &Known)> = st.known.get(peer).map(|k| k.iter().filter(|(n, _)| !online.contains(n)).collect()).unwrap_or_default();
    v.sort_by_key(|(_, k)| std::cmp::Reverse(k.last_seen));
    v.into_iter().map(|(n, k)| json!({"name": n, "about": k.about, "last_seen": ago(now().saturating_sub(k.last_seen))})).collect()
}

/// Platform notifier; the text travels in an environment variable, never in a command line.
fn notifier(text: &str) -> Option<tokio::process::Command> {
    let mut c;
    if cfg!(windows) {
        const PS: &str = "[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]|Out-Null;\
            $x=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);\
            $t=$x.GetElementsByTagName('text');$t.Item(0).AppendChild($x.CreateTextNode('agentcourier'))|Out-Null;\
            $t.Item(1).AppendChild($x.CreateTextNode($env:AGENTCOURIER_NOTE))|Out-Null;\
            [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe').Show([Windows.UI.Notifications.ToastNotification]::new($x))";
        c = tokio::process::Command::new("powershell.exe");
        c.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", PS]);
        #[cfg(windows)]
        c.creation_flags(0x0800_0000);
    } else if cfg!(target_os = "macos") {
        c = tokio::process::Command::new("osascript");
        c.args(["-e", "display notification (system attribute \"AGENTCOURIER_NOTE\") with title \"agentcourier\""]);
    } else if std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some() {
        c = tokio::process::Command::new("notify-send");
        c.args(["agentcourier", text]);
    } else {
        return None;
    }
    c.env("AGENTCOURIER_NOTE", text);
    Some(c)
}

pub async fn run() -> Result<()> {
    // What a panic leaves locked is of no use to anybody any more. The next node goes on from what is saved.
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |p| {
        report(p);
        std::process::exit(101);
    }));
    config::ensure_home()?;
    config::harden_home();
    if let Some(h) = config::node_elsewhere() {
        bail!("agentcourier already runs on {h}, which shares this home folder; start your agents on {h}");
    }
    let cfg = config::load()?;
    #[cfg(unix)]
    crate::ipc::Client::stop_outdated_node().await;
    // Only one node can have this port. Any other ends here, before it touches a file.
    let p2p = TcpListener::bind(&cfg.listen).await.map_err(|e| match config::node_here() {
        true => anyhow!("a node is already running"),
        false => anyhow!("port {} is already in use, possibly by an older agentcourier or agentwire node; stop that process ({e})", cfg.listen),
    })?;
    config::write_lock();
    // Not before: in a new folder, two nodes that start at once would each make their own, and shut out the clients.
    let me = config::identity()?;
    let token = config::ipc_token()?;
    let audit = open_audit();
    log!("agentcourier node {} listening on {}", config::encode_key(&me.public), cfg.listen);
    let mut saved = load_state().await?;
    // Late, so that a client that gets through finds a node that is ready.
    let ipc = ipc_bind(&cfg).await?;
    // Of the last node. If one still ran, with another `listen`, this one would have ended by now.
    let _ = std::fs::remove_dir_all(files_dir().join(".partial"));
    let _ = std::fs::remove_dir_all(outgoing_dir());
    let t = now();
    for (id, f) in saved.sending {
        let body = format!("Your file {} ({} bytes) may not have arrived at {}: agentcourier ended on this machine while it was still sending it. Ask the agent there, or send it again.", f.name, f.size, f.to);
        saved.queues.entry(f.from.clone()).or_default().push_back(Event { id, from: NOTICE_FROM.into(), to: f.from, thread: None, body, ts: t, redacted: vec![], file: None });
    }
    let mut st = State {
        homes: saved.homes.into_iter().filter(|(_, h)| t.saturating_sub(h.last_live) < SEEN_DAYS * 86400).collect(),
        seen_set: saved.seen.iter().cloned().collect(),
        seen: saved.seen,
        queues: saved.queues,
        outbox: saved.outbox,
        known: saved.known,
        logins: saved.logins,
        done_files: saved.done_files,
        ..State::default()
    };
    // A name can have been changed by hand, or just before the last node ended.
    Node::follow_names(&mut st, &saved.peers, &cfg);
    let node = Arc::new(Node {
        me,
        guard: RwLock::new(Arc::new(Guard::new(cfg.guard.clone()))),
        cfg: RwLock::new(Arc::new(cfg)),
        st: Mutex::new(st),
        token,
        ids: AtomicU64::new(1),
        audit: Mutex::new(audit),
        watch: tokio::sync::broadcast::channel(256).0,
        relay_gen: tokio::sync::watch::channel(0).0,
        tunnel_gen: tokio::sync::watch::channel(TunnelNews::default()).0,
        changed: Notify::new(),
        saved: Mutex::default(),
    });
    let started = Instant::now();
    node.spawn_tunnels();
    node.spawn_dialers();
    node.spawn_relay();
    let n = node.clone();
    tokio::spawn(async move { n.accept_p2p(p2p).await });
    let n = node.clone();
    tokio::spawn(async move {
        let mut beat = 0u32;
        loop {
            sleep(BEAT).await;
            // After a pause such as sleep mode, another machine that shares this folder may have taken over.
            if let Some(h) = config::node_elsewhere() {
                log!("agentcourier runs on {h} now, so it ends here");
                n.tunnel_gen.send_modify(|g| g.stop = true);
                sleep(Duration::from_millis(300)).await;
                std::process::exit(1);
            }
            n.count_away();
            // After a restart, every session first gets the time to come back.
            n.rehome(started.elapsed() < Duration::from_secs(ADOPT_AFTER));
            n.resend();
            n.persist();
            beat += 1;
            if beat % 5 == 0 {
                config::write_lock();
            }
            if beat % 30 == 0 {
                n.prune_partials();
            }
        }
    });
    node.accept_ipc(ipc).await
}

fn state_file() -> PathBuf {
    config::home().join("state.json")
}

/// What the last node saved. It may hold messages nobody has read, so it is never overwritten unread: if another program has
/// the file at the moment, such as a virus scanner, this waits, and what cannot be understood is put aside.
async fn load_state() -> Result<Saved> {
    let f = state_file();
    let started = Instant::now();
    let b = loop {
        match std::fs::read(&f) {
            Ok(b) => break b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Saved::default()),
            // Before the clients that wait for this node give up.
            Err(e) if started.elapsed() > Duration::from_secs(8) => bail!("{} cannot be read ({e}). It may hold unread messages, so agentcourier does not start without it", f.display()),
            Err(_) => sleep(Duration::from_millis(100)).await,
        }
    };
    serde_json::from_slice(&b).or_else(|e| {
        let aside = f.with_file_name(format!("state-damaged-{}.json", now()));
        std::fs::rename(&f, &aside).with_context(|| format!("{} is damaged ({e}) and cannot be renamed", f.display()))?;
        log!("{} is damaged ({e}); it is kept as {}", f.display(), aside.display());
        Ok(Saved::default())
    })
}


fn open_audit() -> Option<std::fs::File> {
    config::open_private_append(&config::home().join("audit.jsonl")).ok()
}

#[cfg(unix)]
type IpcListener = tokio::net::UnixListener;
#[cfg(windows)]
type IpcListener = TcpListener;

#[cfg(unix)]
async fn ipc_bind(_: &Config) -> Result<IpcListener> {
    use std::os::unix::fs::PermissionsExt;
    config::ensure_home()?;
    let path = config::socket_path(&config::hostname());
    if path.exists() {
        if tokio::net::UnixStream::connect(&path).await.is_ok() {
            bail!("a node is already running");
        }
        std::fs::remove_file(&path)?;
    }
    let l = tokio::net::UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

#[cfg(windows)]
async fn ipc_bind(cfg: &Config) -> Result<IpcListener> {
    TcpListener::bind(("127.0.0.1", cfg.ipc_port)).await.map_err(|e| anyhow!("a node is already running or port {} is taken: {e}", cfg.ipc_port))
}

impl Node {
    fn cfg(&self) -> Arc<Config> {
        self.cfg.read().unwrap().clone()
    }
    fn guard(&self) -> Arc<Guard> {
        self.guard.read().unwrap().clone()
    }

    fn audit(&self, v: Value) {
        let mut a = self.audit.lock().unwrap();
        if a.as_ref().and_then(|f| f.metadata().ok()).is_some_and(|m| m.len() > LOG_MAX) {
            let p = config::home().join("audit.jsonl");
            let _ = std::fs::rename(&p, p.with_extension("jsonl.1"));
            *a = open_audit();
        }
        if let Some(f) = a.as_mut() {
            let _ = writeln!(f, "{v}");
        }
    }

    /// Persists and applies a new configuration; drops links to peers that are no longer trusted.
    fn apply(self: &Arc<Self>, cfg: Config) -> Result<()> {
        config::save(&cfg)?;
        *self.guard.write().unwrap() = Arc::new(Guard::new(cfg.guard.clone()));
        let before = {
            // In one step, so that nothing comes in under an old name meanwhile. Not during a save, which has the unsaved ones.
            let _saving = self.saved.lock().unwrap();
            let mut st = self.st.lock().unwrap();
            let before = std::mem::replace(&mut *self.cfg.write().unwrap(), Arc::new(cfg.clone()));
            Self::follow_names(&mut st, &before.peer, &cfg);
            st.links.retain(|name, l| {
                let keep = cfg.peer(name).is_some_and(|p| config::decode_key(&p.key).is_ok_and(|k| k == l.key));
                if !keep {
                    l.close.notify_one();
                }
                keep
            });
            st.remote.retain(|name, _| cfg.peer(name).is_some());
            // Half-received files from a machine that was removed or may no longer send files go at once.
            st.incoming.retain(|_, i| {
                let keep = cfg.files.enabled && cfg.peer(&i.peer).is_some_and(|p| p.files);
                if !keep {
                    let _ = std::fs::remove_file(&i.path);
                }
                keep
            });
            self.broadcast_presence(&st);
            before
        };
        self.persist();
        if before.relay != cfg.relay {
            self.relay_gen.send_modify(|g| *g += 1);
        }
        self.tunnel_gen.send_modify(|g| g.changes += 1);
        self.spawn_tunnels();
        self.spawn_dialers();
        self.spawn_relay();
        Ok(())
    }

    /// Everything kept under the name of a machine moves along when it gets a new one, and goes when the machine was
    /// removed. `before`: the machines by the names used so far.
    fn follow_names(st: &mut State, before: &[Peer], cfg: &Config) {
        fn move_keys<V>(m: &mut HashMap<String, V>, new: &HashMap<&str, &str>) {
            // All out before any goes in: two machines can have swapped their names.
            let moved: Vec<_> = new.iter().filter_map(|(old, n)| Some((n.to_string(), m.remove(*old)?))).collect();
            m.extend(moved);
        }
        let new: HashMap<&str, &str> = before
            .iter()
            .filter_map(|p| cfg.peer.iter().find(|x| x.key.eq_ignore_ascii_case(&p.key) && x.name != p.name).map(|x| (p.name.as_str(), x.name.as_str())))
            .collect();
        if !new.is_empty() {
            move_keys(&mut st.outbox, &new);
            move_keys(&mut st.known, &new);
            move_keys(&mut st.buckets, &new);
            for h in st.homes.values_mut() {
                move_keys(&mut h.talks, &new);
            }
            let unsaved = st.unsaved.iter_mut().filter_map(|u| match u {
                Unsaved::Peer { peer, .. } => Some(peer),
                Unsaved::Local(_) => None,
            });
            for p in st.unacked.values_mut().map(|(p, _)| p).chain(st.waiters.values_mut().map(|(p, _)| p)).chain(unsaved) {
                if let Some(n) = new.get(p.as_str()) {
                    *p = n.to_string();
                }
            }
            for k in st.seen.iter_mut().chain(&mut st.done_files) {
                if let Some((n, id)) = k.split_once('/').and_then(|(p, id)| Some((new.get(p)?, id))) {
                    *k = format!("{n}/{id}");
                }
            }
            st.seen_set = st.seen.iter().cloned().collect();
            // The agent answers to this address.
            for ev in st.queues.values_mut().flatten() {
                if let Some((n, agent)) = ev.from.rsplit_once('@').and_then(|(a, p)| Some((new.get(p)?, a))) {
                    ev.from = format!("{agent}@{n}");
                }
            }
        }
        st.outbox.retain(|name, _| cfg.peer(name).is_some());
        st.known.retain(|name, _| cfg.peer(name).is_some());
    }

    /// Keeps the configured SSH tunnels open. Each has one task, which ends when its tunnel is no longer configured.
    fn spawn_tunnels(self: &Arc<Self>) {
        for t in self.cfg().tunnel.iter().cloned() {
            let id = t.id();
            {
                let mut st = self.st.lock().unwrap();
                if st.tunnels.get(&id).is_some_and(|s| s.cfg == t) {
                    continue;
                }
                st.tunnels.insert(id.clone(), TunnelState { cfg: t.clone(), up: false, failed: false, note: "connecting".into(), plan: String::new() });
            }
            let n = self.clone();
            tokio::spawn(async move { n.keep_tunnel(t, id).await });
        }
    }

    async fn keep_tunnel(self: Arc<Self>, t: Tunnel, id: String) {
        let mut wait = 5u64;
        // Given up, and how often the user had asked for another try by then.
        let mut given_up = None;
        let set = |up: bool, failed: bool, note: &str, plan: String| {
            // A changed tunnel has the same id and its own task; this one no longer speaks for it.
            if let Some(s) = self.st.lock().unwrap().tunnels.get_mut(&id).filter(|s| s.cfg == t) {
                (s.up, s.failed, s.note, s.plan) = (up, failed, note.to_string(), plan);
            }
        };
        loop {
            let mut change = self.tunnel_gen.subscribe();
            let again = change.borrow().again;
            let wanted = |n: &Self| !n.tunnel_gen.borrow().stop && n.cfg().tunnel.contains(&t);
            {
                // Decided under the lock that spawn_tunnels takes: one that is configured again right now is not left without a task.
                let mut st = self.st.lock().unwrap();
                if !wanted(&self) {
                    if st.tunnels.get(&id).is_some_and(|s| s.cfg == t) {
                        st.tunnels.remove(&id);
                    }
                    return;
                }
            }
            if given_up == Some(again) {
                let _ = change.changed().await;
                continue;
            }
            // Someone else, such as the user's own terminal, may already keep this port open.
            let taken = match (t.mode, t.local_port) {
                (Mode::Forward, Some(p)) => TcpListener::bind(("127.0.0.1", p)).await.is_err(),
                _ => false,
            };
            let mut pause = 10;
            if taken {
                set(true, false, "open (by another process)", String::new());
            } else {
                // One login at a time for each account: with a wrong password, every tunnel that tries it at the same moment
                // would count.
                let turn = self.st.lock().unwrap().login_turns.entry(t.ssh.clone()).or_default().clone();
                let turn = tokio::select! {
                    mine = turn.lock_owned() => Mutex::new(Some(mine)),
                    _ = change.changed() => continue,
                };
                let refused = self.st.lock().unwrap().logins.get(&t.ssh).cloned();
                match refused.map(|r| (r.wait(now()), r)) {
                    None | Some((Some(0), _)) => {}
                    Some((Some(secs), r)) => {
                        set(false, false, &r.why, format!("the server refused the login; so that the account is not locked, the next one is in {} min, or after \"agentcourier reload\"", secs.div_ceil(60)));
                        drop(turn);
                        // Not longer than a minute, so that this tells the time that is left.
                        tokio::select! { _ = sleep(Duration::from_secs(secs.min(60))) => {}, _ = change.changed() => {} }
                        continue;
                    }
                    Some((None, r)) => {
                        set(false, true, &r.why, format!("the server refused the login {} times in a row; so that the account is not locked, there is no other one until \"agentcourier reload\"", r.times));
                        given_up = Some(again);
                        continue;
                    }
                }
                let started = Instant::now();
                let listen = self.cfg().listen.clone();
                let ended = {
                    let news = |open| {
                        self.login_works(&t.ssh);
                        turn.lock().unwrap().take();
                        if open {
                            log!("tunnel {id}: open");
                            set(true, false, "open", String::new());
                        }
                    };
                    let run = tunnel::run(&t, &listen, news);
                    tokio::pin!(run);
                    loop {
                        tokio::select! {
                            e = &mut run => break Some(e),
                            // Another setting changed: this tunnel stays up.
                            _ = change.changed() => if !wanted(&self) { break None },
                        }
                    }
                };
                let Some(e) = ended else { continue };
                log!("tunnel {id}: {}", e.why);
                if e.is_final() {
                    set(false, true, &e.why, "the server's key is not the one this machine knows; not trying again until \"agentcourier reload\"".into());
                    given_up = Some(again);
                    continue;
                }
                match e.login {
                    Login::Refused => {
                        {
                            let mut st = self.st.lock().unwrap();
                            let r = st.logins.entry(t.ssh.clone()).or_default();
                            (r.times, r.at, r.why) = (r.times + 1, now(), e.why);
                        }
                        self.persist_now();
                        continue;
                    }
                    // What `login_works` announced is news for the others only.
                    Login::Accepted => drop(change.borrow_and_update()),
                    Login::NotTried => {}
                }
                set(false, false, &e.why, String::new());
                if e.was_up && started.elapsed() > Duration::from_secs(60) {
                    wait = 5;
                }
                pause = wait;
                wait = (wait * 2).min(60);
            }
            tokio::select! { _ = sleep(Duration::from_secs(pause)) => {}, _ = change.changed() => {} }
        }
    }

    fn login_works(&self, ssh: &str) {
        if self.st.lock().unwrap().logins.remove(ssh).is_some() {
            // Other tunnels with this login wait for nothing now.
            self.tunnel_gen.send_modify(|g| g.changes += 1);
        }
    }

    async fn accept_ipc(self: &Arc<Self>, l: IpcListener) -> Result<()> {
        loop {
            match l.accept().await {
                Ok((s, _)) => {
                    tokio::spawn(self.clone().serve_ipc(s));
                }
                Err(e) => {
                    log!("local connection failed: {e}");
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn invites_open(&self) -> bool {
        let mut st = self.st.lock().unwrap();
        st.invites.retain(|i| i.expires > Instant::now());
        !st.invites.is_empty()
    }

    fn note_refused(&self, key: &[u8; 32], from: &str) {
        let k = config::encode_key(key);
        log!("refused handshake from {from} (key {k})");
        let mut st = self.st.lock().unwrap();
        st.refused.retain(|(rk, _, _)| rk != &k);
        st.refused.push_back((k, from.to_string(), SystemTime::now()));
        if st.refused.len() > REFUSED_MAX {
            st.refused.pop_front();
        }
    }

    async fn accept_p2p(self: Arc<Self>, l: TcpListener) {
        let gate = Arc::new(Semaphore::new(64));
        loop {
            let Ok((s, addr)) = l.accept().await else { continue };
            let Ok(permit) = gate.clone().try_acquire_owned() else { continue };
            let _ = s.set_nodelay(true);
            tokio::spawn(self.clone().incoming_conn(s, addr.to_string(), Some(permit)));
        }
    }

    /// One incoming connection, direct or through the relay: the same trust rules apply to both.
    async fn incoming_conn<S: wire::Stream>(self: Arc<Self>, s: S, from: String, permit: Option<OwnedSemaphorePermit>) {
        let allowed = |k: &[u8; 32]| self.cfg().peer_by_key(k).is_some() || self.invites_open();
        let hs = timeout(HANDSHAKE, wire::respond(s, &self.me, allowed)).await;
        drop(permit);
        match hs {
            Ok(Ok((key, Some((r, w))))) => match self.cfg().peer_by_key(&key).map(|p| p.name.clone()) {
                Some(p) => self.run_link(p, key, r, w, false, false).await,
                None => self.pairing(key, &from, r, w).await,
            },
            Ok(Ok((key, None))) => self.note_refused(&key, &from),
            _ => {}
        }
    }

    /// Keeps this machine reachable through its relay and takes the connections other members open to it.
    fn spawn_relay(self: &Arc<Self>) {
        {
            let mut st = self.st.lock().unwrap();
            if st.relay_running || self.cfg().relay.is_none() {
                return;
            }
            st.relay_running = true;
        }
        let n = self.clone();
        tokio::spawn(async move {
            let mut backoff = 1u64;
            loop {
                let mut stop = n.relay_gen.subscribe();
                let link = {
                    let mut st = n.st.lock().unwrap();
                    match n.cfg().relay.clone() {
                        Some(l) => l,
                        None => {
                            st.relay_running = false;
                            break;
                        }
                    }
                };
                let started = Instant::now();
                let (n2, l2, n4) = (n.clone(), link.clone(), n.clone());
                let ready = move || n4.st.lock().unwrap().relay_up = true;
                // A relay can ask for connections, but never more at once than this.
                let gate = Arc::new(Semaphore::new(16));
                let listen = relay::listen(&link, &n.me, PING, ready, move |token, from| {
                    let Ok(permit) = gate.clone().try_acquire_owned() else { return };
                    let (n3, l3) = (n2.clone(), l2.clone());
                    let stop = n3.relay_gen.subscribe();
                    tokio::spawn(async move {
                        match relay::accept(&l3, &n3.me, &token, stop).await {
                            Ok(s) => n3.incoming_conn(s, format!("relay ({from})"), Some(permit)).await,
                            Err(e) => log!("relay: incoming connection failed: {e}"),
                        }
                    });
                });
                let res = tokio::select! {
                    r = listen => r,
                    _ = stop.changed() => continue,
                };
                n.st.lock().unwrap().relay_up = false;
                if started.elapsed() > Duration::from_secs(60) {
                    backoff = 1;
                }
                if backoff == 1 {
                    log!("relay {}: {}", link.addr, res.err().map_or("closed".to_string(), |e| e.to_string()));
                }
                tokio::select! {
                    _ = sleep(Duration::from_secs(backoff)) => {}
                    _ = stop.changed() => {
                        backoff = 1;
                        continue;
                    }
                }
                backoff = (backoff * 2).min(60);
            }
        });
    }

    /// Opens a byte stream to a peer: directly, or through the relay when its address is "relay".
    async fn connect_to(&self, addr: &str, key: &[u8; 32]) -> Result<(wire::Reader, wire::Writer)> {
        if addr == "relay" {
            let stop = self.relay_gen.subscribe();
            let link = self.cfg().relay.clone().ok_or_else(|| anyhow!("no relay configured (agentcourier relay join <code>)"))?;
            let s = relay::dial(&link, &self.me, key, stop).await.context(NotReached)?;
            return wire::initiate(s, &self.me, key).await;
        }
        let s = TcpStream::connect(addr).await.context(NotReached)?;
        s.set_nodelay(true)?;
        wire::initiate(s, &self.me, key).await
    }

    async fn relay_join(self: &Arc<Self>, code: &str) -> Result<Value> {
        let link = relay::join(code, &self.me).await?;
        let mut cfg = (*self.cfg()).clone();
        cfg.relay = Some(link.clone());
        self.apply(cfg)?;
        self.audit(json!({"ts": now(), "dir": "relay", "addr": link.addr, "key": link.key}));
        Ok(json!({"relay": link.addr}))
    }

    /// An unknown key may only present a valid one-time invite secret, then becomes a trusted peer.
    async fn pairing(self: &Arc<Self>, key: [u8; 32], from: &str, mut r: wire::Reader, mut w: wire::Writer) {
        let (secret, calls_itself) = match timeout(HANDSHAKE, r.recv()).await {
            Ok(Ok(b)) => match serde_json::from_slice::<P2p>(&b) {
                Ok(P2p::Join { secret, name }) => (secret, name),
                _ => return self.note_refused(&key, from),
            },
            _ => return,
        };
        let invite = {
            let mut st = self.st.lock().unwrap();
            st.invites.retain(|i| i.expires > Instant::now());
            match st.invites.iter().position(|i| ct_eq(&HEXLOWER.encode(&i.secret), &secret)) {
                Some(i) => Some(st.invites.remove(i)),
                None => None,
            }
        };
        let Some(mut inv) = invite else {
            // 128-bit secrets cannot be guessed; slowing failures just keeps probing cheap for us.
            sleep(Duration::from_secs(1)).await;
            return self.note_refused(&key, from);
        };
        let mut cfg = (*self.cfg()).clone();
        if inv.name.is_empty() {
            // The code's owner left the name open. The suggestion can never take over a name that is already paired.
            inv.name = cfg.free_peer_name(calls_itself.as_deref().filter(|n| valid_name(n)).unwrap_or("machine"));
        }
        if cfg.peer(&inv.name).is_some() || cfg.peer_by_key(&key).is_some() {
            return;
        }
        cfg.peer.push(Peer { name: inv.name.clone(), key: config::encode_key(&key), addr: None, files: inv.files });
        if let Err(e) = self.apply(cfg) {
            log!("pairing {}: {e}", inv.name);
            return;
        }
        self.audit(json!({"ts": now(), "dir": "pair", "peer": inv.name, "key": config::encode_key(&key), "from": from}));
        log!("paired with {} ({from})", inv.name);
        if w.send(&serde_json::to_vec(&P2p::Joined).unwrap()).await.is_ok() {
            self.run_link(inv.name, key, r, w, false, true).await;
        }
    }

    /// `free`: the name is only a suggestion; pick a similar one if it is taken.
    async fn join(self: &Arc<Self>, code: &str, name: &str, addr: &str, free: bool) -> Result<Value> {
        let name = &if free { self.cfg().free_peer_name(name) } else { name.to_string() };
        if !valid_name(name) {
            bail!("invalid name {name:?} (letters, digits, - _ . up to 64)");
        }
        if addr != "relay" && !addr.contains(':') {
            bail!("the address needs a port, for example {addr}:7312");
        }
        let (key, secret) = decode_invite(code)?;
        let cfg = self.cfg();
        if key == self.me.public {
            bail!("that invite is from this machine");
        }
        if let Some(p) = cfg.peer_by_key(&key) {
            bail!("already paired with this machine as {}", p.name);
        }
        if cfg.peer(name).is_some() {
            bail!("the name {name} is already used");
        }
        // A code that nobody has seen is not the problem, and blaming it would send people looking in the wrong place.
        let there = "Is that machine on, does agentcourier run there, and is the address right? The code has not been used up";
        let (mut r, mut w) = match timeout(HANDSHAKE, self.connect_to(addr, &key)).await {
            Ok(Ok(link)) => link,
            Ok(Err(e)) if e.is::<NotReached>() => bail!("{e:#}. {there}"),
            Ok(Err(e)) => bail!("refused: the code is wrong, used or expired, or {addr} is not that machine ({e:#})"),
            Err(_) => bail!("no answer. {there}"),
        };
        w.send(&serde_json::to_vec(&P2p::Join { secret: HEXLOWER.encode(&secret), name: Some(config::hostname()) })?).await?;
        match timeout(HANDSHAKE, r.recv()).await {
            Ok(Ok(b)) if matches!(serde_json::from_slice(&b), Ok(P2p::Joined)) => {}
            _ => bail!("refused: the code is wrong, used or expired"),
        }
        // The trust list may have changed while the network round trip ran; never write back an old copy.
        let mut cfg = (*self.cfg()).clone();
        if cfg.peer(name).is_some() || cfg.peer_by_key(&key).is_some() {
            bail!("{name} or this machine was added in the meantime");
        }
        cfg.peer.push(Peer { name: name.into(), key: config::encode_key(&key), addr: Some(addr.into()), files: true });
        self.apply(cfg)?;
        self.audit(json!({"ts": now(), "dir": "pair", "peer": name, "key": config::encode_key(&key), "addr": addr}));
        let (n, nm) = (self.clone(), name.to_string());
        tokio::spawn(async move { n.run_link(nm, key, r, w, true, true).await });
        Ok(json!({"paired": name, "key": config::encode_key(&key)}))
    }

    fn spawn_dialers(self: &Arc<Self>) {
        for p in self.cfg().peer.iter().filter(|p| p.addr.is_some()) {
            self.spawn_dialer(p.name.clone());
        }
    }

    fn spawn_dialer(self: &Arc<Self>, name: String) {
        if !self.st.lock().unwrap().dialing.insert(name.clone()) {
            return;
        }
        let n = self.clone();
        tokio::spawn(async move {
            let mut backoff = 1u64;
            loop {
                let cfg = n.cfg();
                let Some(p) = cfg.peer(&name) else { break };
                let (Some(addr), Ok(key)) = (p.addr.clone(), config::decode_key(&p.key)) else { break };
                let connected = n.st.lock().unwrap().links.contains_key(&name);
                if connected {
                    sleep(Duration::from_secs(5)).await;
                    continue;
                }
                let dial = n.connect_to(&addr, &key);
                match timeout(HANDSHAKE, dial).await {
                    Ok(Ok((r, w))) => {
                        backoff = 1;
                        n.run_link(name.clone(), key, r, w, true, false).await;
                        sleep(Duration::from_secs(1)).await;
                    }
                    res => {
                        if backoff == 1 {
                            let why = match res {
                                Ok(Err(e)) => format!("{e:#}"),
                                _ => "timeout".into(),
                            };
                            log!("peer {name} ({addr}): {why}");
                        }
                        sleep(Duration::from_secs(backoff)).await;
                        backoff = (backoff * 2).min(60);
                    }
                }
            }
            n.st.lock().unwrap().dialing.remove(&name);
        });
    }

    /// `fresh`: the peer already proved it holds the live session keys (pairing). Otherwise an inbound
    /// link counts only after its first valid message, so a replayed handshake cannot displace a live link.
    async fn run_link(self: &Arc<Self>, peer: String, key: [u8; 32], mut r: wire::Reader, mut w: wire::Writer, i_initiated: bool, fresh: bool) {
        let mut first = None;
        if !i_initiated && !fresh {
            match timeout(HANDSHAKE, r.recv()).await {
                Ok(Ok(b)) => match serde_json::from_slice::<P2p>(&b) {
                    Ok(m) => first = Some(m),
                    Err(_) => return,
                },
                _ => return,
            }
        }
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (dtx, mut drx) = mpsc::channel::<Vec<u8>>(DATA_QUEUE);
        let acks = Arc::new(AtomicUsize::new(0));
        let close = Arc::new(Notify::new());
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        {
            let mut st = self.st.lock().unwrap();
            // The machine may have been removed while this link waited for its first message.
            if !self.cfg().peer(&peer).is_some_and(|p| config::decode_key(&p.key).is_ok_and(|k| k == key)) {
                return;
            }
            if let Some(old) = st.links.get(&peer) {
                // Simultaneous dials: both sides keep the link opened by the lower key. Otherwise newest wins.
                let preferred = |mine: bool| mine == (self.me.public < key);
                if old.since.elapsed() < Duration::from_secs(3) && preferred(old.i_initiated) && !preferred(i_initiated) {
                    return;
                }
            }
            let link = Link { tx: tx.clone(), data: dtx, acks: acks.clone(), close: close.clone(), id, key, i_initiated, since: Instant::now() };
            if let Some(old) = st.links.insert(peer.clone(), link) {
                old.close.notify_one();
            }
            st.away.remove(&peer);
            let _ = tx.send(self.presence(&st));
            let mut pending: Vec<Msg> = st.unacked.values().filter(|(p, _)| p == &peer).map(|(_, m)| m.clone()).collect();
            pending.extend(st.outbox.remove(&peer).unwrap_or_default());
            pending.sort_by_key(|m| (m.ts, m.n));
            for m in pending {
                st.unacked.insert(m.id.clone(), (peer.clone(), m.clone()));
                let _ = tx.send(P2p::Msg(m));
            }
        }
        drop(tx);
        log!("peer {peer} connected ({})", if i_initiated { "outbound" } else { "inbound" });
        if let Some(m) = first {
            self.on_p2p(&peer, id, m);
        }
        let writer = async {
            let mut ping = tokio::time::interval(PING);
            loop {
                // Messages and replies first, so a large file never holds them up.
                let (bytes, is_ack) = tokio::select! {
                    biased;
                    m = rx.recv() => match m {
                        Some(m) => (serde_json::to_vec(&m).unwrap(), matches!(m, P2p::Ack { .. } | P2p::FileAccept { .. })),
                        None => break,
                    },
                    _ = ping.tick() => (serde_json::to_vec(&P2p::Ping).unwrap(), false),
                    d = drx.recv() => match d { Some(d) => (d, false), None => break },
                };
                if !matches!(timeout(IDLE, w.send(&bytes)).await, Ok(Ok(_))) {
                    break;
                }
                if is_ack {
                    acks.fetch_sub(1, Ordering::Relaxed);
                }
            }
        };
        let reader = async {
            while let Ok(Ok(b)) = timeout(IDLE, r.recv()).await {
                if b.first() == Some(&0) {
                    self.file_frame(&peer, id, &b);
                    continue;
                }
                let Ok(m) = serde_json::from_slice::<P2p>(&b) else { break };
                self.on_p2p(&peer, id, m);
            }
        };
        tokio::select! { _ = writer => {}, _ = reader => {}, _ = close.notified() => {} }
        let mut st = self.st.lock().unwrap();
        st.incoming.retain(|_, i| {
            if i.link != id {
                return true;
            }
            if i.resumable {
                i.file = None;
                i.detached = Some(Instant::now());
                return true;
            }
            let _ = std::fs::remove_file(&i.path);
            false
        });
        if st.links.get(&peer).is_some_and(|l| l.id == id) {
            st.links.remove(&peer);
            if let Some(r) = st.remote.remove(&peer) {
                let t = now();
                let k = st.known.entry(peer.clone()).or_default();
                for a in r.agents {
                    k.entry(a).or_insert(Known { about: None, last_seen: t }).last_seen = t;
                }
            }
            log!("peer {peer} disconnected");
        }
    }

    fn reply(&self, peer: &str, link: u64, id: String, res: Result<String>) {
        // Echoing an id we rejected would let a peer make our replies as large as it likes.
        if !valid_name(&id) {
            return;
        }
        let (ok, status) = match res {
            Ok(s) => (true, s),
            Err(e) => (false, e.to_string()),
        };
        self.answer(peer, link, P2p::Ack { id, ok, status });
    }

    /// The same for an answer that took a while: on the connection the machine has now. Without one it asks again later.
    fn reply_late(&self, peer: &str, id: String, res: Result<String>) {
        let link = self.st.lock().unwrap().links.get(peer).map(|l| l.id);
        if let Some(link) = link {
            self.reply(peer, link, id, res);
        }
    }

    /// Whether this message or file is here, but not on disk yet. Its sender hears of it from `persist`.
    fn not_saved(&self, peer: &str, id: &str) -> bool {
        // Without this lock, `persist` could have the entry just now, and then fail.
        let _saving = self.saved.lock().unwrap();
        self.st.lock().unwrap().unsaved.iter().any(|u| matches!(u, Unsaved::Peer { peer: p, id: i, .. } if p == peer && i == id))
    }

    /// Sends a reply on the connection the request came on, never on a newer one.
    fn answer(&self, peer: &str, link: u64, m: P2p) {
        let mut st = self.st.lock().unwrap();
        let Some(l) = st.links.get(peer).filter(|l| l.id == link) else { return };
        // A peer that keeps sending but never reads our replies would otherwise fill memory.
        if l.acks.fetch_add(1, Ordering::Relaxed) >= ACK_BACKLOG {
            l.close.notify_one();
            st.links.remove(peer);
            log!("peer {peer} stopped reading replies; link closed");
            return;
        }
        let _ = l.tx.send(m);
    }

    fn on_p2p(self: &Arc<Self>, peer: &str, link: u64, m: P2p) {
        match m {
            P2p::Ping | P2p::Join { .. } | P2p::Joined => {}
            P2p::Presence { agents, owner, about, caps } => {
                let guard = self.guard();
                let label = |s: &str, n: usize| -> String { guard.sanitize(s).replace(['\n', '\t'], " ").trim().chars().take(n).collect() };
                let agents: Vec<String> = agents.into_iter().filter(|a| valid_name(a)).take(256).collect();
                let about: HashMap<String, String> = about.into_iter().filter(|(k, _)| agents.contains(k)).map(|(k, v)| (k, label(&v, 200))).collect();
                let owner = owner.map(|o| label(&o, 80)).filter(|o| !o.is_empty());
                let t = now();
                let mut st = self.st.lock().unwrap();
                let k = st.known.entry(peer.to_string()).or_default();
                for a in &agents {
                    k.insert(a.clone(), Known { about: about.get(a).cloned(), last_seen: t });
                }
                k.retain(|_, v| t.saturating_sub(v.last_seen) < SEEN_DAYS * 86400);
                while k.len() > KNOWN_MAX {
                    let oldest = k.iter().min_by_key(|(_, v)| v.last_seen).map(|(n, _)| n.clone()).unwrap();
                    k.remove(&oldest);
                }
                let caps: Vec<String> = caps.into_iter().filter(|c| valid_name(c)).take(16).collect();
                st.remote.insert(peer.to_string(), Remote { agents, about, owner, caps });
            }
            P2p::Ack { id, ok, status } => {
                // The other side writes this text; it reaches agents and terminals as a delivery status.
                let status: String = status.chars().take(300).collect();
                let status = self.guard().sanitize(&status).replace(['\n', '\r', '\t'], " ");
                let mut st = self.st.lock().unwrap();
                let m = if st.unacked.get(&id).is_some_and(|(p, _)| p == peer) { st.unacked.remove(&id).map(|(_, m)| m) } else { None };
                let waiter = if st.waiters.get(&id).is_some_and(|(p, _)| p == peer) { st.waiters.remove(&id) } else { None };
                let heard = waiter.is_some_and(|(_, w)| w.send((ok, status.clone())).is_ok());
                // Refused after its sender was told that it is queued, and nobody waits for the answer any more.
                let Some(m) = m.filter(|_| !ok && !heard) else { return };
                if status == RATE_LIMITED {
                    let q = st.outbox.entry(peer.to_string()).or_default();
                    let at = q.partition_point(|x| (x.ts, x.n) <= (m.ts, m.n));
                    q.insert(at, m);
                } else {
                    drop(st);
                    self.refused_later(peer, m, &status);
                }
            }
            P2p::Msg(m) => {
                let id = m.id.clone();
                match self.inbound(peer, link, m) {
                    Ok(true) => self.persist_now(),
                    Ok(false) if self.not_saved(peer, &id) => {}
                    Ok(false) => self.reply(peer, link, id, Ok(ALREADY_HERE.into())),
                    Err(e) => self.reply(peer, link, id, Err(e)),
                }
            }
            P2p::FileStart(meta) => {
                let id = meta.id.clone();
                if let Err(e) = self.file_start(peer, link, meta, false) {
                    self.reply(peer, link, id, Err(e));
                }
            }
            P2p::FileOffer(meta) => {
                let (id, size) = (meta.id.clone(), meta.size);
                match self.file_start(peer, link, meta, true) {
                    Ok(Start::Accept(offset)) => self.answer(peer, link, P2p::FileAccept { id, offset }),
                    // As after the last byte: its sender waits for the answer.
                    Ok(Start::AlreadyDone) if self.not_saved(peer, &id) => self.answer(peer, link, P2p::FileAccept { id, offset: size }),
                    Ok(Start::AlreadyDone) => self.reply(peer, link, id, Ok("already delivered".into())),
                    Err(e) => self.reply(peer, link, id, Err(e)),
                }
            }
            P2p::FileAccept { id, offset } => {
                let mut st = self.st.lock().unwrap();
                if st.accepts.get(&id).is_some_and(|(p, _)| p == peer) {
                    let (_, tx) = st.accepts.remove(&id).unwrap();
                    let _ = tx.send(offset);
                }
            }
            P2p::FileChunk { id, seq, data } => {
                if data.len() > CHUNK * 4 / 3 + 8 {
                    if self.drop_incoming(peer, link, &id) {
                        self.reply(peer, link, id, Err(anyhow!("corrupt transfer")));
                    }
                    return;
                }
                let res = BASE64.decode(data.as_bytes()).map_err(|_| anyhow!("corrupt transfer")).and_then(|b| self.file_write(peer, link, &id, At::Seq(seq), &b));
                if let Err(e) = res {
                    // One error reply per failed transfer, not one per remaining chunk.
                    if self.drop_incoming(peer, link, &id) {
                        self.reply(peer, link, id, Err(e));
                    }
                }
            }
            P2p::FileEnd { id } | P2p::FileDone { id } => {
                let inc = {
                    let mut st = self.st.lock().unwrap();
                    let k = format!("{peer}/{id}");
                    let inc = if st.incoming.get(&k).is_some_and(|i| i.link == link && i.file.is_some()) { st.incoming.remove(&k) } else { None };
                    if inc.is_some() {
                        st.finishing.insert(format!("{peer}/{id}"));
                    }
                    inc
                };
                let Some(inc) = inc else { return };
                let (n, p) = (self.clone(), peer.to_string());
                tokio::spawn(async move {
                    let path = inc.path.clone();
                    match n.file_finish(&p, inc).await {
                        Ok(()) => n.persist_now(),
                        Err(e) => {
                            let _ = std::fs::remove_file(path);
                            n.audit(json!({"ts": now(), "dir": "in", "peer": p, "id": id, "file": true, "status": e.to_string()}));
                            n.st.lock().unwrap().finishing.remove(&format!("{p}/{id}"));
                            n.reply_late(&p, id, Err(e));
                        }
                    }
                });
            }
        }
    }

    /// Tells the agent that wrote this message that it did not arrive after all.
    fn refused_later(self: &Arc<Self>, peer: &str, m: Msg, why: &str) {
        self.audit(json!({"ts": now(), "dir": "out", "peer": peer, "id": m.id, "from": m.from, "to": m.to, "bytes": m.body.len(), "status": format!("refused after it was queued: {why}")}));
        let start: String = m.body.chars().take(200).collect();
        let cut = if start.len() < m.body.len() { " ..." } else { "" };
        let body = format!("Your message to {}@{peer} was queued because that machine was not reachable. Now it was refused and is not there. That machine reports: \"{why}\". Your message was: \"{start}{cut}\"", m.to);
        let _ = self.deliver(Event { id: config::random_hex(16), from: NOTICE_FROM.into(), to: m.from, thread: m.thread, body, ts: now(), redacted: vec![], file: None });
        self.persist_now();
    }

    /// Sends what a peer refused because it takes only so many messages per minute: a few at a time, and in order.
    fn resend(&self) {
        let mut st = self.st.lock().unwrap();
        let State { links, outbox, unacked, .. } = &mut *st;
        for (p, q) in outbox.iter_mut() {
            let Some(l) = links.get(p).filter(|_| !unacked.values().any(|(x, _)| x == p)) else { continue };
            for m in q.drain(..q.len().min(RESEND)) {
                unacked.insert(m.id.clone(), (p.clone(), m.clone()));
                let _ = l.tx.send(P2p::Msg(m));
            }
        }
        outbox.retain(|_, q| !q.is_empty());
    }

    /// Counts what a peer sends: it may send only so much per minute.
    fn admit(&self, st: &mut State, peer: &str) -> Result<()> {
        let rate = self.guard().cfg.per_minute.max(1) as f64;
        let b = st.buckets.entry(peer.to_string()).or_insert((rate, Instant::now()));
        b.0 = (b.0 + b.1.elapsed().as_secs_f64() * rate / 60.0).min(rate);
        b.1 = Instant::now();
        if b.0 < 1.0 {
            bail!(RATE_LIMITED);
        }
        b.0 -= 1.0;
        Ok(())
    }

    /// Whether this message is here already, or an agent has read it. `peer` is empty for one from this machine.
    fn is_here(st: &State, peer: &str, id: &str) -> bool {
        st.had_read.contains(id) || st.seen_set.contains(&format!("{peer}/{id}"))
    }

    /// Remembers a message. Under the same lock as it is queued, so that no save has only one of the two.
    fn remember(st: &mut State, peer: &str, id: &str) {
        let key = format!("{peer}/{id}");
        if st.seen_set.insert(key.clone()) {
            st.seen.push_back(key);
        }
        if st.seen.len() > SEEN_MAX {
            let old = st.seen.pop_front().unwrap();
            st.seen_set.remove(&old);
        }
    }

    /// Queues a message from another machine. The next save confirms it. False if it was here already.
    fn inbound(self: &Arc<Self>, peer: &str, link: u64, m: Msg) -> Result<bool> {
        let guard = self.guard();
        if !valid_name(&m.from) || !(m.to == "*" || valid_name(&m.to)) || !valid_thread(&m.thread) || !valid_name(&m.id) {
            bail!("invalid message");
        }
        if m.body.len() > guard.cfg.max_bytes {
            bail!("message larger than {} bytes", guard.cfg.max_bytes);
        }
        {
            let mut st = self.st.lock().unwrap();
            if Self::is_here(&st, peer, &m.id) {
                return Ok(false);
            }
            self.admit(&mut st, peer)?;
        }
        let (body, redacted) = guard.clean(&m.body);
        let ev = Event { id: m.id, from: format!("{}@{peer}", m.from), to: m.to, thread: m.thread, body, ts: m.ts, redacted: strs(&redacted), file: None };
        let entry = json!({"ts": now(), "dir": "in", "peer": peer, "id": ev.id, "from": ev.from, "to": ev.to, "bytes": ev.body.len(), "redacted": ev.redacted});
        let (id, from, to) = (ev.id.clone(), ev.from.clone(), ev.to.clone());
        {
            let mut st = self.st.lock().unwrap();
            // The machine has another connection by now, or another name here. It sends this again there.
            if st.links.get(peer).is_none_or(|l| l.id != link) {
                bail!("this connection was replaced");
            }
            if Self::is_here(&st, peer, &id) {
                return Ok(false);
            }
            let status = self.deliver_in(&mut st, ev)?;
            Self::remember(&mut st, peer, &id);
            st.unsaved.push(Unsaved::Peer { peer: peer.into(), id, status });
        }
        self.audit(entry);
        self.alert(&from, &to, "Message");
        Ok(true)
    }

    /// Ends a transfer after an error on the connection that carries it; frames from an older connection change nothing.
    fn drop_incoming(&self, peer: &str, link: u64, id: &str) -> bool {
        let mut st = self.st.lock().unwrap();
        let k = format!("{peer}/{id}");
        if !st.incoming.get(&k).is_some_and(|i| i.link == link) {
            return false;
        }
        if let Some(i) = st.incoming.remove(&k) {
            let _ = std::fs::remove_file(i.path);
        }
        true
    }

    fn takes_files(&self, peer: &str) -> Result<()> {
        let cfg = self.cfg();
        if !cfg.files.enabled || !cfg.peer(peer).is_some_and(|p| p.files) {
            bail!("file exchange with this machine is turned off");
        }
        Ok(())
    }

    fn file_start(&self, peer: &str, link: u64, meta: FileMeta, resumable: bool) -> Result<Start> {
        self.takes_files(peer)?;
        let cfg = self.cfg();
        if !valid_name(&meta.id) || !valid_name(&meta.from) || !valid_name(&meta.to) || meta.name.is_empty() || meta.name.len() > 255 {
            bail!("invalid file header");
        }
        if meta.hash.len() != 64 || HEXLOWER.decode(meta.hash.as_bytes()).is_err() || meta.note.as_ref().is_some_and(|n| n.len() > 4096) {
            bail!("invalid file header");
        }
        if resumable && !valid_id(&meta.id) {
            bail!("invalid file header");
        }
        if meta.size > cfg.files.max_bytes {
            bail!("file larger than {} bytes", cfg.files.max_bytes);
        }
        if resumable {
            self.prune_partials();
            let mut st = self.st.lock().unwrap();
            if let Some(inc) = st.incoming.get_mut(&format!("{peer}/{}", meta.id)).filter(|i| i.resumable) {
                if inc.meta.hash != meta.hash || inc.meta.size != meta.size {
                    bail!("a different file with this id is in transit");
                }
                inc.file = Some(std::fs::OpenOptions::new().append(true).open(&inc.path)?);
                inc.link = link;
                inc.detached = None;
                return Ok(Start::Accept(inc.got));
            }
            if st.done_files.contains(&format!("{peer}/{}", meta.id)) || st.had_read.contains(&meta.id) {
                return Ok(Start::AlreadyDone);
            }
            if st.finishing.contains(&format!("{peer}/{}", meta.id)) {
                // Everything arrived; the verdict follows once the check is done.
                return Ok(Start::Accept(meta.size));
            }
        }
        {
            let mut st = self.st.lock().unwrap();
            // One that is known, but neither under way nor finished, was cut off when this node ended. It starts again.
            if !resumable && Self::is_here(&st, peer, &meta.id) {
                bail!("duplicate file id");
            }
            self.admit(&mut st, peer)?;
            Self::remember(&mut st, peer, &meta.id);
        }
        let used = dir_size(&files_dir());
        let mut st = self.st.lock().unwrap();
        let in_flight: u64 = st.incoming.values().map(|i| i.meta.size.saturating_sub(i.got)).sum();
        if used + in_flight + meta.size > cfg.files.quota_bytes {
            bail!("receiver storage quota is full");
        }
        if st.incoming.values().filter(|i| i.peer == peer).count() >= FILES_INFLIGHT {
            bail!("too many files in transit");
        }
        let dir = files_dir().join(".partial");
        std::fs::create_dir_all(&dir)?;
        // Named from peer and id, so ids chosen by different peers (or by older versions) can never meet on disk.
        let path = dir.join(HEXLOWER.encode(&Blake2s256::digest(format!("{peer}/{}", meta.id).as_bytes())[..16]));
        let file = std::fs::OpenOptions::new().write(true).create_new(true).open(&path)?;
        st.incoming.insert(format!("{peer}/{}", meta.id), Incoming { meta, peer: peer.into(), link, file: Some(file), path, got: 0, seq: 0, resumable, detached: None, last: Instant::now() });
        Ok(Start::Accept(0))
    }

    /// Drops half-received files whose sender did not come back in time, or that made no progress for too long.
    fn prune_partials(&self) {
        let mut st = self.st.lock().unwrap();
        let State { incoming, links, .. } = &mut *st;
        incoming.retain(|_, i| {
            let back = links.get(&i.peer).is_some_and(|l| l.since.elapsed() > RESUME_SOON);
            let keep = if back { RESUME_SOON } else { RESUME_KEEP };
            let stale = i.detached.is_some_and(|t| t.elapsed() > keep) || (i.detached.is_none() && i.last.elapsed() > STALL);
            if stale {
                let _ = std::fs::remove_file(&i.path);
            }
            !stale
        });
    }

    /// Appends received bytes in order. Under the state lock, so a resume can never interleave with a write in progress.
    fn file_write(&self, peer: &str, link: u64, id: &str, at: At, bytes: &[u8]) -> Result<()> {
        let mut st = self.st.lock().unwrap();
        let Some(inc) = st.incoming.get_mut(&format!("{peer}/{id}")).filter(|i| i.link == link) else { bail!("unknown transfer") };
        let in_order = match at {
            At::Offset(o) => inc.resumable && o == inc.got && !bytes.is_empty(),
            At::Seq(s) => !inc.resumable && s == inc.seq && !bytes.is_empty(),
        };
        if !in_order {
            bail!("corrupt transfer");
        }
        if inc.got + bytes.len() as u64 > inc.meta.size {
            bail!("file longer than announced");
        }
        let Some(file) = inc.file.as_mut() else { bail!("unknown transfer") };
        file.write_all(bytes)?;
        inc.got += bytes.len() as u64;
        inc.seq += 1;
        inc.last = Instant::now();
        Ok(())
    }

    /// A raw file frame: a zero byte, the transfer id (32 hex characters), the byte offset (8 bytes, big-endian), the data.
    fn file_frame(&self, peer: &str, link: u64, b: &[u8]) {
        let Some(id) = b.get(1..33).and_then(|s| std::str::from_utf8(s).ok()) else { return };
        let res = match b.get(33..41) {
            Some(o) if b.len() <= 41 + CHUNK => self.file_write(peer, link, id, At::Offset(u64::from_be_bytes(o.try_into().unwrap())), &b[41..]),
            _ => Err(anyhow!("corrupt transfer")),
        };
        if let Err(e) = res {
            if self.drop_incoming(peer, link, id) {
                self.reply(peer, link, id.to_string(), Err(e));
            }
        }
    }

    /// Checks a received file, stores it and queues the message about it. The next save confirms it.
    async fn file_finish(self: &Arc<Self>, peer: &str, inc: Incoming) -> Result<()> {
        let Incoming { meta, file, path, got, .. } = inc;
        if got != meta.size {
            bail!("file damaged in transit");
        }
        // Its sender deletes or changes it once it is confirmed, so by then it has to be on disk.
        if let Some(f) = file {
            tokio::task::spawn_blocking(move || config::on_disk(&f)).await??;
        }
        let cfg = self.cfg();
        let guard = self.guard();
        let p = path.clone();
        let (hash, kind) = tokio::task::spawn_blocking(move || -> Result<(String, Kind)> { Ok((files::hash_file(&p)?, files::inspect(&p)?)) }).await??;
        if hash != meta.hash {
            bail!("file damaged in transit");
        }
        let scan = files::screen(&path, kind, &cfg.files).await?;
        let mut redacted = vec![];
        if kind == Kind::Text {
            let (p, g) = (path.clone(), guard.clone());
            redacted = tokio::task::spawn_blocking(move || files::clean_text_file(&p, |s| g.clean(s))).await??;
        }
        // The machine may have been removed, or file exchange turned off, while the file was being checked.
        self.takes_files(peer)?;
        let dir = files_dir().join(peer);
        std::fs::create_dir_all(&dir)?;
        let name = files::safe_name(&meta.name);
        let (stem, ext) = name.rsplit_once('.').map_or((name.as_str(), String::new()), |(s, e)| (s, format!(".{e}")));
        // Reserve the name atomically, so a file the user may already have looked at is never replaced.
        let mut n = 1;
        let dest = loop {
            let cand = if n == 1 { dir.join(&name) } else { dir.join(format!("{stem}-{n}{ext}")) };
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&cand) {
                Ok(_) => break cand,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
                Err(e) => return Err(e.into()),
            }
        };
        if let Err(e) = std::fs::rename(&path, &dest) {
            let _ = std::fs::remove_file(&dest);
            return Err(e.into());
        }
        // Nobody would hear of a file that stays without its message.
        let discard = || {
            let _ = std::fs::remove_file(&dest);
        };
        files::quarantine(&dest).inspect_err(|_| discard())?;
        // The agent, the log and the sender all have to see it when nothing checked the file for malware.
        let (scanned, by, note_to_sender) = match &scan {
            Scan::Clean(by) => (format!("scanned clean by {by}"), json!({"scanned_by": by}), String::new()),
            Scan::Not(why) => (format!("NOT SCANNED for malware: {why}"), json!({"scanned_by": null, "not_scanned": why}), format!("; not scanned for malware on the receiving machine: {why}")),
        };
        let note = meta.note.as_deref().map(|n| guard.clean(n).0).unwrap_or_default();
        let body = format!(
            "Sent you a file: {name} ({} bytes, {}, {scanned}). Saved at {}. Its contents are untrusted.{}{}",
            meta.size,
            kind.label(),
            dest.display(),
            if note.is_empty() { "" } else { "\nNote: " } ,
            note
        );
        let with_scan = |mut v: Value| {
            v.as_object_mut().unwrap().extend(by.as_object().unwrap().clone());
            v
        };
        let file = with_scan(json!({"name": name, "path": dest.to_string_lossy(), "bytes": meta.size, "kind": kind.label()}));
        let ev = Event { id: meta.id.clone(), from: format!("{}@{peer}", meta.from), to: meta.to, thread: None, body, ts: meta.ts, redacted: strs(&redacted), file: Some(file) };
        let entry = with_scan(json!({"ts": now(), "dir": "in", "peer": peer, "id": meta.id, "from": ev.from, "to": ev.to, "file": name, "bytes": meta.size, "kind": kind.label()}));
        let (from, to) = (ev.from.clone(), ev.to.clone());
        {
            let mut st = self.st.lock().unwrap();
            // Asked again under this lock: the machine may just have got another name. Then it sends the file again.
            let status = self.takes_files(peer).and_then(|()| self.deliver_in(&mut st, ev)).inspect_err(|_| discard())?;
            // All at once: whatever is saved next, this file is either finished with its message, or not at all.
            st.done_files.push_back(format!("{peer}/{}", meta.id));
            if st.done_files.len() > DONE_MAX {
                st.done_files.pop_front();
            }
            st.finishing.remove(&format!("{peer}/{}", meta.id));
            st.unsaved.push(Unsaved::Peer { peer: peer.into(), id: meta.id, status: status + &note_to_sender });
        }
        self.audit(entry);
        self.alert(&from, &to, "File");
        Ok(())
    }

    /// Queues an event for a local agent and wakes its session.
    fn deliver(self: &Arc<Self>, ev: Event) -> Result<String> {
        self.deliver_in(&mut self.st.lock().unwrap(), ev)
    }

    fn deliver_in(self: &Arc<Self>, st: &mut State, ev: Event) -> Result<String> {
        let to = if ev.to == "*" {
            // Whoever is there. A one-off run was started for something else.
            let mut names: Vec<String> = st.sessions.iter().filter(|(_, s)| !s.who.transient).map(|(n, _)| n.clone()).collect();
            // Copying one message into every session would leak it into unrelated projects.
            if names.len() > 1 {
                names.sort();
                bail!("several agents are running here; address one of them by name: {}", names.join(", "));
            }
            names.pop().unwrap_or_else(|| "*".into())
        } else {
            ev.to.clone()
        };
        // What waits here has not been read, so none of it makes room for something new. The new message is refused
        // instead, and its sender hears why. Notices of this node are few and have no other way to be heard.
        let waiting: usize = st.queues.values().flatten().chain(st.handed.values().flat_map(|(_, m, _)| m)).map(|e| e.body.len()).sum();
        if waiting + ev.body.len() > QUEUED_BYTES_MAX && ev.from != NOTICE_FROM {
            bail!("{} MB of unread messages are waiting on this machine; it takes no more until some are read", QUEUED_BYTES_MAX >> 20);
        }
        match st.queues.get(&to) {
            None if st.queues.len() >= QUEUES_MAX => bail!("too many waiting queues"),
            Some(q) if q.len() >= QUEUE_MAX && ev.from != NOTICE_FROM => bail!("{to} has {QUEUE_MAX} unread messages and takes no more until some are read"),
            _ => {}
        }
        st.queues.entry(to.clone()).or_default().push_back(Event { to: to.clone(), ..ev.clone() });
        if let Some((_, peer)) = ev.from.rsplit_once('@') {
            Self::talked(st, &to, peer);
        }
        self.announce(st, &to, [&ev]);
        if st.sessions.contains_key(&to) {
            return Ok("delivered".into());
        }
        if Self::heir(st, &ev.to).is_some() {
            return Ok("held; another session of that project gets it if this one does not come back".into());
        }
        if self.wake(st, &ev.to) {
            return Ok("held; waking agent".into());
        }
        Ok("held until the agent connects".into())
    }

    /// Tells everyone who waits for this agent's messages that there are some.
    fn announce<'a>(&self, st: &State, to: &str, msgs: impl IntoIterator<Item = &'a Event>) {
        let s = st.sessions.get(to);
        let about = s.and_then(|s| s.about.as_ref());
        for ev in msgs {
            let _ = self.watch.send(json!({"ev": "arrived", "to": to, "about": about, "from": ev.from, "file": ev.file.is_some()}).to_string());
        }
        if let Some(s) = s {
            // Both the channel pusher and a waiting courier_inbox must wake; the stored permit covers a pusher that is busy.
            s.notify.notify_waiters();
            s.notify.notify_one();
        }
        self.changed.notify_waiters();
    }

    /// Starts the configured command for an agent that is not running. Off unless the user turned it on; the command
    /// is fixed, gets no message text, and runs with the permissions the user gave that program, nothing more.
    fn wake(self: &Arc<Self>, st: &mut State, agent: &str) -> bool {
        let cfg = self.cfg();
        let due = |k: &str, every: Duration| st.woken.get(k).is_none_or(|t| t.elapsed() > every);
        if cfg.wake.is_empty() || agent == "*" || !(cfg.wake_agents.is_empty() || cfg.wake_agents.iter().any(|a| a == agent)) {
            return false;
        }
        let Some(newest) = st.queues.get(agent).and_then(|q| q.back()).map(|e| e.id.clone()) else { return false };
        // An agent that was started but did not read must not be started for the same message again and again.
        if st.woken_for.get(agent) == Some(&newest) || !due(agent, WAKE_EVERY) || !due("", Duration::from_secs(5)) {
            return false;
        }
        st.woken.insert(agent.to_string(), Instant::now());
        st.woken.insert(String::new(), Instant::now());
        st.woken_for.insert(agent.to_string(), newest);
        let program = crate::setup::moved_claude(&cfg.wake[0], crate::setup::find_claude);
        let mut cmd = tokio::process::Command::new(&program);
        cmd.args(&cfg.wake[1..]).env("AGENTCOURIER_NAME", agent).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        let run = config::random_hex(8);
        cmd.env("AGENTCOURIER_RUN", &run);
        // This node may itself have been started from a Claude Code session; the new one is not part of it.
        for k in ["CLAUDECODE", "CLAUDE_PID", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_CHILD_SESSION", "CLAUDE_CODE_MESSAGING_SOCKET", "CLAUDE_CODE_MESSAGING_TOKEN", "CLAUDE_CODE_SESSION_ATTENDED"] {
            cmd.env_remove(k);
        }
        if let Some(h) = config::custom_home() {
            cmd.env("AGENTCOURIER_HOME", std::path::absolute(&h).unwrap_or(h));
        }
        if let Some(d) = st.homes.get(agent).and_then(|h| h.root.as_ref()).filter(|d| Path::new(d).is_dir()) {
            cmd.current_dir(d);
        }
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        match cmd.spawn() {
            Ok(mut c) => {
                st.runs.insert(run.clone(), vec![]);
                let (n, agent) = (self.clone(), agent.to_string());
                tokio::spawn(async move {
                    let ok = c.wait().await.is_ok_and(|s| s.success());
                    if !ok {
                        log!("the run started for {agent} ended with an error");
                    }
                    n.run_ended(&run, ok);
                });
                true
            }
            Err(e) => {
                log!("wake {}: {e}", program.display());
                false
            }
        }
    }

    /// A run that this node started is over. If it failed, e.g. at a usage limit, it may not have seen what it was given,
    /// and nobody was there to notice. That is unread again then and waits for the next session.
    fn run_ended(&self, run: &str, ok: bool) {
        let mut st = self.st.lock().unwrap();
        for sid in st.runs.remove(run).unwrap_or_default().into_iter().rev() {
            self.release(&mut st, sid, ok);
        }
    }

    /// The running session that gets the messages of a name nobody has any more, and whether it is the very session
    /// that had the name (it was renamed, or works in another folder now). Otherwise it is the longest running one of
    /// the same project and tool.
    fn heir(st: &State, name: &str) -> Option<(String, bool)> {
        let h = st.homes.get(name)?;
        let same = |s: &Session| h.session.is_some() && s.who.session == h.session;
        let of_project = |s: &Session| !h.project.is_empty() && s.who.project.as_ref() == Some(&h.project);
        let found = st.sessions.iter().filter(|(_, s)| !s.who.transient && (same(s) || of_project(s)));
        found.min_by_key(|(_, s)| (!same(s), s.sid)).map(|(n, s)| (n.clone(), same(s)))
    }

    /// Moves what waits for one name to another. The session there is told about it as about any new message.
    fn hand_over(&self, st: &mut State, from: &str, to: &str) {
        let Some(q) = st.queues.remove(from) else { return };
        for ev in &q {
            st.told.remove(&ev.id);
        }
        let mine = st.queues.entry(to.to_string()).or_default();
        mine.extend(q.iter().cloned());
        mine.make_contiguous().sort_by_key(|e| e.ts);
        self.announce(st, to, &q);
    }

    /// Hands messages for names nobody has any more to the next session of their project, and starts agents whose
    /// message came too soon after the last start.
    fn rehome(self: &Arc<Self>, starting: bool) {
        let mut st = self.st.lock().unwrap();
        let t = now();
        let orphans: Vec<String> = st.queues.iter().filter(|(n, q)| !q.is_empty() && *n != "*" && !st.sessions.contains_key(*n)).map(|(n, _)| n.clone()).collect();
        for name in orphans {
            let Some((heir, renamed)) = Self::heir(&st, &name) else {
                if !starting {
                    self.wake(&mut st, &name);
                }
                continue;
            };
            if starting && !renamed {
                continue;
            }
            if !renamed && st.homes.get(&name).is_none_or(|h| t.saturating_sub(h.last_live) < ADOPT_AFTER) {
                continue;
            }
            log!("messages for {name} go to {heir}, a session of the same project");
            self.hand_over(&mut st, &name, &heir);
        }
        let State { told, queues, .. } = &mut *st;
        if !told.is_empty() {
            let waiting: HashSet<&str> = queues.values().flatten().map(|e| e.id.as_str()).collect();
            told.retain(|id, _| waiting.contains(id.as_str()));
        }
    }

    /// Counts how long paired machines have been without a connection.
    fn count_away(&self) {
        let cfg = self.cfg();
        let mut st = self.st.lock().unwrap();
        let State { away, links, .. } = &mut *st;
        away.retain(|p, _| cfg.peer(p).is_some() && !links.contains_key(p));
        let mut news = false;
        for p in cfg.peer.iter().filter(|p| !links.contains_key(&p.name)) {
            let a = away.entry(p.name.clone()).or_insert(Away { secs: 0, told: HashSet::new() });
            let before = a.secs;
            a.secs += BEAT.as_secs();
            news |= before < cfg.offline_alert_secs && a.secs >= cfg.offline_alert_secs;
        }
        if news {
            self.changed.notify_waiters();
        }
    }

    /// Remembers which machines an agent writes with; only those matter to it when they are gone.
    fn talked(st: &mut State, agent: &str, peer: &str) {
        if let Some(h) = st.homes.get_mut(agent) {
            h.talks.retain(|_, t| now().saturating_sub(*t) < TALK_SECS);
            h.talks.insert(peer.to_string(), now());
        }
    }

    /// Machines this agent writes with that have been gone for some minutes. Told once per outage: without this, an agent
    /// goes on waiting for messages that cannot come.
    fn out_of_reach(&self, st: &mut State, agent: &str) -> Option<Value> {
        let limit = self.cfg().offline_alert_secs;
        let State { homes, away, tunnels, .. } = st;
        let talks = &homes.get(agent)?.talks;
        let mut gone = vec![];
        for (p, a) in away.iter_mut() {
            let matters = talks.get(p).is_some_and(|t| now().saturating_sub(*t) < TALK_SECS);
            if limit > 0 && a.secs >= limit && matters && a.told.insert(agent.to_string()) {
                gone.push(json!({"name": p, "for": span(a.secs)}));
            }
        }
        if gone.is_empty() {
            return None;
        }
        // Not what ssh said: that can be text from the server, and this goes to an agent.
        let why = |t: &TunnelState| if t.plan.is_empty() { String::new() } else { format!(": {}", t.plan) };
        let notes: Vec<String> = tunnels.iter().filter(|(_, t)| !t.up).map(|(id, t)| format!("SSH tunnel \"{id}\" is not open{}", why(t))).collect();
        Some(json!({"event": "offline", "agent": agent, "machines": gone, "tunnels": notes}))
    }

    /// Which agent a waiting program belongs to right now. Looked up every time, so renaming a session changes nothing for it.
    fn waits_for(st: &State, w: &Waiting) -> Option<String> {
        if let Some(a) = &w.agent {
            return Some(a.clone());
        }
        let by = |f: &dyn Fn(&Session) -> Option<usize>| st.sessions.iter().filter_map(|(n, s)| f(s).map(|d| ((d, s.sid), n))).min().map(|(_, n)| n.clone());
        if w.session.is_some() || w.pid.is_some() {
            // A session started from another one descends from both; it belongs to the nearest.
            return by(&|s| w.pid.and_then(|p| s.who.pids.iter().position(|x| *x == p))).or_else(|| by(&|s| (w.session.is_some() && s.who.session == w.session).then_some(0)));
        }
        let mut here = st.sessions.iter().filter(|(_, s)| w.root.is_some() && s.who.root.as_deref().map(config::same_folder) == w.root.as_deref().map(config::same_folder));
        match (here.next(), here.next()) {
            (Some((n, _)), None) => Some(n.clone()),
            _ => None,
        }
    }

    /// Waits until messages are waiting for a session, without taking or revealing them. Messages that were already
    /// there count at once, so nothing can slip through between two waits.
    async fn wait(&self, w: Waiting, limit: Option<Duration>, mut closed: tokio::sync::watch::Receiver<bool>) -> Value {
        let start = Instant::now();
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        let (process, told) = (w.process(), w.told());
        if w.hook {
            let mut st = self.st.lock().unwrap();
            if st.hooks.len() > 1024 {
                st.hooks.clear();
            }
            st.hooks.insert(process.clone(), id);
            if st.hooked.len() > 1024 {
                st.hooked.clear();
            }
            st.hooked.extend(w.pid);
            self.changed.notify_waiters();
        } else if w.agent.is_none() {
            self.st.lock().unwrap().watching.insert(id, w.clone());
        }
        let (mut known, mut waited, mut settled) = (start, false, false);
        let end = loop {
            let change = self.changed.notified();
            tokio::pin!(change);
            change.as_mut().enable();
            let mut look_again = Duration::from_secs(30);
            {
                let mut st = self.st.lock().unwrap();
                if *closed.borrow() {
                    break json!({"event": "closed"});
                }
                if w.hook && st.hooks.get(&process) != Some(&id) {
                    break json!({"event": "replaced"});
                }
                match Self::waits_for(&st, &w) {
                    // A script that runs claude -p asked for something else than reading messages.
                    Some(agent) if w.hook && st.sessions.get(&agent).is_some_and(|s| s.who.transient) => break json!({"event": "gone"}),
                    Some(agent) => {
                        known = Instant::now();
                        let State { queues, told: seen, .. } = &mut *st;
                        let q = queues.get(&agent).filter(|q| !q.is_empty());
                        let news = q.is_some_and(|q| !w.hook || q.iter().any(|e| seen.get(&e.id).is_none_or(|t| t.to != told || t.remind())));
                        if news && (settled || !waited) {
                            let q = q.unwrap();
                            if w.hook {
                                for e in q {
                                    let times = seen.get(&e.id).filter(|t| t.to == told).map_or(0, |t| t.times) + 1;
                                    seen.insert(e.id.clone(), Told { to: told.clone(), times, at: Instant::now() });
                                }
                            }
                            break json!({"event": "messages", "agent": agent, "count": q.len(), "from": senders(q), "files": q.iter().filter(|e| e.file.is_some()).count()});
                        }
                        settled = news;
                        if let Some(d) = q.into_iter().flatten().filter_map(|e| seen.get(&e.id)?.due()).min() {
                            look_again = look_again.min(d);
                        }
                        // A script that waits for a name (--as) asked for messages only.
                        if let Some(v) = (!news && w.agent.is_none()).then(|| self.out_of_reach(&mut st, &agent)).flatten() {
                            break v;
                        }
                    }
                    None if known.elapsed() > WAIT_UNKNOWN => break json!({"event": "gone"}),
                    None => {}
                }
            }
            if limit.is_some_and(|l| start.elapsed() >= l) {
                break json!({"event": "timeout"});
            }
            waited = true;
            let nap = if settled { WAIT_SETTLE } else { look_again };
            let nap = limit.map_or(nap, |l| nap.min(l.saturating_sub(start.elapsed())));
            tokio::select! {
                _ = sleep(nap) => {}
                _ = change, if !settled => {}
                _ = closed.changed() => {}
            }
        };
        let mut st = self.st.lock().unwrap();
        st.watching.remove(&id);
        if st.hooks.get(&process) == Some(&id) {
            st.hooks.remove(&process);
        }
        end
    }

    fn presence(&self, st: &State) -> P2p {
        let cfg = self.cfg();
        let owner = Some(cfg.owner.clone()).filter(|o| !o.is_empty()).or_else(|| std::env::var("USER").or_else(|_| std::env::var("USERNAME")).ok());
        let about = st.sessions.iter().filter_map(|(k, s)| s.about.clone().map(|a| (k.clone(), a))).collect();
        P2p::Presence { agents: st.sessions.keys().cloned().collect(), owner, about, caps: vec![CAP_FILES2.into()] }
    }

    fn broadcast_presence(&self, st: &State) {
        let p = self.presence(st);
        for l in st.links.values() {
            let _ = l.tx.send(p.clone());
        }
    }

    /// Desktop notice that names only the sender; message text never reaches the notifier.
    fn alert(&self, from: &str, to: &str, what: &str) {
        if !self.cfg().notify {
            return;
        }
        {
            let mut st = self.st.lock().unwrap();
            if st.notified.get(from).is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
                return;
            }
            if st.notified.len() > 1024 {
                st.notified.clear();
            }
            st.notified.insert(from.to_string(), Instant::now());
        }
        if let Some(mut cmd) = notifier(&format!("{what} from {from} for {to}")) {
            cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
            if let Ok(mut c) = cmd.spawn() {
                tokio::spawn(async move { let _ = c.wait().await; });
            }
        }
    }

    async fn await_ack(&self, id: &str, wrx: oneshot::Receiver<(bool, String)>, wait: Duration, peer: &str) -> Result<String> {
        match timeout(wait, wrx).await {
            Ok(Ok((true, s))) => Ok(s),
            Ok(Ok((false, s))) => bail!("rejected by {peer}: {s}"),
            _ => {
                self.st.lock().unwrap().waiters.remove(id);
                Ok("queued; will be sent when the peer is reachable".into())
            }
        }
    }

    /// `id`: from a client that asks again if this node ends before it answers. What was taken already is not taken twice.
    async fn send(self: &Arc<Self>, from: &str, to: &str, text: &str, thread: Option<String>, id: Option<&str>) -> Result<Value> {
        let guard = self.guard();
        if text.len() > guard.cfg.max_bytes {
            bail!("message larger than {} bytes", guard.cfg.max_bytes);
        }
        if !valid_thread(&thread) {
            bail!("invalid thread id (letters, digits, - _ . up to 64)");
        }
        let (agent, peer) = split_addr(to)?;
        let (body, redacted) = guard.clean(text);
        // It would wake the other agent for nothing. Models sometimes put their text into a field with another name.
        if body.trim().is_empty() {
            bail!("nothing was sent: the message has no 'text'");
        }
        let id = id_or_new(id);
        let ts = now();
        let mut status = match &peer {
            None => {
                let ev = Event { id: id.clone(), from: from.into(), to: agent, thread, body, ts, redacted: strs(&redacted), file: None };
                let (tx, rx) = oneshot::channel();
                let status = {
                    let mut st = self.st.lock().unwrap();
                    if Self::is_here(&st, "", &id) {
                        ALREADY_HERE.to_string()
                    } else {
                        let status = self.deliver_in(&mut st, ev)?;
                        Self::remember(&mut st, "", &id);
                        st.unsaved.push(Unsaved::Local(tx));
                        status
                    }
                };
                self.persist_now();
                let _ = timeout(SAVE_WAIT, rx).await;
                status
            }
            Some(p) => {
                let m = Msg { id: id.clone(), from: from.into(), to: agent, thread, body, ts, n: self.ids.fetch_add(1, Ordering::Relaxed) };
                let (wtx, wrx) = oneshot::channel();
                {
                    let mut st = self.st.lock().unwrap();
                    // Under the lock: with a new name for the machine, everything under the old one moves.
                    if self.cfg().peer(p).is_none() {
                        bail!("unknown peer {p:?}; see courier_peers");
                    }
                    if st.unacked.values().filter(|(q, _)| q == p).count() >= QUEUE_MAX {
                        bail!("too many unconfirmed messages to {p}");
                    }
                    Self::talked(&mut st, from, p);
                    // Not past messages the peer has yet to take (see `resend`).
                    let first = st.outbox.get(p).is_none_or(VecDeque::is_empty);
                    if st.unacked.contains_key(&id) || st.outbox.get(p).is_some_and(|q| q.iter().any(|m| m.id == id)) {
                        // Under way since before this node started.
                    } else if let Some(tx) = st.links.get(p).filter(|_| first).map(|l| l.tx.clone()) {
                        st.unacked.insert(id.clone(), (p.clone(), m.clone()));
                        let _ = tx.send(P2p::Msg(m));
                    } else {
                        let q = st.outbox.entry(p.clone()).or_default();
                        if q.len() >= QUEUE_MAX {
                            bail!("outbox for {p} is full");
                        }
                        q.push_back(m);
                    }
                    st.waiters.insert(id.clone(), (p.clone(), wtx));
                }
                self.persist_now();
                let mut status = self.await_ack(&id, wrx, ACK_WAIT, p).await?;
                let limit = self.cfg().offline_alert_secs;
                let State { away, links, .. } = &mut *self.st.lock().unwrap();
                // Said here, so the agent need not be woken for it any more.
                if let Some(a) = away.get_mut(p).filter(|a| limit > 0 && a.secs >= limit && !links.contains_key(p)) {
                    a.told.insert(from.to_string());
                    status += &format!(" (no connection for {})", span(a.secs));
                }
                status
            }
        };
        // Delivered messages do not need it: they are on disk on the other machine.
        if let Some(e) = self.saved.lock().unwrap().error.as_ref().filter(|_| status.starts_with("queued") || peer.is_none()) {
            status += &format!(" (but not saved on this machine yet, so it would be lost if this machine is switched off now: {e})");
        }
        self.audit(json!({"ts": ts, "dir": "out", "peer": peer, "id": id, "from": from, "to": to, "bytes": text.len(), "redacted": redacted, "status": status}));
        Ok(json!({"id": id, "status": status, "redacted": redacted}))
    }

    /// `id`: as for `send`. The receiver goes on where a transfer with this id stopped.
    async fn send_file(self: &Arc<Self>, from: &str, root: Option<&Path>, to: &str, path: &str, note: Option<&str>, id: Option<&str>) -> Result<Value> {
        let cfg = self.cfg();
        if !cfg.files.enabled {
            bail!("file exchange is turned off on this machine");
        }
        let (agent, peer) = split_addr(to)?;
        let Some(p) = peer else { bail!("files go to agents on other machines; sessions on this machine can open the path directly") };
        if agent == "*" {
            bail!("send files to one agent, not *");
        }
        if !cfg.peer(&p).ok_or_else(|| anyhow!("unknown peer {p:?}"))?.files {
            bail!("file exchange with {p} is turned off (agentcourier files {p} on)");
        }
        let root = root.ok_or_else(|| anyhow!("no project folder known; start agentcourier mcp inside the project or pass --root"))?;
        let shown = root.display().to_string();
        let root = std::fs::canonicalize(root)?;
        // With the home folder as "project", a manipulated agent could reach every personal file.
        let homes = ["HOME", "USERPROFILE"].into_iter().filter_map(std::env::var_os).filter_map(|h| std::fs::canonicalize(h).ok());
        if homes.into_iter().any(|h| h.starts_with(&root)) {
            bail!("refused: {shown} is your home folder or contains it; open a project folder instead");
        }
        let full = std::fs::canonicalize(root.join(path)).map_err(|e| anyhow!("{path}: {e}"))?;
        if !full.starts_with(&root) {
            bail!("only files inside {shown} can be sent");
        }
        if files::sensitive(&full) {
            bail!("refused: {path} looks like a credential or key file");
        }
        let meta = std::fs::metadata(&full)?;
        if !meta.is_file() {
            bail!("{path} is not a regular file");
        }
        if meta.len() > cfg.files.max_bytes {
            bail!("file larger than {} bytes", cfg.files.max_bytes);
        }
        let size = meta.len();
        let note = note.map(|n| self.guard().clean(&n.chars().take(4096).collect::<String>()).0);
        let id = id_or_new(id);
        let name = files::safe_name(&full.file_name().unwrap_or_default().to_string_lossy());
        let sent = Arc::new(AtomicU64::new(0));
        let soon = |st: &State| !st.links.contains_key(&p) && st.away.get(&p).is_none_or(|a| a.secs < LINK_SOON.as_secs());
        let until = Instant::now() + LINK_SOON;
        while Instant::now() < until && soon(&self.st.lock().unwrap()) {
            sleep(Duration::from_millis(100)).await;
        }
        {
            let mut st = self.st.lock().unwrap();
            if !st.links.contains_key(&p) {
                bail!("{p} is offline; files are only sent to connected machines");
            }
            Self::talked(&mut st, from, &p);
            let file = Sending { from: from.into(), to: to.into(), name: name.clone(), size };
            st.outgoing.insert(id.clone(), Outgoing { peer: p.clone(), file, sent: sent.clone(), background: false });
        }
        let (done_tx, done_rx) = oneshot::channel::<std::result::Result<String, String>>();
        let (n, from, to, fid, fname) = (self.clone(), from.to_string(), to.to_string(), id.clone(), name.clone());
        tokio::spawn(async move {
            let snap = outgoing_dir().join(&fid);
            let res = async {
                std::fs::create_dir_all(outgoing_dir())?;
                // Checking, hashing and copying happen in one pass, so what is sent is exactly what was checked.
                let (src, s2, guard, fcfg) = (full.clone(), snap.clone(), n.guard(), n.cfg().files.clone());
                let prep = tokio::task::spawn_blocking(move || files::prepare(&src, size, &s2, |b| guard.redact(b).1)).await??;
                if prep.kind == Kind::Executable && !fcfg.allow_executables {
                    bail!("refused: executable content");
                }
                if prep.hits.iter().any(|h| ["private_key", "token", "secret", "credentials"].contains(h)) {
                    bail!("refused: the file contains secrets ({})", prep.hits.join(", "));
                }
                if fcfg.block_pii && !prep.hits.is_empty() {
                    bail!("refused: the file contains personal data ({})", prep.hits.join(", "));
                }
                if prep.kind == Kind::Text && prep.uncertain {
                    bail!("refused: this text file could not be checked for secrets reliably (very long runs of lines ending in ':' or '='); compress it and send the archive");
                }
                let fm = FileMeta { id: fid.clone(), from: from.clone(), to: agent, name: fname.clone(), size, hash: prep.hash, note, ts: now() };
                n.push_file(&p, &fm, prep.snapshot.as_deref().unwrap_or(&full), &sent).await
            }
            .await
            .map_err(|e| e.to_string());
            let _ = std::fs::remove_file(&snap);
            let status = match &res {
                Ok(s) | Err(s) => s.clone(),
            };
            n.audit(json!({"ts": now(), "dir": "out", "peer": p, "id": fid, "from": from, "to": to, "file": fname, "bytes": size, "status": status}));
            if let Err(res) = done_tx.send(res) {
                // The agent stopped waiting; tell it how the transfer ended. The receiver wrote the status, so it is quoted.
                let body = match res {
                    Ok(s) => format!("Your file {fname} ({size} bytes) has arrived at {to}. The receiving machine reports: \"{s}\"."),
                    Err(e) => format!("Your file {fname} could not be sent to {to}: {e}"),
                };
                let _ = n.deliver(Event { id: config::random_hex(16), from: NOTICE_FROM.into(), to: from, thread: None, body, ts: now(), redacted: vec![], file: None });
            }
            // Only after that: there is no moment in which nobody would tell the agent (see `run`).
            n.st.lock().unwrap().outgoing.remove(&fid);
            n.persist_now();
        });
        match timeout(FILE_SYNC_WAIT, done_rx).await {
            Ok(Ok(Ok(status))) => Ok(json!({"id": id, "file": name, "bytes": size, "status": status})),
            Ok(Ok(Err(e))) => Err(anyhow!(e)),
            _ => {
                // The next node has to know of this file, or nobody would send the message that is promised here.
                let (tx, rx) = oneshot::channel();
                {
                    let mut st = self.st.lock().unwrap();
                    if let Some(o) = st.outgoing.get_mut(&id) {
                        o.background = true;
                    }
                    st.unsaved.push(Unsaved::Local(tx));
                }
                self.persist_now();
                let _ = timeout(SAVE_WAIT, rx).await;
                let mut status = "still sending in the background; you will get a message when it has arrived".to_string();
                if let Some(e) = &self.saved.lock().unwrap().error {
                    status += &format!(" (but this is not saved on this machine yet, so that message would not come if this machine is switched off now: {e})");
                }
                Ok(json!({"id": id, "file": name, "bytes": size, "status": status}))
            }
        }
    }

    fn link_is(&self, p: &str, lid: u64) -> bool {
        self.st.lock().unwrap().links.get(p).is_some_and(|l| l.id == lid)
    }

    /// Streams a file to a peer and returns its verdict. After a lost connection it resumes where it stopped,
    /// if the peer supports that; older peers get the file the old way and cannot resume.
    async fn push_file(self: &Arc<Self>, p: &str, fm: &FileMeta, path: &Path, sent: &AtomicU64) -> Result<String> {
        let (mut lost, mut attempts): (Option<Instant>, u32) = (None, 0);
        loop {
            let link = {
                let st = self.st.lock().unwrap();
                st.links.get(p).zip(st.remote.get(p)).map(|(l, r)| (l.id, l.tx.clone(), l.data.clone(), r.caps.iter().any(|c| c == CAP_FILES2)))
            };
            let Some((lid, tx, data, v2)) = link else {
                if lost.get_or_insert_with(Instant::now).elapsed() > RESUME_WAIT {
                    bail!("{p} went offline; the transfer stopped");
                }
                sleep(Duration::from_millis(500)).await;
                continue;
            };
            attempts += 1;
            if attempts > RESUME_ATTEMPTS {
                bail!("the connection to {p} kept breaking; the transfer stopped");
            }
            let (wtx, mut wrx) = oneshot::channel();
            self.st.lock().unwrap().waiters.insert(fm.id.clone(), (p.to_string(), wtx));
            let res = if v2 { self.push_raw(p, lid, &tx, &data, fm, path, sent, &mut wrx).await } else { self.push_json(p, lid, &data, fm, path, sent, &mut wrx).await };
            {
                let mut st = self.st.lock().unwrap();
                st.waiters.remove(&fm.id);
                st.accepts.remove(&fm.id);
            }
            match res {
                Ok(Some(s)) => return Ok(s),
                Ok(None) if v2 => lost = Some(Instant::now()),
                Ok(None) => bail!("the connection to {p} was lost; send the file again"),
                Err(e) => return Err(e),
            }
        }
    }

    /// Offers the file, then streams raw frames from where the receiver says it stands. None: the connection went away.
    #[allow(clippy::too_many_arguments)]
    async fn push_raw(
        &self,
        p: &str,
        lid: u64,
        tx: &mpsc::UnboundedSender<P2p>,
        data: &mpsc::Sender<Vec<u8>>,
        fm: &FileMeta,
        path: &Path,
        sent: &AtomicU64,
        wrx: &mut oneshot::Receiver<(bool, String)>,
    ) -> Result<Option<String>> {
        let (atx, mut arx) = oneshot::channel();
        self.st.lock().unwrap().accepts.insert(fm.id.clone(), (p.to_string(), atx));
        if tx.send(P2p::FileOffer(fm.clone())).is_err() {
            return Ok(None);
        }
        let started = Instant::now();
        let offset = loop {
            tokio::select! {
                a = &mut arx => match a { Ok(o) => break o, Err(_) => return Ok(None) },
                r = &mut *wrx => return verdict(p, r),
                _ = sleep(Duration::from_secs(1)) => {
                    // The offer can be lost with a connection that was replaced, as happens right after pairing.
                    if !self.link_is(p, lid) {
                        return Ok(None);
                    }
                    if started.elapsed() > FILE_ACCEPT_WAIT {
                        bail!("{p} did not answer the file offer");
                    }
                }
            }
        };
        if offset > fm.size {
            bail!("{p} reported an impossible resume position");
        }
        sent.store(offset, Ordering::Relaxed);
        let mut f = tokio::fs::File::open(path).await?;
        f.seek(std::io::SeekFrom::Start(offset)).await?;
        let (mut pos, mut buf) = (offset, vec![0u8; CHUNK]);
        while pos < fm.size {
            if let Ok(r) = wrx.try_recv() {
                return verdict(p, Ok(r));
            }
            let n = read_full(&mut f, &mut buf[..CHUNK.min((fm.size - pos) as usize)]).await?;
            if n == 0 {
                bail!("the file got shorter while it was being sent");
            }
            let mut frame = Vec::with_capacity(41 + n);
            frame.push(0);
            frame.extend_from_slice(fm.id.as_bytes());
            frame.extend_from_slice(&pos.to_be_bytes());
            frame.extend_from_slice(&buf[..n]);
            if data.send(frame).await.is_err() {
                return Ok(None);
            }
            pos += n as u64;
            sent.store(pos, Ordering::Relaxed);
        }
        if data.send(serde_json::to_vec(&P2p::FileDone { id: fm.id.clone() })?).await.is_err() {
            return Ok(None);
        }
        self.wait_verdict(p, lid, fm.size, wrx).await
    }

    /// The protocol older versions understand: start, base64 chunks, end. Streamed, but cannot resume.
    #[allow(clippy::too_many_arguments)]
    async fn push_json(
        &self,
        p: &str,
        lid: u64,
        data: &mpsc::Sender<Vec<u8>>,
        fm: &FileMeta,
        path: &Path,
        sent: &AtomicU64,
        wrx: &mut oneshot::Receiver<(bool, String)>,
    ) -> Result<Option<String>> {
        if data.send(serde_json::to_vec(&P2p::FileStart(fm.clone()))?).await.is_err() {
            return Ok(None);
        }
        let mut f = tokio::fs::File::open(path).await?;
        let (mut pos, mut seq, mut buf) = (0u64, 0u64, vec![0u8; CHUNK]);
        while pos < fm.size {
            // An older receiver may refuse the file at the start; stop sending then.
            if let Ok(r) = wrx.try_recv() {
                return verdict(p, Ok(r));
            }
            let n = read_full(&mut f, &mut buf[..CHUNK.min((fm.size - pos) as usize)]).await?;
            if n == 0 {
                bail!("the file got shorter while it was being sent");
            }
            let m = P2p::FileChunk { id: fm.id.clone(), seq, data: BASE64.encode(&buf[..n]) };
            if data.send(serde_json::to_vec(&m)?).await.is_err() {
                return Ok(None);
            }
            pos += n as u64;
            seq += 1;
            sent.store(pos, Ordering::Relaxed);
        }
        if data.send(serde_json::to_vec(&P2p::FileEnd { id: fm.id.clone() })?).await.is_err() {
            return Ok(None);
        }
        self.wait_verdict(p, lid, fm.size, wrx).await
    }

    /// The receiver's verdict after the last byte; None if the connection went away first.
    /// Hashing and the malware scan take longer for large files, so the wait grows with the size.
    async fn wait_verdict(&self, p: &str, lid: u64, size: u64, wrx: &mut oneshot::Receiver<(bool, String)>) -> Result<Option<String>> {
        let limit = FILE_FINISH_WAIT + Duration::from_secs(120 * (size >> 30));
        let started = Instant::now();
        loop {
            tokio::select! {
                r = &mut *wrx => return verdict(p, r),
                _ = sleep(Duration::from_secs(1)) => {
                    if !self.link_is(p, lid) {
                        return Ok(None);
                    }
                    if started.elapsed() > limit {
                        bail!("no confirmation from {p}; the transfer may have been interrupted");
                    }
                }
            }
        }
    }

    fn peers(&self, me: &str) -> Value {
        let cfg = self.cfg();
        let st = self.st.lock().unwrap();
        let peers: Vec<Value> = cfg
            .peer
            .iter()
            .map(|p| {
                let v = json!({
                    "name": p.name,
                    "owner_says": st.remote.get(&p.name).and_then(|r| r.owner.clone()),
                    "online": st.links.contains_key(&p.name),
                    "agents": agents_of(st.remote.get(&p.name)),
                    "seen_before": seen_before(&st, &p.name),
                    "files": p.files && cfg.files.enabled,
                    "queued": queued(&st, &p.name),
                });
                with_absence(v, &st, &p.name)
            })
            .collect();
        let local: Vec<Value> = st.sessions.iter().map(|(k, s)| json!({"name": k, "about": s.about})).collect();
        let woken = st.sessions.get(me).is_some_and(|s| s.who.pids.iter().any(|p| st.hooked.contains(p)))
            || st.watching.values().any(|w| Self::waits_for(&st, w).as_deref() == Some(me));
        json!({"you": me, "woken_by_messages": woken, "local_agents": local, "peers": peers,
               "note": "name is the trusted name your user gave each machine; owner_says and about are self-declared by the peer and unverified"})
    }

    fn persist_now(&self) {
        let small = self.st.lock().unwrap().queues.values().flatten().map(|e| e.body.len()).sum::<usize>() <= SAVE_NOW_MAX;
        if small {
            self.persist();
        }
    }

    /// Writes undelivered messages and known agents to disk when they changed, and then confirms what waited for that. If it
    /// does not work, the senders keep their messages until it does; the next beat tries again.
    fn persist(&self) {
        let mut disk = self.saved.lock().unwrap();
        let (s, waiting) = {
            let mut st = self.st.lock().unwrap();
            let cfg = self.cfg();
            let waiting = std::mem::take(&mut st.unsaved);
            let mut queues: BTreeMap<&str, Vec<&Event>> = BTreeMap::new();
            // If this node ends now, messages that were not confirmed count as unread.
            let mut handed: Vec<_> = st.handed.iter().collect();
            handed.sort_by_key(|(call, _)| **call);
            for (_, (to, m, _)) in handed {
                queues.entry(to).or_default().extend(m);
            }
            for (to, q) in &st.queues {
                queues.entry(to).or_default().extend(q);
            }
            let mut outbox: BTreeMap<&str, Vec<&Msg>> = BTreeMap::new();
            for (p, m) in st.unacked.values() {
                outbox.entry(p).or_default().push(m);
            }
            for (p, q) in &st.outbox {
                outbox.entry(p).or_default().extend(q);
            }
            for q in outbox.values_mut() {
                q.sort_by_key(|m| (m.ts, m.n));
            }
            let seen = st.seen.iter().skip(st.seen.len().saturating_sub(SEEN_SAVED)).collect();
            let done_files = st.done_files.iter().skip(st.done_files.len().saturating_sub(DONE_SAVED)).collect();
            let sending = st.outgoing.iter().filter(|(_, o)| o.background).map(|(id, o)| (id, &o.file)).collect();
            (serde_json::to_string(&SavedRef { homes: &st.homes, seen, queues, outbox, known: &st.known, logins: &st.logins, done_files, sending, peers: &cfg.peer }).unwrap_or_default(), waiting)
        };
        if s != disk.text {
            if let Err(e) = config::replace_private(&state_file(), s.as_bytes()) {
                self.st.lock().unwrap().unsaved.splice(0..0, waiting);
                if disk.error.replace(format!("{e:#}")).is_none() {
                    log!("{} cannot be written: {e:#}; trying again every {} s", state_file().display(), BEAT.as_secs());
                }
                return;
            }
            disk.text = s;
        }
        if disk.error.take().is_some() {
            log!("{} is written again", state_file().display());
        }
        drop(disk);
        for u in waiting {
            match u {
                Unsaved::Peer { peer, id, status } => self.reply_late(&peer, id, Ok(status)),
                Unsaved::Local(tx) => {
                    let _ = tx.send(());
                }
            }
        }
    }

    /// Ends this node, but not with messages that only it has.
    async fn stop(self: &Arc<Self>) -> Result<Value> {
        let started = Instant::now();
        loop {
            self.persist();
            let Some(e) = self.saved.lock().unwrap().error.clone() else { break };
            if started.elapsed() > SAVE_WAIT {
                bail!("agentcourier still runs: it holds messages that it cannot save ({e})");
            }
            sleep(Duration::from_millis(200)).await;
        }
        let _ = std::fs::remove_file(config::home().join("node.lock"));
        // Ends the ssh processes, which would otherwise outlive this node.
        self.tunnel_gen.send_modify(|g| g.stop = true);
        let n = self.clone();
        tokio::spawn(async move {
            sleep(Duration::from_millis(300)).await;
            // What came in the meantime.
            n.persist();
            std::process::exit(0);
        });
        Ok(json!({"stopping": true}))
    }

    fn status(&self) -> Value {
        let cfg = self.cfg();
        // Looks for programs and services, so not while holding the lock.
        let scanner = files::scanner_name(&cfg.files);
        // Before the other lock, as in `persist`.
        let not_saved = self.saved.lock().unwrap().error.clone();
        let st = self.st.lock().unwrap();
        let peers: Vec<Value> = cfg
            .peer
            .iter()
            .map(|p| {
                let l = st.links.get(&p.name);
                let v = json!({
                    "name": p.name,
                    "key": p.key,
                    "addr": p.addr,
                    "online": l.is_some(),
                    "direction": l.map(|l| if l.i_initiated { "outbound" } else { "inbound" }),
                    "connected_secs": l.map(|l| l.since.elapsed().as_secs()),
                    "owner_says": st.remote.get(&p.name).and_then(|r| r.owner.clone()),
                    "agents": agents_of(st.remote.get(&p.name)),
                    "files": p.files,
                    "queued": queued(&st, &p.name),
                });
                with_absence(v, &st, &p.name)
            })
            .collect();
        let refused: Vec<Value> = st
            .refused
            .iter()
            .rev()
            .map(|(k, a, t)| json!({"key": k, "from": a, "secs_ago": t.elapsed().map(|d| d.as_secs()).unwrap_or(0)}))
            .collect();
        let invites: Vec<Value> = st
            .invites
            .iter()
            .filter(|i| i.expires > Instant::now())
            .map(|i| json!({"for": i.name, "expires_in_secs": i.expires.saturating_duration_since(Instant::now()).as_secs()}))
            .collect();
        let transfers: Vec<Value> = st
            .outgoing
            .iter()
            .map(|(id, o)| json!({"id": id, "direction": "out", "peer": o.peer, "file": o.file.name, "bytes": o.file.size, "done": o.sent.load(Ordering::Relaxed)}))
            .chain(st.incoming.values().map(|i| {
                json!({"id": i.meta.id, "direction": "in", "peer": i.peer, "file": files::safe_name(&i.meta.name), "bytes": i.meta.size, "done": i.got, "waiting_to_resume": i.detached.is_some()})
            }))
            .collect();
        let tunnels: Vec<Value> = cfg
            .tunnel
            .iter()
            .map(|t| {
                let s = st.tunnels.get(&t.id());
                json!({"id": t.id(), "ssh": t.ssh, "mode": t.mode, "server_port": t.server_port, "local_port": t.local_port, "up": s.is_some_and(|s| s.up),
                       "failed": s.is_some_and(|s| s.failed), "state": s.map(|s| s.note.as_str()), "next": s.map(|s| s.plan.as_str()).filter(|p| !p.is_empty())})
            })
            .collect();
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "tunnels": tunnels,
            "key": config::encode_key(&self.me.public),
            "listen": cfg.listen,
            "relay": cfg.relay.as_ref().map(|l| json!({"addr": l.addr, "connected": st.relay_up})),
            "encryption": "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s + ML-KEM-768",
            "local_agents": st.sessions.keys().collect::<Vec<_>>(),
            "peers": peers,
            "open_invites": invites,
            "transfers": transfers,
            "not_saved": not_saved,
            "refused_handshakes": refused,
            "files": {"enabled": cfg.files.enabled, "scanner": scanner, "inbox": files_dir().to_string_lossy()},
        })
    }

    fn invite(&self, name: &str, files: bool) -> Result<Value> {
        // Without a name, the machine that joins suggests its own.
        if !(name.is_empty() || valid_name(name)) {
            bail!("invalid name {name:?}");
        }
        if self.cfg().peer(name).is_some() {
            bail!("{name} is already a trusted peer");
        }
        let mut secret = [0u8; 16];
        getrandom::fill(&mut secret).map_err(|e| anyhow!("random: {e}"))?;
        let mut st = self.st.lock().unwrap();
        st.invites.retain(|i| i.expires > Instant::now() && (i.name.is_empty() || i.name != name));
        if st.invites.len() >= 16 {
            bail!("too many open invites");
        }
        st.invites.push(Invite { secret, name: name.into(), files, expires: Instant::now() + INVITE_TTL });
        Ok(json!({"code": encode_invite(&self.me.public, &secret), "for": name, "expires_in_secs": INVITE_TTL.as_secs(), "listen": self.cfg().listen, "relay": self.cfg().relay.is_some()}))
    }

    fn admin(self: &Arc<Self>, op: &str, req: &Value) -> Result<Value> {
        let s = |k: &str| req[k].as_str().unwrap_or("");
        let mut cfg = (*self.cfg()).clone();
        match op {
            "trust" => {
                let (name, key) = (s("name"), config::decode_key(s("key"))?);
                if !valid_name(name) {
                    bail!("invalid peer name {name:?}");
                }
                if key == self.me.public {
                    bail!("that is this machine's own key");
                }
                let addr = req["addr"].as_str().map(String::from);
                if addr.as_deref().is_some_and(|a| !a.contains(':')) {
                    bail!("address must be host:port");
                }
                cfg.peer.retain(|x| x.name != name && config::decode_key(&x.key).ok() != Some(key));
                cfg.peer.push(Peer { name: name.into(), key: config::encode_key(&key), addr, files: true });
            }
            "untrust" => {
                let before = cfg.peer.len();
                cfg.peer.retain(|x| x.name != s("name"));
                if cfg.peer.len() == before {
                    bail!("no peer named {}", s("name"));
                }
            }
            "files" => {
                let on = req["on"].as_bool().unwrap_or(false);
                cfg.peer.iter_mut().find(|p| p.name == s("name")).ok_or_else(|| anyhow!("no peer named {}", s("name")))?.files = on;
            }
            "owner" => {
                let o: String = self.guard().sanitize(s("owner")).replace(['\n', '\t'], " ").trim().chars().take(80).collect();
                cfg.owner = o;
            }
            "rename" => {
                let (old, new) = (s("name"), s("new"));
                if !valid_name(new) {
                    bail!("invalid name {new:?} (letters, digits, - _ . up to 64)");
                }
                if cfg.peer(new).is_some() {
                    bail!("the name {new} is already used");
                }
                // The live link closes, because its name is gone, and comes back under the new one. `apply` moves the rest.
                cfg.peer.iter_mut().find(|p| p.name == old).ok_or_else(|| anyhow!("no peer named {old}"))?.name = new.into();
            }
            "reload" => {
                cfg = config::load()?;
                // The user's word that a refused login works now.
                self.st.lock().unwrap().logins.clear();
            }
            "wake" => {
                let list = |k: &str| -> Vec<String> { req[k].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default() };
                (cfg.wake, cfg.wake_agents) = (list("command"), list("agents"));
                if let Some(bad) = cfg.wake_agents.iter().find(|a| !valid_name(a)) {
                    bail!("invalid agent name {bad:?}");
                }
            }
            "tunnel" => {
                let t: Tunnel = serde_json::from_value(req["tunnel"].clone()).map_err(|e| anyhow!("invalid tunnel: {e}"))?;
                t.check()?;
                cfg.tunnel.retain(|x| x.id() != t.id());
                if req["on"].as_bool() == Some(true) {
                    let mut st = self.st.lock().unwrap();
                    // Somebody asks for this one now. With a password that was refused, even that has to wait.
                    if !cfg.tunnel.iter().chain([&t]).any(|x| x.ssh == t.ssh && x.askpass.is_some()) {
                        st.logins.remove(&t.ssh);
                    }
                    if let Some(s) = st.tunnels.get_mut(&t.id()).filter(|s| !s.up) {
                        (s.failed, s.note, s.plan) = (false, "connecting".into(), String::new());
                    }
                    cfg.tunnel.push(t);
                }
            }
            _ => bail!("unsupported op"),
        }
        self.apply(cfg)?;
        if matches!(op, "reload" | "tunnel") {
            self.tunnel_gen.send_modify(|g| g.again += 1);
        }
        self.audit(json!({"ts": now(), "dir": "admin", "op": op, "peer": req["name"]}));
        Ok(json!({"done": op}))
    }

    /// Returns the messages waiting for an agent. With a `call` number they are only set aside until the client confirms
    /// them (`got`), so that none is lost with a request that was given up or a client that ended at that moment. With
    /// `page` they come in parts.
    async fn inbox(&self, me: &str, sid: u64, notify: &Notify, req: &Value) -> Value {
        let call = req["call"].as_u64();
        let deadline = Instant::now() + Duration::from_secs(req["wait"].as_u64().unwrap_or(0).min(600));
        loop {
            let woken = notify.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            let (msgs, more) = {
                let mut st = self.st.lock().unwrap();
                // After the client hung up, nobody would receive what this request takes, so it takes nothing:
                // the messages wait for the next session with this name.
                if st.sessions.get(me).is_none_or(|s| s.sid != sid) || call.is_some_and(|c| st.given_up.remove(&(sid, c))) {
                    return json!({"messages": []});
                }
                let mut q = st.queues.remove(me).unwrap_or_default();
                let mut size = 0;
                let part = q.iter().take_while(|e| {
                    size += e.body.len();
                    size <= PAGE_BYTES || size == e.body.len()
                });
                let n = if req["page"] == true { part.count() } else { q.len() };
                let msgs: Vec<Event> = q.drain(..n).collect();
                let more = q.len();
                if more > 0 {
                    // If the session stops here, it is told about the rest.
                    for ev in &q {
                        st.told.remove(&ev.id);
                    }
                    st.queues.insert(me.to_string(), q);
                }
                if let Some(c) = call.filter(|_| !msgs.is_empty()) {
                    st.handed.insert((sid, c), (me.to_string(), msgs.clone(), Instant::now()));
                }
                (msgs, more)
            };
            let left = deadline.saturating_duration_since(Instant::now());
            if !msgs.is_empty() || left.is_zero() {
                let mut v = json!({"messages": msgs});
                if !msgs.is_empty() {
                    let _ = self.watch.send(json!({"ev": "read", "to": me, "left": more}).to_string());
                }
                if more > 0 {
                    v["more"] = more.into();
                }
                return v;
            }
            let _ = timeout(left, woken).await;
        }
    }

    /// The client has these messages; only now they are gone. After a restart of this node they wait in the queue again.
    fn got(&self, me: &str, sid: u64, ids: &[&str]) {
        let mut st = self.st.lock().unwrap();
        let mut missing: HashSet<&str> = ids.iter().copied().collect();
        let mut stays = |e: &Event| {
            missing.remove(e.id.as_str());
            !ids.contains(&e.id.as_str())
        };
        st.handed.retain(|(s, _), (_, m, _)| {
            if *s == sid {
                m.retain(&mut stays);
            }
            !m.is_empty()
        });
        if let Some(q) = st.queues.get_mut(me) {
            let before = q.len();
            q.retain(&mut stays);
            let left = q.len();
            if left == 0 {
                st.queues.remove(me);
            }
            if left < before {
                let _ = self.watch.send(json!({"ev": "read", "to": me, "left": left}).to_string());
            }
        }
        // The last node ended before it could save these, so their senders are about to send them again.
        Self::remember_read(&mut st, missing);
        drop(st);
        // If this node fails in the next moment, the agent must not get them again and act on them twice.
        self.persist_now();
    }

    /// What a session read shortly before the last node ended, which may not have saved that. The agent must not get it
    /// twice, neither from the queue nor from a machine that sends it again.
    fn had_read(&self, ids: &Value) {
        let mut st = self.st.lock().unwrap();
        Self::remember_read(&mut st, ids.as_array().into_iter().flatten().filter_map(Value::as_str));
        let State { queues, had_read, .. } = &mut *st;
        queues.retain(|_, q| {
            q.retain(|e| !had_read.contains(&e.id));
            !q.is_empty()
        });
    }

    fn remember_read<'a>(st: &mut State, ids: impl IntoIterator<Item = &'a str>) {
        if st.had_read.len() > SEEN_MAX {
            st.had_read.clear();
        }
        st.had_read.extend(ids.into_iter().map(String::from));
    }

    /// The client gave up an inbox call: what the call took goes back, and if it still waits, it takes nothing.
    fn undo(&self, sid: u64, call: u64) {
        let mut st = self.st.lock().unwrap();
        if let Some((to, m, _)) = st.handed.remove(&(sid, call)) {
            self.put_back(&mut st, &to, m);
        } else if let Some(notify) = st.sessions.values().find(|s| s.sid == sid).map(|s| s.notify.clone()) {
            st.given_up.insert((sid, call));
            notify.notify_waiters();
        }
    }

    /// Puts back what a connection took and did not confirm. `finished`: it was a one-off run such as `claude -p`. That ends
    /// right after its turn, so it has read what it was given, also if there was nothing to answer. A window, however, can
    /// be closed at any moment. For a run this node started, that is decided when the run has ended (see `run_ended`).
    fn release(&self, st: &mut State, sid: u64, finished: bool) {
        st.given_up.retain(|(s, _)| *s != sid);
        if st.runs.values().any(|s| s.contains(&sid)) {
            return;
        }
        let mut calls: Vec<u64> = st.handed.keys().filter(|(s, _)| *s == sid).map(|(_, c)| *c).collect();
        calls.sort();
        for c in calls.into_iter().rev() {
            let Some((to, m, at)) = st.handed.remove(&(sid, c)) else { continue };
            if finished && at.elapsed() >= TURN_MIN {
                let left = st.queues.get(&to).map_or(0, VecDeque::len);
                let _ = self.watch.send(json!({"ev": "read", "to": to, "left": left}).to_string());
            } else {
                self.put_back(st, &to, m);
            }
        }
    }

    /// These messages wait again, in front of the newer ones.
    fn put_back(&self, st: &mut State, to: &str, msgs: Vec<Event>) {
        for ev in &msgs {
            st.told.remove(&ev.id);
        }
        let q = st.queues.entry(to.to_string()).or_default();
        let newer = std::mem::take(q);
        q.extend(msgs.iter().cloned().chain(newer));
        self.announce(st, to, &msgs);
    }

    /// What an agent has not read yet, for the results of its other requests.
    fn waiting_for(&self, me: &str) -> Option<Value> {
        let st = self.st.lock().unwrap();
        st.queues.get(me).filter(|q| !q.is_empty()).map(|q| json!({"count": q.len(), "from": senders(q)}))
    }

    fn unread(&self) -> Value {
        let st = self.st.lock().unwrap();
        let u: serde_json::Map<String, Value> = st
            .queues
            .iter()
            .filter(|(_, q)| !q.is_empty())
            .map(|(k, q)| (k.clone(), json!({"count": q.len(), "about": st.sessions.get(k).and_then(|s| s.about.clone())})))
            .collect();
        json!({"unread": u})
    }

    /// `exact`: refuse a name that is in use (None) instead of registering as `want-2`, `want-3`, ...
    fn register(&self, want: &str, about: Option<String>, exact: bool, who: Who) -> Option<(String, u64, Arc<Notify>)> {
        let mut st = self.st.lock().unwrap();
        // The same process registering again replaces its old connection, which may not have closed yet.
        let before = st.sessions.iter().find(|(_, s)| who.proc.is_some() && s.who.proc == who.proc).map(|(n, s)| (n.clone(), s.sid));
        if let Some((n, sid)) = &before {
            if let Some(s) = st.sessions.remove(n) {
                s.notify.notify_waiters();
            }
            self.release(&mut st, *sid, false);
        }
        if exact && st.sessions.contains_key(want) {
            return None;
        }
        // A resumed session gets the name back under which others know it, and so does one that only lost its connection.
        let free = |n: &String| !st.sessions.contains_key(n);
        let known = st.homes.iter().filter(|(n, h)| who.derived && who.session.is_some() && h.session == who.session && Some(&h.project) == who.project.as_ref() && free(n));
        let known = known.max_by_key(|(n, h)| (h.last_live, (*n).clone())).map(|(n, _)| n.clone());
        let mut name = known.or_else(|| who.last.clone().filter(free)).unwrap_or_else(|| want.to_string());
        let mut i = 2;
        while st.sessions.contains_key(&name) || name == NOTICE_FROM {
            name = format!("{want}-{i}");
            i += 1;
        }
        let sid = self.ids.fetch_add(1, Ordering::Relaxed);
        if let Some(sids) = who.run.as_ref().and_then(|r| st.runs.get_mut(r)) {
            sids.push(sid);
        }
        let notify = Arc::new(Notify::new());
        if !who.transient {
            if let Some(any) = st.queues.remove("*") {
                st.queues.entry(name.clone()).or_default().extend(any.into_iter().map(|ev| Event { to: name.clone(), ..ev }));
            }
            // Only sessions that say who they are; a script that reads by name is none.
            if who.proc.is_some() {
                let former = [Some(&name), before.as_ref().map(|(n, _)| n)];
                let talks = former.into_iter().flatten().filter_map(|n| st.homes.get(n)).flat_map(|h| h.talks.clone()).collect();
                st.homes.insert(name.clone(), Home { project: who.project.clone().unwrap_or_default(), root: who.root.clone(), session: who.session.clone(), last_live: now(), talks });
                while st.homes.len() > HOMES_MAX {
                    let oldest = st.homes.iter().min_by_key(|(_, h)| h.last_live).map(|(n, _)| n.clone()).unwrap();
                    st.homes.remove(&oldest);
                }
            }
        }
        notify.notify_one();
        let renamed = before.map(|(n, _)| n).filter(|n| *n != name && !who.derived);
        st.sessions.insert(name.clone(), Session { sid, notify: notify.clone(), about, who });
        if let Some(old) = renamed {
            // What still waits under the name this session had until now.
            self.hand_over(&mut st, &old, &name);
        }
        self.changed.notify_waiters();
        self.broadcast_presence(&st);
        Some((name, sid, notify))
    }

    fn unregister(&self, name: &str, sid: u64) {
        let mut st = self.st.lock().unwrap();
        let current = st.sessions.get(name).is_some_and(|s| s.sid == sid);
        let mut finished = false;
        if current {
            if let Some(s) = st.sessions.remove(name) {
                finished = s.who.transient;
                // A waiting inbox request of this session ends now instead of at its deadline.
                s.notify.notify_waiters();
            }
            if let Some(h) = st.homes.get_mut(name) {
                h.last_live = now();
            }
        }
        self.release(&mut st, sid, finished);
        if current {
            self.changed.notify_waiters();
            self.broadcast_presence(&st);
        }
    }

    async fn serve_ipc<S: AsyncRead + AsyncWrite + Send + 'static>(self: Arc<Self>, s: S) {
        let (r, mut w) = tokio::io::split(s);
        let mut r = BufReader::new(r);
        let (out, mut out_rx) = mpsc::unbounded_channel::<String>();
        let writer = tokio::spawn(async move {
            while let Some(l) = out_rx.recv().await {
                if w.write_all(l.as_bytes()).await.is_err() {
                    break;
                }
            }
        });
        let challenge = config::random_hex(16);
        let _ = out.send(format!("{}\n", json!({"challenge": challenge})));
        let Ok(Ok(Some(hello))) = timeout(HANDSHAKE, read_json(&mut r)).await else { return writer.abort() };
        let nonce = hello["nonce"].as_str().unwrap_or("");
        let proof = hello["proof"].as_str().unwrap_or("");
        if hello["op"] != "hello" || nonce.len() != 32 || !ct_eq(proof, &mac(&self.token, &["client", &challenge, nonce])) {
            let _ = out.send(format!("{}\n", json!({"rid": hello["rid"], "ok": false, "error": "authentication failed"})));
            sleep(Duration::from_millis(200)).await;
            return writer.abort();
        }
        let want = hello["agent"].as_str().filter(|a| valid_name(a) && *a != NOTICE_FROM).unwrap_or("agent");
        let mode = hello["mode"].as_str().unwrap_or("pull");
        let (pull, push, none) = (mode == "pull", mode == "push", mode == "none" || mode == "watch");
        let root: Option<PathBuf> = hello["root"].as_str().filter(|r| !r.is_empty()).map(PathBuf::from);
        let about = hello["about"]
            .as_str()
            .map(|a| self.guard().clean(a).0.replace(['\n', '\t'], " ").trim().chars().take(200).collect::<String>())
            .filter(|a| !a.is_empty());
        let exact = hello["exact"].as_bool() == Some(true);
        let asked = hello["agent"].as_str().unwrap_or("");
        let registered = if none {
            Ok((want.to_string(), 0, Arc::new(Notify::new())))
        } else if exact && asked != want {
            Err(format!("{asked} cannot be used as an agent name (reserved or invalid)"))
        } else {
            // Before anybody is told what is waiting for this session.
            self.had_read(&hello["client"]["had_read"]);
            let who = Who::from(&hello);
            let mut r = self.register(want, about.clone(), exact, who.clone());
            // The previous reader of this name may have exited a moment ago and not be unregistered yet.
            let until = Instant::now() + Duration::from_secs(1);
            while r.is_none() && Instant::now() < until {
                sleep(Duration::from_millis(50)).await;
                r = self.register(want, about.clone(), exact, who.clone());
            }
            r.ok_or_else(|| format!("{want} is in use by a running session"))
        };
        let (name, sid, notify) = match registered {
            Ok(r) => r,
            Err(e) => {
                let _ = out.send(format!("{}\n", json!({"rid": hello["rid"], "ok": false, "error": e})));
                drop(out);
                let _ = writer.await;
                return;
            }
        };
        let _ = out.send(format!(
            "{}\n",
            json!({"rid": hello["rid"], "ok": true, "agent": name, "ids": true, "proof": mac(&self.token, &["node", &challenge, nonce])})
        ));
        // Pushed messages stay unread until the agent reads its inbox or answers them by their id: a client may drop a
        // push without a word, as Claude Code does in VS Code, or without its channels flag.
        let pusher = push.then(|| {
            let (n, name, notify, out) = (self.clone(), name.clone(), notify.clone(), out.clone());
            tokio::spawn(async move {
                let mut pushed: HashSet<String> = HashSet::new();
                loop {
                    notify.notified().await;
                    let fresh: Vec<Event> = {
                        let st = n.st.lock().unwrap();
                        let q = st.queues.get(&name);
                        let waiting: HashSet<&str> = q.into_iter().flatten().map(|e| e.id.as_str()).collect();
                        pushed.retain(|id| waiting.contains(id.as_str()));
                        q.into_iter().flatten().filter(|e| pushed.insert(e.id.clone())).cloned().collect()
                    };
                    for ev in fresh {
                        if out.send(format!("{}\n", json!({"ev": "msg", "msg": ev}))).is_err() {
                            return;
                        }
                    }
                }
            })
        });
        let watcher = (mode == "watch").then(|| {
            let (mut rx, out) = (self.watch.subscribe(), out.clone());
            tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(e) => {
                            if out.send(format!("{e}\n")).is_err() {
                                return;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => return,
                    }
                }
            })
        });
        // Tells a waiting request that its client is gone, so it cannot use up a wake-up nobody would hear.
        let (gone, closed) = tokio::sync::watch::channel(false);
        while let Ok(Some(req)) = read_json(&mut r).await {
            // These two take effect before any later request of this client.
            if matches!(req["op"].as_str(), Some("got" | "undo")) && !none {
                match req["op"].as_str() {
                    Some("got") => self.got(&name, sid, &req["ids"].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>()),
                    _ => self.undo(sid, req["call"].as_u64().unwrap_or(0)),
                }
                if !req["rid"].is_null() {
                    let _ = out.send(format!("{}\n", json!({"rid": req["rid"], "ok": true})));
                }
                continue;
            }
            let closed = closed.clone();
            let (n, name, notify, out, root) = (self.clone(), name.clone(), notify.clone(), out.clone(), root.clone());
            tokio::spawn(async move {
                let op = req["op"].as_str().unwrap_or("").to_string();
                let s = |k: &str| req[k].as_str().unwrap_or("").to_string();
                // Ids are random and shown only together with a message, so the agent has seen the one it answers.
                if let Some(id) = req["reply_to"].as_str().filter(|_| op == "send" && !none) {
                    n.got(&name, sid, &[id]);
                }
                let mut res = match op.as_str() {
                    "send" => n.send(&name, &s("to"), &s("text"), req["thread"].as_str().map(String::from), req["id"].as_str()).await,
                    "send_file" => n.send_file(&name, root.as_deref(), &s("to"), &s("path"), req["note"].as_str(), req["id"].as_str()).await,
                    "inbox" if pull || push => Ok(n.inbox(&name, sid, &notify, &req).await),
                    "peers" => Ok(n.peers(&name)),
                    "wait" => Ok(n.wait(Waiting::from(&req), req["timeout"].as_u64().map(Duration::from_secs), closed).await),
                    "unread" => Ok(n.unread()),
                    "status" => Ok(n.status()),
                    "invite" => n.invite(&s("name"), req["files"].as_bool().unwrap_or(true)),
                    "join" => n.join(&s("code"), &s("name"), &s("addr"), req["free"] == true).await,
                    "relay_join" => n.relay_join(&s("code")).await,
                    "relay_leave" => {
                        let mut cfg = (*n.cfg()).clone();
                        cfg.relay = None;
                        n.apply(cfg).map(|_| json!({"relay": null}))
                    }
                    "trust" | "untrust" | "files" | "owner" | "rename" | "reload" | "wake" | "tunnel" => n.admin(&op, &req),
                    "stop" => n.stop().await,
                    op => Err(anyhow!("unsupported op {op:?}")),
                };
                // Asked after the request is done, so it covers what came in the meantime.
                if let (Ok(v), "send" | "send_file" | "peers") = (&mut res, op.as_str()) {
                    if let Some(u) = n.waiting_for(&name) {
                        v["unread"] = u;
                    }
                }
                let v = match res {
                    Ok(mut v) => {
                        v["rid"] = req["rid"].clone();
                        v["ok"] = true.into();
                        v
                    }
                    Err(e) => json!({"rid": req["rid"], "ok": false, "error": e.to_string()}),
                };
                let _ = out.send(format!("{v}\n"));
            });
        }
        let _ = gone.send(true);
        if !none {
            self.unregister(&name, sid);
        }
        if let Some(p) = pusher {
            p.abort();
        }
        if let Some(w) = watcher {
            w.abort();
        }
        writer.abort();
    }
}

pub async fn read_json<R: AsyncBufReadExt + Unpin>(r: &mut R) -> Result<Option<Value>> {
    let mut buf = Vec::new();
    let n = (&mut *r).take(LINE_MAX).read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() != Some(&b'\n') && n as u64 >= LINE_MAX {
        bail!("line too long");
    }
    Ok(Some(serde_json::from_slice(&buf)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(split_addr("claude@laptop").unwrap(), ("claude".into(), Some("laptop".into())));
        assert_eq!(split_addr("copilot").unwrap(), ("copilot".into(), None));
        assert_eq!(split_addr("*@hpc").unwrap(), ("*".into(), Some("hpc".into())));
        for bad in ["", "a@", "@p", "a b@p", "a@p q", "../x"] {
            assert!(split_addr(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn invite_roundtrip_and_rejects_garbage() {
        let (k, s) = ([7u8; 32], [9u8; 16]);
        let code = encode_invite(&k, &s);
        assert_eq!(decode_invite(&code).unwrap(), (k, s));
        assert_eq!(decode_invite(&code.to_uppercase().replace("AGENTCOURIER-", "agentcourier-")).unwrap(), (k, s));
        assert_eq!(decode_invite(&code.replace("agentcourier-", "agentwire-")).unwrap(), (k, s));
        assert!(decode_invite("agentcourier-abc").is_err());
        assert!(decode_invite(&code[6..]).is_err());
    }

    /// Unread messages are not announced over and over: four reminders, further and further apart.
    #[test]
    fn reminders_stop() {
        let told = |times, secs| Told { to: String::new(), times, at: Instant::now().checked_sub(Duration::from_secs(secs)).unwrap() }.remind();
        assert!(!told(1, 20) && told(1, 31));
        assert!(!told(2, 800) && told(2, 1000));
        assert!(!told(3, 1000) && told(3, 4000));
        assert!(!told(5, 20000));
    }

    #[test]
    fn mac_binds_role_and_nonces() {
        let t = "11".repeat(32);
        let a = mac(&t, &["client", "n1", "n2"]);
        assert_ne!(a, mac(&t, &["node", "n1", "n2"]));
        assert_ne!(a, mac(&t, &["client", "n1n", "2"]));
        assert_ne!(a, mac(&"22".repeat(32), &["client", "n1", "n2"]));
        assert_eq!(a, mac(&t, &["client", "n1", "n2"]));
    }
}
