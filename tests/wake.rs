//! Waking sessions, keeping messages, one-step setup and received files, checked through the real program: every test has
//! its own nodes, ports and home folders, and plays the part of Claude Code (MCP client and hook) itself.
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

const EXE: &str = env!("CARGO_BIN_EXE_agentcourier");
/// Relative home folders keep Unix socket paths short (see local_node.rs).
const DIR: &str = env!("CARGO_TARGET_TMPDIR");
/// What Claude Code sets for its own subprocesses; a test started from a Claude Code session must not pass it on.
const CLAUDE_VARS: [&str; 5] = ["CLAUDECODE", "CLAUDE_PID", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_ENTRYPOINT", "AGENTCOURIER_NAME"];

struct Node(&'static str);

impl Node {
    fn new(tag: &'static str) -> Node {
        Node::with(tag, "")
    }

    fn with(tag: &'static str, config: &str) -> Node {
        let home = Path::new(DIR).join(tag);
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let (a, b) = (TcpListener::bind("127.0.0.1:0").unwrap(), TcpListener::bind("127.0.0.1:0").unwrap());
        let (listen, ipc) = (a.local_addr().unwrap().port(), b.local_addr().unwrap().port());
        drop((a, b));
        std::fs::write(home.join("config.toml"), format!("listen = \"127.0.0.1:{listen}\"\nipc_port = {ipc}\nnotify = false\n{config}")).unwrap();
        Node(tag)
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(EXE);
        c.args(args).current_dir(DIR).env("AGENTCOURIER_HOME", self.0).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        for v in CLAUDE_VARS {
            c.env_remove(v);
        }
        c
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.cmd(args).output().unwrap();
        assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.ok(args)).unwrap()
    }

    /// What a command that fails says, and that it does so soon.
    fn fails(&self, args: &[&str], input: &str) -> String {
        let mut p = self.cmd(args).stdin(Stdio::piped()).spawn().unwrap();
        // It may end without reading all of it.
        let _ = p.stdin.take().unwrap().write_all(input.as_bytes());
        let (code, text) = Hook(Some(p)).ends(15);
        assert_eq!(code, 1, "{text}");
        text
    }

    /// What Claude Code runs in the background at the start of a session and after each turn.
    fn hook(&self, session: &str) -> Hook {
        self.hook_in(session, "")
    }

    /// `pid`: the Claude Code process the session runs in.
    fn hook_in(&self, session: &str, pid: &str) -> Hook {
        let mut p = self.cmd(&["wait", "--hook"]).env("CLAUDE_PID", pid).stdin(Stdio::piped()).spawn().unwrap();
        write!(p.stdin.take().unwrap(), "{}", json!({"session_id": session, "hook_event_name": "Stop"})).unwrap();
        Hook(Some(p))
    }

    fn folder(&self, name: &str) -> PathBuf {
        let d = Path::new(DIR).join(format!("{}-{name}", self.0)).join(name);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Ends the node the hard way, like a crash or a power cut.
    fn kill(&self) {
        let lock = std::fs::read_to_string(Path::new(DIR).join(self.0).join("node.lock")).unwrap();
        let pid = lock.split_whitespace().nth(2).unwrap().to_string();
        let done = if cfg!(windows) { Command::new("taskkill").args(["/F", "/PID", &pid]).output() } else { Command::new("kill").args(["-9", &pid]).output() };
        assert!(done.unwrap().status.success());
        sleep(Duration::from_millis(300));
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.cmd(&["stop"]).output();
    }
}

struct Hook(Option<Child>);

impl Hook {
    fn running(&mut self) -> bool {
        self.0.as_mut().unwrap().try_wait().unwrap().is_none()
    }

    fn ends(mut self, secs: u64) -> (i32, String) {
        let until = Instant::now() + Duration::from_secs(secs);
        while self.running() {
            assert!(Instant::now() < until, "the hook did not end within {secs} s");
            sleep(Duration::from_millis(20));
        }
        let o: Output = self.0.take().unwrap().wait_with_output().unwrap();
        (o.status.code().unwrap(), String::from_utf8(o.stderr).unwrap())
    }

    fn wakes(self, secs: u64) -> String {
        let (code, text) = self.ends(secs);
        assert_eq!(code, 2, "{text}");
        text
    }
}

impl Drop for Hook {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// A Claude Code session as its MCP server sees it.
struct Session {
    p: Child,
    i: ChildStdin,
    o: BufReader<ChildStdout>,
    n: u64,
    /// Messages pushed with --channel. As in VS Code, nobody gets to see them.
    pushed: Vec<Value>,
    /// Answers to other requests than the one waited for; the server works on several at once.
    early: HashMap<u64, Value>,
}

impl Session {
    fn open(node: &Node, folder: &Path, id: &str) -> Session {
        Session::open_with(node, folder, id, &[])
    }

    fn open_with(node: &Node, folder: &Path, id: &str, env: &[(&str, &str)]) -> Session {
        Session::start(node, &["mcp"], folder, id, env)
    }

    fn start(node: &Node, args: &[&str], folder: &Path, id: &str, env: &[(&str, &str)]) -> Session {
        let mut c = node.cmd(args);
        c.current_dir(folder).env("AGENTCOURIER_HOME", Path::new(DIR).join(node.0)).env("CLAUDE_CODE_SESSION_ID", id).stdin(Stdio::piped()).stderr(Stdio::null());
        c.envs(env.iter().copied());
        let mut p = c.spawn().unwrap();
        let (i, o) = (p.stdin.take().unwrap(), BufReader::new(p.stdout.take().unwrap()));
        let mut s = Session { p, i, o, n: 0, pushed: vec![], early: HashMap::new() };
        s.call("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "claude-code"}}));
        writeln!(s.i, "{}", json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).unwrap();
        s
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.ask(method, params);
        self.answer(id)
    }

    fn ask(&mut self, method: &str, params: Value) -> u64 {
        self.n += 1;
        writeln!(self.i, "{}", json!({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params})).unwrap();
        self.n
    }

    fn answer(&mut self, id: u64) -> Value {
        if let Some(v) = self.early.remove(&id) {
            return v;
        }
        loop {
            let mut l = String::new();
            assert!(self.o.read_line(&mut l).unwrap() > 0, "the MCP server ended");
            let v: Value = serde_json::from_str(&l).unwrap();
            if v["method"] == "notifications/claude/channel" {
                self.pushed.push(v["params"].clone());
            } else if v["id"] == id {
                return v["result"].clone();
            } else if let Some(other) = v["id"].as_u64() {
                self.early.insert(other, v["result"].clone());
            }
        }
    }

    fn tool(&mut self, name: &str, args: Value) -> Value {
        let id = self.ask_tool(name, args);
        self.result(id)
    }

    fn ask_tool(&mut self, name: &str, args: Value) -> u64 {
        self.ask("tools/call", json!({"name": name, "arguments": args}))
    }

    fn result(&mut self, id: u64) -> Value {
        let r = self.answer(id);
        let text = r["content"][0]["text"].as_str().unwrap();
        assert_ne!(r["isError"], true, "{text}");
        serde_json::from_str(text).unwrap()
    }

    /// The user presses Esc, or the client does not want to wait any longer.
    fn cancel(&mut self, id: u64) {
        writeln!(self.i, "{}", json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id, "reason": "interrupted"}})).unwrap();
    }

    fn send(&mut self, to: &str, text: &str, thread: &str) -> Value {
        self.tool("courier_send", json!({"to": to, "text": text, "thread": thread}))
    }

    /// Waits until this many messages have been pushed to the client.
    fn sees_nothing_of(&mut self, pushed: usize) {
        let until = Instant::now() + Duration::from_secs(5);
        while self.pushed.len() < pushed {
            assert!(Instant::now() < until, "pushed so far: {:?}", self.pushed);
            self.call("ping", json!({}));
            sleep(Duration::from_millis(30));
        }
    }

    fn name(&mut self) -> String {
        self.tool("courier_peers", json!({}))["you"].as_str().unwrap().to_string()
    }

    fn bodies(&mut self) -> Vec<String> {
        let v = self.tool("courier_inbox", json!({}));
        v["messages"].as_array().unwrap().iter().map(|m| m["body"].as_str().unwrap().to_string()).collect()
    }

    fn close(mut self) {
        let _ = self.p.kill();
        let _ = self.p.wait();
        sleep(Duration::from_millis(300));
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.p.kill();
        let _ = self.p.wait();
    }
}

fn eventually(secs: u64, what: &str, mut test: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(secs);
    while !test() {
        assert!(Instant::now() < until, "not within {secs} s: {what}");
        sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_message_wakes_the_session_and_stays_in_its_inbox() {
    let n = Node::new("wk1");
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    assert_eq!(s.name(), "claude-proj");
    let mut h = n.hook("s1");
    sleep(Duration::from_millis(700));
    assert!(h.running(), "it must wait while the inbox is empty");
    n.ok(&["send", "claude-proj", "the secret word is walrus", "--as", "desk"]);
    let t = Instant::now();
    let text = h.wakes(5);
    assert!(t.elapsed() < Duration::from_secs(2), "woken after {:?}", t.elapsed());
    assert!(text.contains("1 unread message(s) for claude-proj from desk"), "{text}");
    assert!(!text.contains("walrus"), "the notice must never carry message text: {text}");
    assert!(text.contains("Do not answer thanks"), "{text}");
    assert_eq!(s.bodies(), ["the secret word is walrus"]);
}

/// Every message wakes the other agent, so two of them could thank each other for ever. Claude Code cuts longer instructions.
#[test]
fn every_agent_is_told_when_not_to_answer() {
    let n = Node::new("wk0");
    let f = n.folder("a-project-folder-with-a-rather-long-name");
    for args in [&["mcp"][..], &["mcp", "--channel"]] {
        let mut s = Session::start(&n, args, &f, "s1", &[]);
        for client in ["claude-code", "codex-mcp-client"] {
            let r = s.call("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": client}}));
            let text = r["instructions"].as_str().unwrap();
            assert!(text.contains("Do not answer a message that needs no answer"), "{client}: {text}");
            assert!(text.len() < 2048, "{client} {args:?}: {} characters", text.len());
        }
    }
}

/// Claude sometimes puts the text of an answer into "body", the name it has in the inbox. The other agent must not be woken
/// by an empty message, and the sender must learn that its text did not go out.
#[test]
fn a_message_without_text_is_refused() {
    let n = Node::new("wk00");
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    for args in [json!({"to": "desk", "body": "1020"}), json!({"to": "desk", "text": " \n"})] {
        let id = s.ask_tool("courier_send", args);
        let r = s.answer(id);
        assert!(r["isError"] == true && r["content"][0]["text"].as_str().unwrap().contains("nothing was sent"), "{r}");
    }
    assert!(!n.cmd(&["send", "desk", "", "--as", "lab"]).output().unwrap().status.success());
    s.send("desk", "1020", "t");
    let got = n.json(&["recv", "--as", "desk"]);
    let got: Vec<&str> = got["messages"].as_array().unwrap().iter().map(|m| m["body"].as_str().unwrap()).collect();
    assert_eq!(got, ["1020"]);
}

/// The case both users of the old version hit: messages had been waiting for a while when the watcher started.
#[test]
fn messages_that_were_already_waiting_wake_at_once() {
    let n = Node::new("wk2");
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    for i in 0..3 {
        n.ok(&["send", "claude-proj", &format!("m{i}"), "--as", &format!("desk{i}")]);
    }
    let text = n.hook("s1").wakes(3);
    assert!(text.contains("3 unread message(s) for claude-proj from desk0, desk1, desk2"), "{text}");
    assert_eq!(s.bodies(), ["m0", "m1", "m2"]);
}

/// Messages keep coming while the session is woken, reads and waits again. Nothing may be missed, repeated or announced
/// without being there.
#[test]
fn a_stream_of_messages_has_no_gaps_and_no_duplicates() {
    const MANY: usize = 40;
    let n = Node::new("wk3");
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    let sender = std::thread::spawn(|| {
        let n = std::mem::ManuallyDrop::new(Node("wk3"));
        for i in 0..MANY {
            n.ok(&["send", "claude-proj", &format!("m{i}"), "--as", "desk"]);
            // Bursts and pauses of different length, to hit every moment of the cycle.
            sleep(Duration::from_millis([0, 0, 0, 35, 90, 0, 260, 10][i % 8]));
        }
    });
    let (mut got, mut wakes) = (vec![], 0);
    while got.len() < MANY {
        n.hook("s1").wakes(10);
        wakes += 1;
        let new = s.bodies();
        assert!(!new.is_empty(), "woken for nothing");
        got.extend(new);
    }
    sender.join().unwrap();
    assert_eq!(got, (0..MANY).map(|i| format!("m{i}")).collect::<Vec<_>>());
    assert!(wakes < MANY, "messages that come together should wake once, not {wakes} times");
    let mut h = n.hook("s1");
    sleep(Duration::from_millis(1500));
    assert!(h.running(), "nothing is left to announce");
}

/// A session that ends its turn without reading must not be woken in an endless loop.
#[test]
fn an_ignored_message_does_not_wake_again_until_there_is_news() {
    let n = Node::new("wk4");
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    n.ok(&["send", "claude-proj", "one", "--as", "desk"]);
    n.hook("s1").wakes(3);
    let mut h = n.hook("s1");
    sleep(Duration::from_secs(2));
    assert!(h.running());
    n.ok(&["send", "claude-proj", "two", "--as", "desk"]);
    assert!(h.wakes(3).contains("2 unread"));
    // Another conversation of the same name knows nothing of that, so it is told.
    s.close();
    s = Session::open(&n, &n.folder("proj"), "s2");
    assert!(n.hook("s2").wakes(3).contains("2 unread"));
    assert_eq!(s.bodies(), ["one", "two"]);
}

/// An agent can take the notice for a message it has just read. The new one is then still there when its turn has ended, and
/// must not wait for a quarter of an hour.
#[test]
fn an_overlooked_message_is_announced_again_soon() {
    let n = Node::new("wk41");
    let _s = Session::open(&n, &n.folder("proj"), "s1");
    n.ok(&["send", "claude-proj", "one", "--as", "desk"]);
    let text = n.hook("s1").wakes(3);
    assert!(text.contains("even if you have just used it"), "{text}");
    let t = Instant::now();
    assert!(n.hook("s1").wakes(45).contains("1 unread"));
    assert!((28..36).contains(&t.elapsed().as_secs()), "after {:?}", t.elapsed());
    let mut h = n.hook("s1");
    sleep(Duration::from_secs(3));
    assert!(h.running(), "after that it is left alone for longer");
}

/// Closed right after it was woken, before it could read: resumed in a new process, the session is told at once again.
#[test]
fn a_resumed_session_is_told_again_what_it_did_not_read() {
    // Process ids that cannot exist, so that only the session id leads to the session.
    const FIRST: &str = "4000000001";
    let n = Node::new("wk16");
    let s = Session::open(&n, &n.folder("proj"), "s1");
    n.ok(&["send", "claude-proj", "unread", "--as", "desk"]);
    n.hook_in("s1", FIRST).wakes(3);
    let mut h = n.hook_in("s1", FIRST);
    sleep(Duration::from_secs(1));
    assert!(h.running(), "the same process was told already");
    s.close();
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    assert!(n.hook_in("s1", "4000000005").wakes(3).contains("1 unread"));
    assert_eq!(s.bodies(), ["unread"]);
}

#[test]
fn a_newer_hook_replaces_the_older_one() {
    let n = Node::new("wk5");
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    let old = n.hook("s1");
    eventually(5, "the hook is known", || s.tool("courier_peers", json!({}))["watch_command"].is_string());
    sleep(Duration::from_millis(500));
    let new = n.hook("s1");
    let (code, text) = old.ends(5);
    assert_eq!((code, text.as_str()), (0, ""), "a replaced hook must end silently");
    n.ok(&["send", "claude-proj", "x", "--as", "desk"]);
    new.wakes(3);
}

/// A hook can start before the MCP server has registered, and two sessions of one project must not be mixed up.
#[test]
fn each_hook_belongs_to_its_own_session() {
    let n = Node::new("wk6");
    n.ok(&["status"]);
    let early = n.hook("s2");
    let mut one = Session::open(&n, &n.folder("proj"), "s1");
    let mut two = Session::open(&n, &n.folder("proj"), "s2");
    assert_eq!((one.name(), two.name()), ("claude-proj".into(), "claude-proj-2".into()));
    let mut first = n.hook("s1");
    n.ok(&["send", "claude-proj-2", "for two", "--as", "desk"]);
    assert!(early.wakes(3).contains("claude-proj-2"));
    assert!(first.running());
    assert_eq!(two.bodies(), ["for two"]);
    assert!(one.bodies().is_empty());
}

/// claude -p in a script was asked to do something else; messages must not divert it.
#[test]
fn one_off_runs_are_left_alone() {
    let n = Node::new("wk7");
    n.ok(&["send", "claude-proj", "hello", "--as", "desk"]);
    let mut s = Session::open_with(&n, &n.folder("proj"), "s1", &[("CLAUDE_CODE_ENTRYPOINT", "sdk-cli")]);
    let peers = s.tool("courier_peers", json!({}));
    assert_eq!(peers["you"], "claude-proj");
    assert!(peers["to_do_now"].is_null(), "nor is it asked to watch for messages: {peers}");
    assert_eq!(n.hook("s1").ends(5), (0, String::new()));
}

#[test]
fn messages_survive_a_restart_and_a_crash_of_the_node() {
    let n = Node::new("wk8");
    n.ok(&["send", "claude-proj", "before the restart", "--as", "desk"]);
    n.ok(&["stop"]);
    sleep(Duration::from_millis(600));
    n.ok(&["send", "claude-proj", "before the crash", "--as", "desk"]);
    // The message was confirmed a moment ago; the periodic save has not run yet.
    n.kill();
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    assert!(n.hook("s1").wakes(5).contains("2 unread"));
    assert_eq!(s.bodies(), ["before the restart", "before the crash"]);
}

#[test]
fn waiting_goes_on_after_the_node_restarts() {
    let n = Node::new("wk9");
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    let mut h = n.hook("s1");
    sleep(Duration::from_millis(700));
    n.ok(&["stop"]);
    sleep(Duration::from_millis(1500));
    assert!(h.running());
    n.ok(&["send", "claude-proj", "after the restart", "--as", "desk"]);
    h.wakes(15);
    assert_eq!(s.bodies(), ["after the restart"]);
}

/// The session is closed, a message comes, and the next session in that project is told as soon as it opens.
#[test]
fn a_message_for_a_closed_session_reaches_the_next_one() {
    let n = Node::new("wk10");
    let s = Session::open(&n, &n.folder("proj"), "s1");
    s.close();
    let sent = n.json(&["send", "claude-proj", "while closed", "--as", "desk"]);
    assert_eq!(sent["status"], "held until the agent connects");
    let mut next = Session::open(&n, &n.folder("proj"), "s2");
    n.hook("s2").wakes(3);
    assert_eq!(next.bodies(), ["while closed"]);
}

/// "claude-proj-2" is closed for good; what others still send there goes to the session that remains, and only there.
#[test]
fn a_running_session_takes_over_for_a_closed_one_of_its_project() {
    let n = Node::new("wk11");
    // Running longer than any other session there, but with a name of its own: it does not stand in for others.
    let mut named = Session::open_with(&n, &n.folder("proj"), "s4", &[("AGENTCOURIER_NAME", "reviewer")]);
    assert_eq!(named.name(), "reviewer");
    let mut one = Session::open(&n, &n.folder("proj"), "s1");
    let mut other = Session::open(&n, &n.folder("else"), "s3");
    let mut two = Session::open(&n, &n.folder("proj"), "s2");
    assert_eq!(two.name(), "claude-proj-2");
    two.close();
    let h = n.hook("s1");
    n.ok(&["send", "claude-proj-2", "to the closed one", "--as", "desk"]);
    let sent = Instant::now();
    // Not at once: the closed session may be about to come back.
    h.wakes(25);
    assert!(sent.elapsed() > Duration::from_secs(8), "taken over after only {:?}", sent.elapsed());
    let v = one.tool("courier_inbox", json!({}));
    assert_eq!(v["messages"][0]["body"], "to the closed one");
    assert_eq!(v["messages"][0]["to"], "claude-proj-2", "the session can see whom it was meant for");
    assert!(other.bodies().is_empty() && named.bodies().is_empty());
}

#[test]
fn old_and_remembered_names_lead_to_the_renamed_session() {
    let n = Node::new("wk12");
    let mut first = Session::open(&n, &n.folder("proj"), "s0");
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    assert_eq!(s.name(), "claude-proj-2");
    let h = n.hook("s1");
    assert_eq!(s.tool("courier_set_name", json!({"name": "fe-runs"}))["you"], "fe-runs");
    // Someone answers to the old name: the renamed session gets it, not the older session of the project.
    n.ok(&["send", "claude-proj-2", "old name", "--as", "desk"]);
    h.wakes(10);
    assert_eq!(s.bodies(), ["old name"]);
    assert_eq!(s.name(), "fe-runs", "the agent goes on, so it has the message");
    assert!(first.bodies().is_empty());
    // Closed and resumed later, the conversation has its name again, and the messages sent there.
    s.close();
    n.ok(&["send", "fe-runs", "while closed", "--as", "desk"]);
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    assert_eq!(s.name(), "fe-runs");
    n.hook("s1").wakes(3);
    assert_eq!(s.bodies(), ["while closed"]);
}

/// The same for names the user chose, which belong to no project: with the name, the unread messages move along.
#[test]
fn a_session_with_a_name_of_its_own_keeps_its_messages_when_it_is_renamed() {
    let n = Node::new("wk18");
    let mut other = Session::open_with(&n, &n.folder("proj"), "", &[("AGENTCOURIER_NAME", "writer")]);
    n.ok(&["send", "writer", "to the writer", "--as", "desk"]);
    other.tool("courier_set_name", json!({"name": "editor"}));
    assert_eq!(other.bodies(), ["to the writer"]);
    let mut s = Session::open_with(&n, &n.folder("proj"), "s1", &[("AGENTCOURIER_NAME", "reviewer")]);
    n.ok(&["send", "reviewer", "before", "--as", "desk"]);
    assert_eq!(s.tool("courier_set_name", json!({"name": "critic"}))["you"], "critic");
    assert_eq!(s.bodies(), ["before"]);
    let h = n.hook("s1");
    n.ok(&["send", "reviewer", "after", "--as", "desk"]);
    h.wakes(10);
    assert_eq!(s.bodies(), ["after"]);
}

/// Clients without a session id (all but Claude Code) keep their names when the node restarts, whoever comes back first.
#[test]
fn names_do_not_change_hands_when_the_node_restarts() {
    let n = Node::new("wk19");
    let (mut one, mut two) = (Session::open(&n, &n.folder("proj"), ""), Session::open(&n, &n.folder("proj"), ""));
    let names = (one.name(), two.name());
    n.ok(&["stop"]);
    sleep(Duration::from_millis(600));
    n.ok(&["send", &names.0, "for one", "--as", "desk"]);
    assert_eq!((two.name(), one.name()), (names.1, names.0));
    assert_eq!((two.bodies(), one.bodies()), (vec![], vec!["for one".to_string()]));
}

/// What happened in 2.3: a message was pushed into a session that does not show such messages. The agent wrote to its
/// sender, on the same thread and about something else, and the message was gone. Now it stays, and the agent hears of it.
#[test]
fn a_message_that_crosses_another_one_is_not_lost() {
    let n = Node::new("wk20");
    let open = |id| Session::start(&n, &["mcp", "--channel"], &n.folder("proj"), id, &[]);
    let (mut s, mut same_project) = (open("s1"), open("s2"));
    let named = |name| Session::open_with(&n, &n.folder("else"), "", &[("AGENTCOURIER_NAME", name)]);
    let (mut desk, mut lab) = (named("desk"), named("lab"));

    desk.send("claude-proj", "M1", "jobs");
    s.sees_nothing_of(1);
    let sent = s.send("desk", "a report, not an answer", "jobs");
    assert_eq!(sent["status"], "delivered", "it is still sent");
    let (first, hint) = sent.as_object().unwrap().iter().next().unwrap();
    assert_eq!(first, "read_first");
    assert!(hint.as_str().unwrap().contains("1 unread message(s) from desk. Call courier_inbox"), "{hint}");
    assert_eq!(s.bodies(), ["M1"]);

    // Several, from two agents. What the other session of the project does has nothing to do with them.
    desk.send("claude-proj", "M2", "jobs");
    lab.send("claude-proj", "M3", "jobs");
    desk.send("claude-proj", "M4", "other");
    s.sees_nothing_of(4);
    assert_eq!(same_project.send("desk", "from the neighbour", "jobs")["read_first"], Value::Null);
    let hint = s.send("desk", "another report", "jobs")["read_first"].clone();
    assert!(hint.as_str().unwrap().contains("3 unread message(s) from desk, lab."), "{hint}");
    assert_eq!(s.bodies(), ["M2", "M3", "M4"]);
    assert_eq!(s.send("lab", "done", "jobs")["read_first"], Value::Null, "nothing is left");
    assert!(s.bodies().is_empty());

    // Only the id proves that a pushed message was seen: that one is done, the other stays.
    desk.send("claude-proj", "M5", "jobs");
    desk.send("claude-proj", "M6", "jobs");
    s.sees_nothing_of(6);
    let id = s.pushed[4]["meta"]["id"].clone();
    let sent = s.tool("courier_send", json!({"to": "desk", "text": "to M5", "thread": "jobs", "reply_to": id}));
    assert!(sent["read_first"].as_str().unwrap().contains("1 unread"), "{sent}");
    assert_eq!(s.bodies(), ["M6"]);
}

/// Two paired machines; the first one is told to connect to the second.
fn pair(a: &Node, b: &Node) {
    let text = b.ok(&["invite", "ay"]);
    let code = text.split_whitespace().find(|w| w.starts_with("agentcourier-")).unwrap();
    a.ok(&["join", code, "bee", b.json(&["status"])["listen"].as_str().unwrap()]);
}

/// Sending to a machine that is not there takes a while. What arrives meanwhile must not go unnoticed.
#[test]
fn a_message_that_arrives_while_sending_is_announced() {
    let (a, b) = (Node::new("lw1"), Node::new("lw2"));
    pair(&a, &b);
    b.ok(&["stop"]);
    sleep(Duration::from_secs(1));
    let mut s = Session::start(&a, &["mcp", "--channel"], &a.folder("proj"), "s1", &[]);
    let id = s.ask_tool("courier_send", json!({"to": "x@bee", "text": "hello", "thread": "jobs"}));
    sleep(Duration::from_secs(1));
    a.ok(&["send", "claude-proj", "meanwhile", "--as", "desk"]);
    let sent = s.result(id);
    assert!(sent["status"].as_str().unwrap().starts_with("queued"), "{sent}");
    assert!(sent["read_first"].as_str().unwrap().contains("1 unread message(s) from desk"), "{sent}");
    assert_eq!(s.bodies(), ["meanwhile"]);
}

/// The user interrupts an agent that waits in courier_inbox. The call must not swallow the next message.
#[test]
fn an_interrupted_inbox_call_takes_nothing() {
    let n = Node::new("wk21");
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    let waiting = s.ask_tool("courier_inbox", json!({"wait_seconds": 30}));
    sleep(Duration::from_millis(500));
    s.cancel(waiting);
    sleep(Duration::from_millis(300));
    n.ok(&["send", "claude-proj", "one", "--as", "desk"]);
    sleep(Duration::from_millis(300));
    // Interrupted while the result was on its way: the client drops it, so it has to come again.
    let read = s.ask_tool("courier_inbox", json!({}));
    s.cancel(read);
    n.hook("s1").wakes(3);
    assert_eq!(s.bodies(), ["one"]);
    let read = s.n;
    s.name();
    s.cancel(read);
    assert!(s.bodies().is_empty(), "too late: the agent has gone on with it");
}

/// Read by a session that ends in the same moment: nobody can tell whether the agent saw it, so the next one gets it.
/// Read by one that goes on, it is not repeated, not even if the node fails before it hears of that.
#[test]
fn a_message_read_in_the_last_moment_comes_again() {
    let n = Node::new("wk22");
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    n.ok(&["send", "claude-proj", "one", "--as", "desk"]);
    assert_eq!(s.bodies(), ["one"]);
    s.close();
    let mut s = Session::open(&n, &n.folder("proj"), "s2");
    n.hook("s2").wakes(3);
    assert_eq!(s.bodies(), ["one"]);
    s.name();
    s.close();
    let mut s = Session::open(&n, &n.folder("proj"), "s3");
    assert!(s.bodies().is_empty());
    n.ok(&["send", "claude-proj", "two", "--as", "desk"]);
    assert_eq!(s.bodies(), ["two"]);
    n.kill();
    assert!(s.bodies().is_empty());
    // The node has heard that this one is read, but could not save it.
    n.ok(&["send", "claude-proj", "once", "--as", "desk"]);
    let held = Held::new(&n, true);
    assert_eq!(s.bodies(), ["once"]);
    s.name();
    n.kill();
    drop(held);
    assert!(s.bodies().is_empty());
    // The same without the session: what is confirmed is saved at once.
    n.ok(&["send", "claude-proj", "once more", "--as", "desk"]);
    assert_eq!(s.bodies(), ["once more"]);
    s.name();
    n.kill();
    s.close();
    let mut s = Session::open(&n, &n.folder("proj"), "s3");
    assert!(s.bodies().is_empty());
    // Without anything else to do it counts as read after a moment.
    n.ok(&["send", "claude-proj", "three", "--as", "desk"]);
    assert_eq!(s.bodies(), ["three"]);
    sleep(Duration::from_secs(3));
    s.close();
    assert!(Session::open(&n, &n.folder("proj"), "s4").bodies().is_empty());
}

/// A run started for a thank-you reads it, has nothing to answer and ends at once. The next session must not be woken for
/// that message again.
#[test]
fn a_one_off_run_has_read_what_it_did_not_answer() {
    let n = Node::new("wk40");
    let f = n.folder("proj");
    let run = |text: &str, turn: u64| {
        n.ok(&["send", "claude-proj", text, "--as", "desk"]);
        let mut s = Session::open_with(&n, &f, "s1", &[("CLAUDE_CODE_ENTRYPOINT", "sdk-cli"), ("AGENTCOURIER_NAME", "claude-proj")]);
        assert_eq!(s.bodies(), [text]);
        sleep(Duration::from_millis(turn));
        s.close();
    };
    run("thank you", 800);
    assert!(Session::open(&n, &f, "s2").bodies().is_empty());
    // This one ended before the model can have seen it.
    run("one more", 0);
    assert_eq!(Session::open(&n, &f, "s3").bodies(), ["one more"]);
}

/// Clients cut long results, and what is cut off would be lost. So a full inbox comes in parts.
#[test]
fn a_long_inbox_comes_in_parts() {
    let n = Node::new("wk23");
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    let text = |i: usize| format!("m{i} {}", ". ".repeat(if i == 5 { 20_000 } else { 1000 }));
    let mut desk = Session::open_with(&n, &n.folder("else"), "", &[("AGENTCOURIER_NAME", "desk")]);
    for i in 0..30 {
        desk.send("claude-proj", &text(i), "jobs");
    }
    assert!(n.hook("s1").wakes(3).contains("30 unread"));
    let (mut got, mut parts) = (vec![], 0);
    loop {
        let v = s.tool("courier_inbox", json!({}));
        let part: Vec<String> = v["messages"].as_array().unwrap().iter().map(|m| m["body"].as_str().unwrap().to_string()).collect();
        assert!(part.len() == 1 || part.iter().map(String::len).sum::<usize>() <= 24 << 10, "{} messages at once", part.len());
        got.extend(part);
        parts += 1;
        let left = 30 - got.len();
        if left == 0 {
            assert!(v["more"].is_null());
            break;
        }
        assert!(v["more"].as_str().unwrap().starts_with(&format!("{left} more unread")), "{}", v["more"]);
        // A session that stops in between is told about the rest.
        assert!(n.hook("s1").wakes(3).contains(&format!("{left} unread")));
    }
    assert_eq!(got, (0..30).map(text).collect::<Vec<_>>());
    assert!(parts >= 4, "{parts}");
}

/// An inbox that is full refuses new messages, so their senders know. It used to drop the oldest ones without a word.
#[test]
fn a_full_inbox_keeps_what_it_has() {
    let n = Node::new("wk24");
    let mut desk = Session::open_with(&n, &n.folder("else"), "", &[("AGENTCOURIER_NAME", "desk")]);
    let ids: Vec<u64> = (0..1003).map(|i| desk.ask_tool("courier_send", json!({"to": "sleeper", "text": format!("m{i}")}))).collect();
    let mut refused = 0;
    for id in ids {
        let r = desk.answer(id);
        if r["isError"] == true {
            assert!(r["content"][0]["text"].as_str().unwrap().contains("sleeper has 1000 unread messages and takes no more until some are read"), "{r}");
            refused += 1;
        }
    }
    assert_eq!(refused, 3);
    assert_eq!(n.json(&["recv", "--as", "sleeper"])["messages"].as_array().unwrap().len(), 1000);
    assert_eq!(desk.send("sleeper", "there is room again", "x")["status"], "held until the agent connects");
}

/// The other machine was off, so the messages were reported as queued. It comes back and does not take them all at once,
/// or not at all: then they are sent again, or their sender hears of it.
#[test]
fn messages_refused_after_they_were_queued_are_not_forgotten() {
    let (a, b) = (Node::new("lq1"), Node::with("lq2", "[guard]\nper_minute = 60\nmax_bytes = 500\n"));
    pair(&a, &b);
    b.ok(&["stop"]);
    sleep(Duration::from_secs(1));
    let mut desk = Session::open_with(&a, &a.folder("else"), "", &[("AGENTCOURIER_NAME", "desk")]);
    let mut ids: Vec<u64> = (0..65).map(|i| desk.ask_tool("courier_send", json!({"to": "reader@bee", "text": format!("m{i}")}))).collect();
    ids.push(desk.ask_tool("courier_send", json!({"to": "reader@bee", "text": "a long one ".repeat(100)})));
    for id in ids {
        let sent = desk.result(id);
        assert!(sent["status"].as_str().unwrap().starts_with("queued"), "{sent}");
    }
    // The calls ran side by side; what counts is the order in which the node took them.
    let saved: Value = serde_json::from_slice(&std::fs::read(Path::new(DIR).join("lq1").join("state.json")).unwrap()).unwrap();
    let bodies = |list: &Value| -> Vec<String> { list.as_array().unwrap().iter().map(|m| m["body"].as_str().unwrap().to_string()).collect() };
    let queued: Vec<String> = bodies(&saved["outbox"]["bee"]).into_iter().filter(|m| m.len() < 500).collect();
    b.ok(&["status"]);
    let mut got = vec![];
    eventually(45, "all messages arrive", || {
        got.extend(bodies(&b.json(&["recv", "--as", "reader", "--wait", "2"])["messages"]));
        got.len() >= 65
    });
    assert_eq!(got, queued, "each of them once, and in order");
    let mut notice = vec![];
    eventually(20, "the sender hears of the one that was refused", || {
        notice.extend(desk.bodies());
        !notice.is_empty()
    });
    assert_eq!(notice.len(), 1, "{notice:?}");
    assert!(notice[0].contains("reader@bee") && notice[0].contains("message larger than 500 bytes") && notice[0].contains("a long one a long one"), "{notice:?}");
}

/// An agent that waits for messages has to hear that none can come: once per outage, not for a short drop, and only if
/// it has to do with that machine.
#[test]
fn a_session_hears_that_a_machine_is_gone() {
    let (a, b) = (Node::with("aw1", &("offline_alert_secs = 6\n".to_string() + &tunnel_config(27312))), Node::new("aw2"));
    Refusing::new("aw-ssh").ok(&a, &["status"]);
    pair(&b, &a);
    let (mut s, _other) = (Session::open(&a, &a.folder("proj"), "s1"), Session::open(&a, &a.folder("else"), "s2"));
    let online = || a.json(&["status"])["peers"][0]["online"] == true;
    let stop = || {
        b.ok(&["stop"]);
        eventually(5, "the connection is gone", || !online());
    };
    assert_eq!(s.send("desk@ay", "one", "jobs")["status"], "held until the agent connects");
    let (mut h, mut other) = (a.hook("s1"), a.hook("s2"));

    stop();
    b.ok(&["status"]);
    eventually(5, "the connection is back", online);
    sleep(Duration::from_secs(7));
    assert!(h.running(), "a short drop is not worth a word");

    stop();
    let t = Instant::now();
    let text = h.wakes(12);
    assert!(t.elapsed() > Duration::from_secs(3), "after only {:?}", t.elapsed());
    assert!(text.contains("There has been no connection to ay for 6 s. SSH tunnel \"reverse me@server:27312\" is not open: the server refused the login;"), "{text}");
    assert!(!text.contains("Permission denied"), "what ssh prints can come from the server, so an agent does not get it: {text}");
    let mut h = a.hook("s1");
    assert!(s.tool("courier_peers", json!({}))["peers"][0]["no_connection_for"].is_string());
    let sent = s.send("desk@ay", "two", "jobs");
    assert!(sent["status"].as_str().unwrap().starts_with("queued; will be sent when the peer is reachable (no connection for "), "{sent}");
    assert!(h.running(), "it knows already");
    assert!(other.running(), "this session never had to do with that machine");

    // Back again. The next outage is news.
    b.ok(&["send", "claude-proj@bee", "hello again", "--as", "desk"]);
    assert!(h.wakes(10).contains("1 unread message(s) for claude-proj from desk@ay"));
    assert_eq!(s.bodies(), ["hello again"]);
    assert!(s.tool("courier_peers", json!({}))["peers"][0]["no_connection_for"].is_null());
    let got = b.json(&["recv", "--as", "desk", "--wait", "5"]);
    assert_eq!(got["messages"].as_array().unwrap().iter().map(|m| &m["body"]).collect::<Vec<_>>(), ["one", "two"]);
    let h = a.hook("s1");
    stop();
    assert!(h.wakes(12).contains("no connection to ay"));
}

/// If the node itself is gone and nothing can bring it back, no message comes either.
#[test]
fn a_session_hears_that_the_node_is_gone() {
    let n = Node::with("aw3", "offline_alert_secs = 3\n");
    n.ok(&["status"]);
    let me = std::process::id().to_string();
    let (h, left) = (n.hook_in("s1", &me), n.hook_in("s2", "4000000001"));
    sleep(Duration::from_millis(500));
    n.ok(&["stop"]);
    let text = h.wakes(8);
    assert!(text.contains("Its background node has not been running for 3 s") && text.contains("node.log"), "{text}");
    assert_eq!(left.ends(8), (0, String::new()), "the program of this session is gone too, so there is nobody to tell");
    let mut h = n.hook_in("s1", &me);
    sleep(Duration::from_secs(5));
    assert!(h.running(), "once is enough");
    n.ok(&["status"]);
    eventually(5, "the hook reaches the node", || !Path::new(DIR).join("aw3").join("node-down-told").exists());
    n.ok(&["stop"]);
    h.wakes(8);
}

/// The command returns when the node is gone, so that the next one starts a new node instead of reaching this one in its
/// last moment.
#[test]
fn stop_waits_for_the_end() {
    let n = Node::new("st1");
    for _ in 0..2 {
        n.ok(&["send", "someone", "hello"]);
        assert!(n.ok(&["stop"]).contains("node stopped"));
        assert!(n.ok(&["stop"]).contains("node not running"));
    }
    assert_eq!(n.json(&["recv", "--as", "someone"])["messages"].as_array().unwrap().len(), 2);
}

/// Stands in for ssh with a server that refuses every login and counts them.
struct Refusing(PathBuf);

impl Refusing {
    fn new(tag: &str) -> Refusing {
        let dir = Path::new(DIR).join(tag);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(windows)]
        std::fs::write(
            dir.join("ssh.cmd"),
            "@echo off\r\necho x>>\"%~dp0logins\"\r\nif exist \"%~dp0accept\" (echo debug1: Authentication succeeded ^(password^). 1>&2) else (echo me@server: Permission denied ^(publickey,password^). 1>&2)\r\nexit /b 255\r\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let text = "#!/bin/sh\ncd \"$(dirname \"$0\")\"\necho x >>logins\nif [ -e accept ]; then echo 'debug1: Authentication succeeded (password).' >&2; else echo 'me@server: Permission denied (publickey,password).' >&2; fi\nexit 255\n";
            std::fs::write(dir.join("ssh"), text).unwrap();
            std::fs::set_permissions(dir.join("ssh"), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Refusing(dir)
    }

    fn logins(&self) -> usize {
        std::fs::read_to_string(self.0.join("logins")).map_or(0, |s| s.lines().count())
    }

    fn accept(&self, on: bool) {
        if on { std::fs::write(self.0.join("accept"), "") } else { std::fs::remove_file(self.0.join("accept")) }.unwrap();
    }

    fn output(&self, n: &Node, args: &[&str]) -> Output {
        n.cmd(args).env("AGENTCOURIER_SSH", self.0.join(if cfg!(windows) { "ssh.cmd" } else { "ssh" })).output().unwrap()
    }

    fn ok(&self, n: &Node, args: &[&str]) -> String {
        let o = self.output(n, args);
        assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    }

    fn tunnel(&self, n: &Node) -> Value {
        serde_json::from_str::<Value>(&self.ok(n, &["status"])).unwrap()["tunnels"][0].clone()
    }

    /// Restarts the node, for which the last refused login is then this much longer ago.
    fn later(&self, n: &Node, secs: u64) {
        self.ok(n, &["stop"]);
        sleep(Duration::from_millis(600));
        let f = Path::new(DIR).join(n.0).join("state.json");
        let mut v: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        let at = &mut v["logins"]["me@server"]["at"];
        *at = (at.as_u64().unwrap() - secs).into();
        std::fs::write(&f, v.to_string()).unwrap();
        self.ok(n, &["status"]);
    }
}

fn tunnel_config(port: u16) -> String {
    format!("[[tunnel]]\nssh = \"me@server\"\nmode = \"reverse\"\nserver_port = {port}\n")
}

/// Central accounts are locked after a few wrong logins. So a refused one is not repeated at once, not because of a restart
/// or another command either, and after four there is none until the user asks for it.
#[test]
fn refused_logins_get_rarer_and_stop() {
    let (n, ssh) = (Node::with("rl1", &tunnel_config(27312)), Refusing::new("rl1-ssh"));
    let says = |logins: usize, text: &str| {
        eventually(8, text, || ssh.tunnel(&n)["next"].as_str().is_some_and(|t| t.contains(text)));
        assert_eq!(ssh.logins(), logins);
    };
    says(1, "the next one is in 5 min");
    ssh.ok(&n, &["owner", "somebody"]);
    ssh.later(&n, 250);
    says(1, "the next one is in 1 min");
    ssh.later(&n, 50);
    says(2, "the next one is in 15 min");
    ssh.later(&n, 900);
    says(3, "the next one is in 30 min");
    ssh.later(&n, 1800);
    says(4, "refused the login 4 times in a row");
    ssh.later(&n, 1_000_000);
    ssh.ok(&n, &["owner", "somebody else"]);
    sleep(Duration::from_secs(1));
    says(4, "refused the login 4 times in a row");
    let t = ssh.tunnel(&n);
    assert_eq!((&t["failed"], &t["state"]), (&json!(true), &json!("me@server: Permission denied (publickey,password).")));

    // The user has corrected it, or thinks so.
    ssh.ok(&n, &["reload"]);
    says(5, "the next one is in 5 min");
    // One that works makes up for the refused ones.
    ssh.accept(true);
    ssh.later(&n, 300);
    eventually(5, "a login that works", || ssh.logins() == 6);
    ssh.accept(false);
    says(7, "the next one is in 5 min");
}

/// The account counts every login that is refused, whichever tunnel it was for. So they share one count and do not try at
/// the same moment.
#[test]
fn tunnels_with_the_same_login_try_it_only_once() {
    let ports = [27312, 27313, 27314, 27315, 27316];
    let (n, ssh) = (Node::with("rl2", &ports.map(tunnel_config).concat()), Refusing::new("rl2-ssh"));
    ssh.ok(&n, &["status"]);
    for (logins, pause, next) in [(1, 300, "in 5 min"), (2, 900, "in 15 min"), (3, 1800, "in 30 min"), (4, 1_000_000, "4 times in a row"), (4, 0, "4 times in a row")] {
        let all = || serde_json::from_str::<Value>(&ssh.ok(&n, &["status"])).unwrap()["tunnels"].as_array().unwrap().iter().all(|t| t["next"].as_str().is_some_and(|t| t.contains(next)));
        eventually(8, next, all);
        assert_eq!(ssh.logins(), logins);
        ssh.later(&n, pause);
    }
    // One that works lets the others try at once.
    ssh.accept(true);
    ssh.ok(&n, &["reload"]);
    eventually(8, "all of them log in", || ssh.logins() >= 4 + ports.len());
}

/// If the file with the waiting messages is damaged, it is put aside instead of being overwritten.
#[test]
fn a_damaged_state_file_is_kept() {
    let n = Node::new("wk25");
    n.ok(&["send", "desk", "still in there"]);
    n.ok(&["stop"]);
    sleep(Duration::from_millis(600));
    let home = Path::new(DIR).join("wk25");
    let damaged = std::fs::read(home.join("state.json")).unwrap();
    let damaged = &damaged[..damaged.len() - 5];
    std::fs::write(home.join("state.json"), damaged).unwrap();
    n.ok(&["send", "desk", "new"]);
    assert_eq!(n.json(&["recv", "--as", "desk"])["messages"][0]["body"], "new");
    let kept = std::fs::read_dir(&home).unwrap().flatten().find(|f| f.file_name().to_string_lossy().starts_with("state-damaged-")).unwrap();
    assert_eq!(std::fs::read(kept.path()).unwrap(), damaged);
}

/// Without the hook the agent has to start the watcher itself, so it is told until it does.
#[test]
fn a_session_without_the_hook_can_wait_too() {
    let n = Node::new("wk15");
    let mut s = Session::open(&n, &n.folder("proj"), "s1");
    let watch = || Hook(Some(n.cmd(&["wait"]).env("CLAUDE_CODE_SESSION_ID", "s1").spawn().unwrap()));
    let told = |s: &mut Session| ["courier_peers", "courier_inbox"].map(|t| s.tool(t, json!({}))["to_do_now"].is_string());
    assert_eq!(told(&mut s), [true, true]);
    let mut w = watch();
    eventually(5, "the watcher is known", || told(&mut s) == [false, false]);
    assert!(w.running());
    n.ok(&["send", "claude-proj", "private text", "--as", "desk"]);
    let o = w.0.take().unwrap().wait_with_output().unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((o.status.code(), &v["agent"], &v["count"], v["next"].is_string()), (Some(0), &json!("claude-proj"), &json!(1), true), "{v}");
    assert!(!v.to_string().contains("private"));
    assert_eq!(s.bodies(), ["private text"]);
    assert_eq!(told(&mut s), [true, true], "it has to be started again");
    // One that outlives its session must not bring the node back after it was stopped.
    let mut left = watch();
    eventually(5, "the watcher is known", || told(&mut s) == [false, false]);
    s.close();
    n.ok(&["stop"]);
    sleep(Duration::from_secs(3));
    assert!(left.running());
    assert_eq!(n.ok(&["stop"]).trim(), "node not running");
}

/// For scripts and agents without hooks: the same waiting by name, with exit codes.
#[test]
fn wait_by_name() {
    let n = Node::new("wk13");
    let t = Instant::now();
    assert_eq!(n.cmd(&["wait", "--as", "desk", "--timeout", "1"]).output().unwrap().status.code(), Some(3));
    assert!(t.elapsed() >= Duration::from_secs(1), "not earlier than asked for");
    let w = n.cmd(&["wait", "--as", "desk"]).spawn().unwrap();
    sleep(Duration::from_millis(500));
    n.ok(&["send", "desk", "private text", "--as", "bob"]);
    let o = w.wait_with_output().unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((o.status.code(), &v["count"], &v["from"]), (Some(0), &json!(1), &json!(["bob"])));
    assert!(!String::from_utf8_lossy(&o.stdout).contains("private"));
    // Still there: it reports it again until somebody reads it.
    assert_eq!(n.cmd(&["wait", "--as", "desk"]).output().unwrap().status.code(), Some(0));
    assert_eq!(n.json(&["recv", "--as", "desk"])["messages"][0]["body"], "private text");
}

/// The opt-in command starts once per message, only for the agents it was turned on for, in their project folder, and not
/// while a session of the project is open.
#[test]
fn autostart_is_limited_to_what_was_turned_on() {
    let exe = EXE.replace('\\', "/");
    // Stands in for claude: leaves a message for "log", from the name it was started as.
    let n = Node::with("wk14", &format!("wake = [\"{exe}\", \"send\", \"log\", \"started\"]\nwake_agents = [\"claude-proj\"]\n"));
    let s = Session::open(&n, &n.folder("proj"), "s1");
    let started = |n: &Node| n.json(&["recv", "--as", "log"])["messages"].as_array().unwrap().iter().map(|m| m["from"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    n.ok(&["send", "claude-proj", "open", "--as", "desk"]);
    n.ok(&["send", "someone-else", "not turned on", "--as", "desk"]);
    sleep(Duration::from_secs(1));
    assert!(started(&n).is_empty());
    s.close();
    let sent = n.json(&["send", "claude-proj", "closed", "--as", "desk"]);
    assert_eq!(sent["status"], "held; waking agent");
    let mut got = vec![];
    eventually(8, "the command ran", || {
        got.extend(started(&n));
        !got.is_empty()
    });
    // It did not read the message, and must not be started for it again.
    sleep(Duration::from_secs(7));
    got.extend(started(&n));
    assert_eq!(got, ["claude-proj"]);
}

/// Not a test by itself: the next one lets its node start this in place of claude.
#[test]
fn stand_in_for_claude() {
    let name = std::env::var("AGENTCOURIER_NAME").unwrap_or_default();
    if !name.starts_with("stand-in-") {
        return;
    }
    let n = std::mem::ManuallyDrop::new(Node("wk42"));
    let mut s = Session::open_with(&n, Path::new(DIR), "run", &[("CLAUDE_CODE_ENTRYPOINT", "sdk-cli"), ("AGENTCOURIER_NAME", &name)]);
    assert_eq!(s.bodies(), [format!("to {name}")]);
    if name == "stand-in-goes-on" {
        s.name();
    }
    // Longer than it takes until a session that does nothing more counts as having read.
    sleep(Duration::from_secs(3));
    n.ok(&["send", "log", &name, "--as", "run"]);
    if name != "stand-in-ends-well" {
        std::process::exit(1);
    }
}

/// A run that was started for a message can fail after it has read it, e.g. at a usage limit, and nobody is there to see
/// that. Then the message is not lost. If it ends well, or went on with something, it has read it.
#[test]
fn a_failed_run_has_not_read_its_message() {
    let me = std::env::current_exe().unwrap().to_string_lossy().replace('\\', "/");
    let n = Node::with("wk42", &format!("wake = [\"{me}\", \"--exact\", \"stand_in_for_claude\"]\n"));
    let bodies = |name: &str| -> Vec<String> { n.json(&["recv", "--as", name])["messages"].as_array().unwrap().iter().map(|m| m["body"].as_str().unwrap().to_string()).collect() };
    let names = ["stand-in-ends-well", "stand-in-goes-on", "stand-in-fails"];
    for name in names {
        n.ok(&["send", name, &format!("to {name}"), "--as", "desk"]);
    }
    let mut ran = vec![];
    eventually(60, "all of them ran", || {
        ran.extend(bodies("log"));
        ran.len() == names.len()
    });
    sleep(Duration::from_secs(2));
    assert_eq!(names.map(bodies), [vec![], vec![], vec!["to stand-in-fails".to_string()]]);
}

fn fake_ssh() -> PathBuf {
    Path::new(EXE).parent().unwrap().join("examples").join(format!("fake_ssh{}", std::env::consts::EXE_SUFFIX))
}

/// Two machines behind firewalls and a server between them: the code is the only thing that is passed on.
#[test]
#[cfg_attr(not(feature = "test-ssh"), ignore = "needs --features test-ssh (runs in CI)")]
fn one_code_pairs_two_machines_through_a_server() {
    let (a, b) = (Node::new("su1"), Node::new("su2"));
    pair_with_one_code(&a, &b, &["--via", "me@server"]);
}

/// The same with a machine that can be reached directly. 127.0.0.2 stands for its address (macOS does not have it).
#[test]
#[cfg_attr(target_os = "macos", ignore = "127.0.0.2 does not exist on macOS")]
fn one_code_pairs_two_machines_directly() {
    let (a, b) = (Node::new("sd1"), Node::new("sd2"));
    let c = Path::new(DIR).join("sd1").join("config.toml");
    std::fs::write(&c, std::fs::read_to_string(&c).unwrap().replace("127.0.0.1", "127.0.0.2")).unwrap();
    pair_with_one_code(&a, &b, &[]);
}

fn pair_with_one_code(a: &Node, b: &Node, way: &[&str]) {
    let ssh = fake_ssh();
    let setup = |n: &Node, args: &[&str]| {
        let o = n.cmd(&[&["setup", "--no-claude"], args].concat()).env("AGENTCOURIER_SSH", &ssh).output().unwrap();
        (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
    };
    let (ok, text) = setup(a, way);
    assert!(ok && !text.contains("<host:port>") && !text.contains("could not"), "{text}");
    let code = text.split_whitespace().find(|w| w.starts_with("agentcourier-")).unwrap().to_string();
    let (ok, text) = setup(b, &[&code[..code.len() - 7]]);
    assert!(!ok && text.contains("incomplete or damaged"), "{text}");
    let (ok, text) = setup(b, &[&code]);
    assert!(ok && text.contains("Paired."), "{text}");
    let (ok, text) = setup(b, &[&code]);
    assert!(ok && text.contains("Already paired"), "running it twice does no harm: {text}");

    // Each calls the other by its own suggested name, and messages wake a session across the tunnel.
    let peer = |n: &Node| n.json(&["peers"])["peers"][0]["name"].as_str().unwrap().to_string();
    let mut s = Session::open(a, &a.folder("proj"), "s1");
    let h = a.hook("s1");
    let sent = b.json(&["send", &format!("claude-proj@{}", peer(b)), "hello across", "--as", "desk"]);
    assert_eq!(sent["status"], "delivered");
    assert!(h.wakes(3).contains(&format!("from desk@{}", peer(a))));
    assert_eq!(s.bodies(), ["hello across"]);

    // The connection comes back after a restart, and what was sent meanwhile arrives.
    let h = a.hook("s1");
    b.ok(&["stop"]);
    sleep(Duration::from_secs(1));
    b.cmd(&["send", &format!("claude-proj@{}", peer_name(b)), "after a restart", "--as", "desk"]).env("AGENTCOURIER_SSH", &ssh).output().unwrap();
    h.wakes(30);
    assert_eq!(s.bodies(), ["after a restart"]);
}

fn peer_name(n: &Node) -> String {
    let c = std::fs::read_to_string(Path::new(DIR).join(n.0).join("config.toml")).unwrap();
    let at = c.find("[[peer]]").unwrap();
    c[at..].lines().find_map(|l| l.strip_prefix("name = \"")).unwrap().trim_end_matches('"').to_string()
}

/// Without key login the tool must say what to do, not hang or keep a broken tunnel.
#[test]
fn a_refused_login_explains_the_way_out() {
    let (n, ssh) = (Node::new("su3"), Refusing::new("su3-ssh"));
    let setup = |more: &[&str], hint: &str| {
        let o = ssh.output(&n, &[&["setup", "--no-claude", "--via", "me@server"], more].concat());
        explains_the_way_out(&n, &o, "Permission denied");
        assert!(String::from_utf8_lossy(&o.stdout).contains(hint), "{o:?}");
    };
    // A refused password is not sent again just because somebody runs the command again.
    for _ in 0..2 {
        setup(&["--askpass", "my-password"], "Check what my-password prints. When it is right, run \"agentcourier reload\"");
        assert_eq!(ssh.logins(), 1);
    }
    setup(&[], "ssh-copy-id");
    assert_eq!(ssh.logins(), 2);
}

/// The same with the real ssh and a server that is not there.
#[test]
fn an_unreachable_server_explains_the_way_out() {
    let n = Node::new("su4");
    let o = n.cmd(&["setup", "--no-claude", "--via", "me@127.0.0.1:1"]).output().unwrap();
    explains_the_way_out(&n, &o, "Connection refused");
    assert!(String::from_utf8_lossy(&o.stdout).contains("\"ssh -p 1 me@127.0.0.1\""), "{o:?}");
}

fn explains_the_way_out(n: &Node, o: &Output, why: &str) {
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success(), "{text}");
    assert!(text.contains(why) && text.contains("ssh -N -R 127.0.0.1:") && text.contains("agentcourier setup agentcourier-"), "{text}");
    assert_eq!(n.json(&["status"])["tunnels"], json!([]));
    for bad in ["-oProxyCommand=x", "me@host x"] {
        assert!(!n.cmd(&["setup", "--no-claude", "--via", bad]).output().unwrap().status.success());
    }
}

fn code_in(text: &str) -> String {
    text.split_whitespace().find(|w| w.starts_with("agentcourier-")).unwrap_or_else(|| panic!("no code in {text}")).to_string()
}

/// If pairing fails, the reason must point to the right place: a code that nobody has seen is not the problem.
#[test]
fn failed_pairing_says_what_went_wrong() {
    let (a, b, c) = (Node::new("pf1"), Node::new("pf2"), Node::new("pf3"));
    let setup = |n: &Node, args: &[&str]| {
        let o = n.cmd(&[&["setup", "--no-claude"], args].concat()).output().unwrap();
        (o.status.success(), String::from_utf8(o.stderr).unwrap())
    };
    let code = code_in(&a.ok(&["setup", "--no-claude"]));
    let there = a.json(&["status"])["listen"].as_str().unwrap().to_string();
    let nobody = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
    let (ok, text) = setup(&b, &[&code, &nobody]);
    assert!(!ok && text.contains("nothing answers there: ") && text.contains("The code has not been used up") && !text.contains("expired"), "{text}");
    let (ok, text) = setup(&b, &[&code, "localhost"]);
    assert!(!ok && text.contains("the address needs a port, for example localhost:7312"), "{text}");
    let (ok, text) = setup(&b, &[&code, &there]);
    assert!(ok, "the code is still good: {text}");
    let (ok, text) = setup(&c, &[&code, &there]);
    assert!(!ok && text.contains("refused: the code is wrong, used or expired"), "{text}");
}

/// Without key login, the tunnel is opened by hand and the same command run again, by agents without a terminal to wait in.
/// If something else uses the first port, e.g. a tunnel that leads nowhere, that must be explained and must not lead in circles.
#[test]
fn a_tunnel_opened_by_hand_is_found_if_the_first_port_is_taken() {
    let Ok(dead) = TcpListener::bind("127.0.0.1:17312") else {
        eprintln!("port 17312 is in use here, so this could not be tested");
        return;
    };
    // Like ssh when nothing listens at the other end: accepts, then closes.
    std::thread::spawn(move || dead.incoming().for_each(drop));
    let (a, b, ssh) = (Node::new("tn1"), Node::new("tn2"), Refusing::new("tn-ssh"));
    let code = code_in(&ssh.ok(&a, &["setup", "--no-claude", "--via", "me@server"]));
    let by_hand = || {
        let o = ssh.output(&b, &["setup", "--no-claude", &code]);
        let (text, end) = (String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert!(!o.status.success() && text.contains("Port 17312 was open here already, but pairing through it failed"), "{text}");
        assert!(text.contains("refused: the code is wrong, used or expired") && text.contains("that machine may be off or not connected to me@server"), "{text}");
        assert!(end.contains("another tunnel will not help"), "{end}");
        text.split_once("ssh -N -L 127.0.0.1:").unwrap().1.split_once(':').unwrap().0.parse::<u16>().unwrap()
    };
    let port = by_hand();
    assert_eq!(by_hand(), port, "the tunnel must fit the next attempt, too");

    // What ssh -L does.
    let (tunnel, there) = (TcpListener::bind(("127.0.0.1", port)).unwrap(), a.json(&["status"])["listen"].as_str().unwrap().to_string());
    std::thread::spawn(move || {
        for from in tunnel.incoming().flatten() {
            let to = std::net::TcpStream::connect(&there).unwrap();
            for (mut r, mut w) in [(from.try_clone().unwrap(), to.try_clone().unwrap()), (to, from)] {
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut r, &mut w);
                    let _ = w.shutdown(std::net::Shutdown::Both);
                });
            }
        }
    });
    let text = ssh.ok(&b, &["setup", "--no-claude", &code]);
    assert!(text.contains("Paired.") && !text.contains("failed"), "the other port worries nobody if all went well: {text}");
}

/// What a machine does with files, by its scanner: the sender, the agent there and the log must all say the same.
#[test]
fn received_files_say_whether_they_were_scanned() {
    let shell = if cfg!(windows) { r#""cmd", "/c""# } else { r#""sh", "-c""# };
    let (a, b) = (Node::with("fs1", "[files]\nallow_executables = true\n"), Node::with("fs2", "[files]\nscanner = [\"off\"]\n"));
    let text = a.ok(&["invite", "bee"]);
    let code = text.split_whitespace().find(|w| w.starts_with("agentcourier-")).unwrap();
    b.ok(&["join", code, "ay", a.json(&["status"])["listen"].as_str().unwrap()]);
    let out = Path::new(DIR).join("fs-out");
    std::fs::create_dir_all(&out).unwrap();
    let files: [(&str, &[u8], &str); 5] = [
        ("movie.mp4", b"\0\0\0\x20ftypisom\0\0\x02\0isomiso2avc1mp41", "data"),
        ("paper.pdf", b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n", "document/archive"),
        ("data.zip", b"PK\x03\x04\x14\0\0\0", "document/archive"),
        ("blob.bin", b"\0\x01\x02\xff", "unknown binary"),
        ("notes.txt", b"plain text\n", "text"),
    ];
    let send = |name: &str| a.cmd(&["send-file", "desk@bee", &format!("fs-out/{name}"), "--as", "al"]).output().unwrap();
    let stored = Path::new(DIR).join("fs2").join("files").join("ay");
    let set = |from: &str, to: &str| {
        let c = Path::new(DIR).join("fs2").join("config.toml");
        let s = std::fs::read_to_string(&c).unwrap();
        assert!(s.contains(from), "{s}");
        std::fs::write(&c, s.replace(from, to)).unwrap();
        b.ok(&["reload"]);
    };

    // No scanner: everything but programs is kept, and marked for everyone who deals with it.
    for (name, bytes, kind) in files {
        std::fs::write(out.join(name), bytes).unwrap();
        let o = send(name);
        assert!(o.status.success(), "{name}: {}", String::from_utf8_lossy(&o.stderr));
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert!(v["status"].as_str().unwrap().ends_with("; not scanned for malware on the receiving machine: scanning is turned off"), "{v}");
        let m = b.json(&["recv", "--as", "desk"])["messages"][0].clone();
        let body = m["body"].as_str().unwrap();
        assert!(body.contains(&format!("{kind}, NOT SCANNED for malware: scanning is turned off)")), "{body}");
        assert_eq!((&m["file"]["kind"], &m["file"]["scanned_by"], &m["file"]["not_scanned"]), (&json!(kind), &Value::Null, &json!("scanning is turned off")));
        let log: Value = serde_json::from_str(b.ok(&["log", "1"]).trim()).unwrap();
        assert_eq!((&log["file"], &log["not_scanned"]), (&json!(name), &json!("scanning is turned off")));
        // Quarantine as before: only in the folder for that machine, and not to be run.
        let saved = stored.join(name);
        assert_eq!(std::fs::read(&saved).unwrap(), bytes);
        #[cfg(windows)]
        assert!(std::fs::read_to_string(format!("{}:Zone.Identifier", saved.display())).unwrap().contains("ZoneId=3"));
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(&saved).unwrap()) & 0o777, 0o600);
        std::fs::remove_file(&saved).unwrap();
    }

    let refused = |name: &str, why: &str| {
        let o = send(name);
        let text = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(!o.status.success() && text.contains("refused by agentcourier on the receiving machine, not by a firewall: ") && text.contains(why), "{name}: {text}");
        assert!(b.ok(&["log", "1"]).contains(why), "the receiving side logs it too");
        assert!(!stored.join(name).exists() && b.json(&["recv", "--as", "desk"])["messages"] == json!([]));
    };
    std::fs::write(out.join("tool.dat"), b"MZ\x90\0\x03").unwrap();
    refused("tool.dat", "it is a program, judged by its content");

    // A scanner that works says so.
    set("scanner = [\"off\"]", &format!("scanner = [{shell}, \"exit 0\"]"));
    let v: Value = serde_json::from_slice(&send("paper.pdf").stdout).unwrap();
    assert!(!v["status"].as_str().unwrap().contains("scanned"), "{v}");
    let m = b.json(&["recv", "--as", "desk"])["messages"][0].clone();
    assert!(m["body"].as_str().unwrap().contains("scanned clean by ") && m["file"]["scanned_by"].is_string() && m["file"]["not_scanned"].is_null(), "{m}");
    std::fs::remove_file(stored.join("paper.pdf")).unwrap();

    // One whose exit code can mean a threat refuses, whatever the file is.
    set("exit 0", "exit 2");
    refused("movie.mp4", "Exit code 2 means either");

    // The strict setting accepts nothing unscanned.
    set(&format!("scanner = [{shell}, \"exit 2\"]"), "scanner = [\"off\"]");
    set("require_scan = false", "require_scan = true");
    refused("movie.mp4", "files need a malware scan there (require_scan), but scanning is turned off");
}

/// A machine that suggests a name which is already paired gets a different one.
#[test]
fn a_suggested_name_never_replaces_a_paired_machine() {
    let (a, b, c) = (Node::new("nm1"), Node::new("nm2"), Node::new("nm3"));
    let mut names = HashSet::new();
    for n in [&b, &c] {
        let text = a.ok(&["setup", "--no-claude"]);
        assert!(text.contains("<host:port>"), "a code without a way here must say so: {text}");
        let code = text.split_whitespace().find(|w| w.starts_with("agentcourier-")).unwrap().to_string();
        let port = a.json(&["status"])["listen"].as_str().unwrap().to_string();
        n.ok(&["setup", "--no-claude", &code, &port]);
    }
    for p in a.json(&["peers"])["peers"].as_array().unwrap() {
        names.insert(p["name"].as_str().unwrap().to_string());
    }
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.iter().any(|n| n.ends_with("-2")), "{names:?}");
}

/// Another program has a file of the node at the moment, as virus scanners and backups do.
struct Held {
    #[cfg(windows)]
    _file: std::fs::File,
    /// Links to itself, so nothing can open it.
    #[cfg(unix)]
    link: PathBuf,
}

impl Held {
    /// The file with the waiting messages.
    fn new(n: &Node, replace: bool) -> Held {
        Held::file(n, "state.json", replace)
    }

    /// `replace`: a running node cannot replace the file. Otherwise a node that starts cannot read it.
    fn file(n: &Node, name: &str, replace: bool) -> Held {
        let home = Path::new(DIR).join(n.0);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let mut file = None;
            // The scanner of this machine may have it at the moment.
            eventually(10, "the file can be opened", || {
                file = std::fs::OpenOptions::new().read(true).share_mode(replace.into()).open(home.join(name)).ok();
                file.is_some()
            });
            Held { _file: file.unwrap() }
        }
        #[cfg(unix)]
        {
            // The node writes the new one there before it replaces the old one.
            let name = if replace { format!("{name}.tmp") } else { name.to_string() };
            if !replace {
                std::fs::rename(home.join(&name), home.join("held")).unwrap();
            }
            eventually(10, "the link is made", || std::os::unix::fs::symlink(&name, home.join(&name)).is_ok());
            Held { link: home.join(name) }
        }
    }
}

#[cfg(unix)]
impl Drop for Held {
    fn drop(&mut self) {
        // In one step: a node that starts now must not find that there is no file.
        if std::fs::rename(self.link.with_file_name("held"), &self.link).is_err() {
            std::fs::remove_file(&self.link).unwrap();
        }
    }
}

/// Another program can have the file with the waiting messages in the very moment the node starts. The node waits for it:
/// starting without it would lose them all.
#[test]
fn a_state_file_in_use_is_waited_for() {
    let n = Node::new("sv1");
    n.ok(&["send", "desk", "still in there"]);
    n.ok(&["stop"]);
    let held = Held::new(&n, false);
    let reader = n.cmd(&["recv", "--as", "desk"]).spawn().unwrap();
    sleep(Duration::from_secs(3));
    drop(held);
    let o = reader.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let got: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(got["messages"][0]["body"], "still in there", "{got}");
}

/// A message counts as delivered only when it is on disk there. Until then the sender's machine keeps it as well, so it is not
/// lost if the receiving node fails in that moment.
#[test]
fn what_is_not_saved_is_not_confirmed() {
    let (a, b) = (Node::new("sv2"), Node::new("sv3"));
    pair(&a, &b);
    b.ok(&["send", "reader", "first", "--as", "desk"]);
    let held = Held::new(&b, true);
    let sender = a.cmd(&["send", "reader@bee", "second"]).spawn().unwrap();
    sleep(Duration::from_millis(1500));
    b.kill();
    drop(held);
    b.ok(&["status"]);
    let o = sender.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let mut got = vec![];
    eventually(20, "both messages are there", || {
        let v = b.json(&["recv", "--as", "reader", "--wait", "1"]);
        got.extend(v["messages"].as_array().unwrap().iter().map(|m| m["body"].as_str().unwrap().to_string()));
        got.len() >= 2
    });
    assert_eq!(got, ["first", "second"]);

    // On one machine there is nobody else who keeps it, so the sender is told.
    b.ok(&["send", "reader", "third", "--as", "desk"]);
    let held = Held::new(&b, true);
    let v = b.json(&["send", "reader", "fourth", "--as", "desk"]);
    assert!(v["status"].as_str().unwrap().contains("not saved on this machine yet"), "{v}");
    assert!(b.json(&["status"])["not_saved"].is_string());
    drop(held);
    eventually(10, "it is saved as soon as that is possible", || b.json(&["status"])["not_saved"].is_null());
    b.kill();
    let v = b.json(&["recv", "--as", "reader"]);
    assert_eq!((&v["messages"][0]["body"], &v["messages"][1]["body"]), (&json!("third"), &json!("fourth")), "{v}");

    // An agent can read a message before it is saved. The other machine then sends it again, but the agent does not get it
    // twice.
    let mut s = Session::open(&b, &b.folder("proj"), "s1");
    let to = format!("{}@bee", s.name());
    let next = |s: &mut Session| {
        let mut got = vec![];
        eventually(20, "a message is there", || {
            got = s.bodies();
            !got.is_empty()
        });
        got
    };
    let held = Held::new(&b, true);
    let sender = a.cmd(&["send", &to, "fifth"]).spawn().unwrap();
    assert_eq!(next(&mut s), ["fifth"]);
    s.name();
    b.kill();
    drop(held);
    assert!(s.bodies().is_empty());
    assert!(sender.wait_with_output().unwrap().status.success());
    a.ok(&["send", &to, "sixth"]);
    assert_eq!(next(&mut s), ["sixth"]);
}

/// The way from one machine to another. It lets through what `left` allows, then everything waits.
struct Way {
    port: u16,
    left: Arc<AtomicI64>,
    /// How often everything that was open was cut.
    cuts: Arc<AtomicI64>,
}

impl Way {
    fn to(there: &Node) -> Way {
        let (l, left) = (TcpListener::bind("127.0.0.1:0").unwrap(), Arc::new(AtomicI64::new(i64::MAX)));
        let cuts = Arc::new(AtomicI64::new(0));
        let w = Way { port: l.local_addr().unwrap().port(), left: left.clone(), cuts: cuts.clone() };
        let there = there.json(&["status"])["listen"].as_str().unwrap().to_string();
        std::thread::spawn(move || {
            for from in l.incoming().flatten() {
                let Ok(to) = TcpStream::connect(&there) else { continue };
                for (mut r, mut w) in [(from.try_clone().unwrap(), to.try_clone().unwrap()), (to, from)] {
                    let (left, cuts, before) = (left.clone(), cuts.clone(), cuts.load(Ordering::Relaxed));
                    std::thread::spawn(move || {
                        let mut buf = [0; 16384];
                        while let Ok(n @ 1..) = r.read(&mut buf) {
                            while left.load(Ordering::Relaxed) <= 0 && cuts.load(Ordering::Relaxed) == before {
                                sleep(Duration::from_millis(20));
                            }
                            if cuts.load(Ordering::Relaxed) != before {
                                break;
                            }
                            left.fetch_sub(n as i64, Ordering::Relaxed);
                            if w.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        let _ = (r.shutdown(Shutdown::Both), w.shutdown(Shutdown::Both));
                    });
                }
            }
        });
        w
    }

    fn lets_through(&self, bytes: i64) {
        self.left.store(bytes, Ordering::Relaxed);
    }

    /// Ends what is open now. Whatever still waits in it is lost: without this, megabytes that the system had buffered
    /// would arrive even after their sender was killed.
    fn cut(&self) {
        self.cuts.fetch_add(1, Ordering::Relaxed);
    }
}

/// A large file goes on in the background, and its sender is promised a message at the end. It also comes if a node ends
/// meanwhile: on the receiving side the transfer starts again, on the sending side the agent hears that it was cut off.
#[test]
fn a_file_under_way_survives_the_end_of_a_node() {
    let (a, b) = (Node::new("fw1"), Node::with("fw2", "[files]\nscanner = [\"off\"]\n"));
    let way = Way::to(&b);
    a.ok(&["join", &code_in(&b.ok(&["invite", "ay"])), "bee", &format!("127.0.0.1:{}", way.port)]);
    let folder = a.folder("proj");
    let mut s = Session::open(&a, &folder, "s1");
    let film: Vec<u8> = (0..6_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    for name in ["one.bin", "two.bin"] {
        std::fs::write(folder.join(name), &film).unwrap();
    }

    way.lets_through(2_000_000);
    let sending = s.ask_tool("courier_send_file", json!({"to": "desk@bee", "path": "one.bin"}));
    // Long enough for the receiver to have saved that it knows this file.
    sleep(Duration::from_secs(4));
    b.kill();
    way.lets_through(i64::MAX);
    b.ok(&["status"]);
    let sent = s.result(sending);
    assert!(sent["status"].as_str().unwrap().starts_with("held until the agent connects"), "{sent}");
    let m = b.json(&["recv", "--as", "desk"])["messages"].clone();
    assert_eq!((m.as_array().unwrap().len(), &m[0]["file"]["bytes"]), (1, &json!(film.len())), "{m}");
    assert!(std::fs::read(Path::new(DIR).join(m[0]["file"]["path"].as_str().unwrap())).unwrap() == film);

    way.lets_through(2_000_000);
    let sent = s.tool("courier_send_file", json!({"to": "desk@bee", "path": "two.bin"}));
    assert!(sent["status"].as_str().unwrap().starts_with("still sending in the background"), "{sent}");
    a.kill();
    let mut heard = vec![];
    eventually(20, "the sender hears that the file was cut off", || {
        heard.extend(s.bodies());
        !heard.is_empty()
    });
    assert!(heard.len() == 1 && heard[0].contains("two.bin") && heard[0].contains("may not have arrived"), "{heard:?}");
}

/// The message about a file in the background is promised only when the next node would know of it.
#[test]
fn a_file_is_not_put_in_the_background_unsaved() {
    let (a, b) = (Node::new("bg1"), Node::with("bg2", "[files]\nscanner = [\"off\"]\n"));
    let way = Way::to(&b);
    a.ok(&["join", &code_in(&b.ok(&["invite", "ay"])), "bee", &format!("127.0.0.1:{}", way.port)]);
    let folder = a.folder("proj");
    let mut s = Session::open(&a, &folder, "s1");
    let film: Vec<u8> = (0..6_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    std::fs::write(folder.join("three.bin"), &film).unwrap();
    way.lets_through(2_000_000);
    let sending = s.ask_tool("courier_send_file", json!({"to": "desk@bee", "path": "three.bin"}));
    sleep(Duration::from_secs(17));
    let held = Held::new(&a, true);
    // It goes to the background after 20 s.
    sleep(Duration::from_secs(5));
    a.kill();
    drop(held);
    way.lets_through(i64::MAX);
    let sent = s.result(sending);
    assert!(sent["status"].as_str().unwrap().starts_with("held until the agent connects"), "{sent}");
    let m = b.json(&["recv", "--as", "desk"])["messages"].clone();
    assert_eq!((m.as_array().unwrap().len(), &m[0]["file"]["bytes"]), (1, &json!(film.len())), "{m}");
}

/// A node can end in the middle of a request, for example when a newer version takes its place. The next one gets the same
/// request again: the agent sees no error, and nobody gets anything twice.
#[test]
fn a_request_survives_the_end_of_the_node() {
    let (a, b) = (Node::new("ra1"), Node::with("ra2", "[files]\nscanner = [\"off\"]\n"));
    let way = Way::to(&b);
    a.ok(&["join", &code_in(&b.ok(&["invite", "ay"])), "bee", &format!("127.0.0.1:{}", way.port)]);
    let folder = a.folder("proj");
    let mut s = Session::open(&a, &folder, "s1");
    let for_desk = |n: &Node| n.json(&["recv", "--as", "desk"])["messages"].as_array().unwrap().clone();
    let bodies = |n: &Node| -> Vec<Value> { for_desk(n).iter().map(|m| m["body"].clone()).collect() };

    let waiting = s.ask_tool("courier_inbox", json!({"wait_seconds": 30}));
    sleep(Duration::from_millis(500));
    a.kill();
    a.ok(&["send", "claude-proj", "one", "--as", "desk"]);
    assert_eq!(s.result(waiting)["messages"][0]["body"], "one");

    // The node has not answered because it could not save the message.
    let held = Held::new(&a, true);
    let sending = s.ask_tool("courier_send", json!({"to": "desk", "text": "two"}));
    sleep(Duration::from_secs(1));
    a.kill();
    drop(held);
    assert_eq!(s.result(sending)["status"], "held until the agent connects");
    assert_eq!(bodies(&a), ["two"]);

    // It is saved here, so the next node sends it by itself as well.
    way.lets_through(0);
    let sending = s.ask_tool("courier_send", json!({"to": "desk@bee", "text": "three"}));
    sleep(Duration::from_secs(1));
    a.kill();
    way.lets_through(i64::MAX);
    s.result(sending);
    eventually(10, "it is there", || a.json(&["status"])["peers"][0]["queued"] == 0);
    assert_eq!(bodies(&b), ["three"]);

    // It is there already, but not saved. When it is, the connection of the next node gets the answer.
    let held = Held::new(&b, true);
    let sending = s.ask_tool("courier_send", json!({"to": "desk@bee", "text": "four"}));
    sleep(Duration::from_secs(1));
    a.kill();
    let bee = |n: &Node| n.json(&["status"])["peers"][0].clone();
    eventually(20, "they are connected again", || bee(&a)["online"] == true);
    sleep(Duration::from_secs(1));
    assert_eq!(bee(&a)["queued"], 1, "it is not confirmed yet");
    drop(held);
    assert_eq!(s.result(sending)["status"], "held until the agent connects");
    assert_eq!(bee(&a)["queued"], 0);
    assert_eq!(bodies(&b), ["four"]);

    // A file goes on where it stopped: the way would not let it through once more from the start.
    let film: Vec<u8> = (0..6_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    std::fs::write(folder.join("film.bin"), &film).unwrap();
    way.lets_through(2_000_000);
    let sending = s.ask_tool("courier_send_file", json!({"to": "desk@bee", "path": "film.bin"}));
    sleep(Duration::from_secs(3));
    way.cut();
    a.kill();
    way.lets_through(5_200_000);
    let sent = s.result(sending);
    assert!(sent["status"].as_str().unwrap().starts_with("held until the agent connects"), "{sent}");
    way.lets_through(i64::MAX);
    let m = for_desk(&b);
    assert_eq!((m.len(), &m[0]["file"]["bytes"]), (1, &json!(film.len())), "{m:?}");
    assert!(std::fs::read(Path::new(DIR).join(m[0]["file"]["path"].as_str().unwrap())).unwrap() == film);
}

/// The same for files: one counts as arrived when the message about it is on disk, not before, however often its sender asks.
#[test]
fn a_file_whose_message_is_not_saved_is_not_confirmed() {
    let (a, b) = (Node::new("fc1"), Node::with("fc2", "[files]\nscanner = [\"off\"]\n"));
    pair(&a, &b);
    let folder = a.folder("proj");
    std::fs::write(folder.join("data.bin"), [0, 1, 2, 255]).unwrap();
    let mut s = Session::open(&a, &folder, "s1");
    b.ok(&["send", "reader", "saved before", "--as", "desk"]);
    let held = Held::new(&b, true);
    let sending = s.ask_tool("courier_send_file", json!({"to": "reader@bee", "path": "data.bin"}));
    eventually(10, "the file is there", || b.ok(&["log", "1"]).contains("data.bin"));
    // The next node offers it again.
    a.kill();
    eventually(20, "it hears that all of it is there", || a.json(&["status"])["transfers"][0]["done"] == 4);
    b.kill();
    drop(held);
    b.ok(&["status"]);
    s.result(sending);
    let m = b.json(&["recv", "--as", "reader"])["messages"].clone();
    assert_eq!((m.as_array().unwrap().len(), &m[0]["body"], &m[1]["file"]["bytes"]), (2, &json!("saved before"), &json!(4)), "{m}");
}

/// A message that was answered as it came through the channel is read, also for the next node.
#[test]
fn an_answered_message_does_not_come_again() {
    let n = Node::new("an1");
    let mut s = Session::start(&n, &["mcp", "--channel"], &n.folder("proj"), "s1", &[]);
    let me = s.name();
    n.ok(&["send", &me, "one", "--as", "desk"]);
    s.sees_nothing_of(1);
    let held = Held::new(&n, true);
    let id = s.pushed[0]["meta"]["id"].clone();
    s.tool("courier_send", json!({"to": "desk", "text": "my answer", "reply_to": id}));
    n.kill();
    drop(held);
    assert!(s.bodies().is_empty());
    n.ok(&["send", &me, "two", "--as", "desk"]);
    s.sees_nothing_of(2);
    assert_eq!((s.pushed.len(), &s.pushed[1]["content"]), (2, &json!("two")), "{:?}", s.pushed);
}

/// The node ends before it could save a message, but the session has it already. It says so to the next node before the
/// sender sends the message again.
#[test]
fn a_message_the_last_node_did_not_save_comes_once() {
    let (a, b) = (Node::new("ns1"), Node::new("ns2"));
    pair(&a, &b);
    let mut s = Session::start(&b, &["mcp", "--channel"], &b.folder("proj"), "s1", &[]);
    let to = format!("{}@bee", s.name());
    let held = Held::new(&b, true);
    let mut sender = a.cmd(&["send", &to, "once"]).spawn().unwrap();
    s.sees_nothing_of(1);
    // Otherwise it would start another node at once.
    sender.kill().unwrap();
    sender.wait().unwrap();
    a.kill();
    b.kill();
    drop(held);
    s.name();
    let id = s.pushed[0]["meta"]["id"].clone();
    s.tool("courier_send", json!({"to": "desk", "text": "my answer", "reply_to": id}));
    eventually(20, "the sender has its confirmation", || a.json(&["status"])["peers"][0]["queued"] == 0);
    assert!(s.bodies().is_empty());
    assert_eq!(s.pushed.len(), 1, "{:?}", s.pushed);
}

/// A machine gets a new name while its message is here, but not confirmed. It sends the message again then.
#[test]
fn a_renamed_machine_brings_nothing_twice() {
    let (a, b) = (Node::new("rn1"), Node::new("rn2"));
    pair(&a, &b);
    let mut s = Session::open(&b, &b.folder("proj"), "s1");
    let to = format!("{}@bee", s.name());
    let held = Held::new(&b, true);
    let sender = a.cmd(&["send", &to, "once"]).spawn().unwrap();
    let mut got = vec![];
    eventually(10, "the message is there", || {
        got = s.bodies();
        !got.is_empty()
    });
    s.name();
    let old = b.json(&["status"])["peers"][0]["name"].as_str().unwrap().to_string();
    b.ok(&["rename", &old, "strand"]);
    eventually(20, "they are connected again", || b.json(&["status"])["peers"][0]["online"] == true);
    sleep(Duration::from_secs(1));
    assert!(got == ["once"] && s.bodies().is_empty());
    assert_eq!(a.json(&["status"])["peers"][0]["queued"], 1, "it is not confirmed yet");
    drop(held);
    assert!(sender.wait_with_output().unwrap().status.success());
    eventually(10, "it is confirmed", || a.json(&["status"])["peers"][0]["queued"] == 0);
}

/// The log is on the same disk as the messages. If that is full, the node can write neither, but it goes on.
#[test]
fn a_full_disk_does_not_end_the_node() {
    let n = Node::new("fd1");
    let mut node = n.cmd(&["node"]).spawn().unwrap();
    let mut log = BufReader::new(node.stderr.take().unwrap());
    log.read_line(&mut String::new()).unwrap();
    eventually(10, "it runs", || n.cmd(&["status"]).output().unwrap().status.success());
    n.ok(&["send", "desk", "one"]);
    drop(log);
    let held = Held::new(&n, true);
    let v = n.json(&["send", "desk", "two"]);
    assert!(v["status"].as_str().unwrap().contains("not saved on this machine yet"), "{v}");
    assert!(n.json(&["status"])["not_saved"].is_string());
    let text = n.fails(&["stop"], "");
    assert!(text.contains("still runs: it holds messages that it cannot save"), "{text}");
    drop(held);
    eventually(10, "it is saved", || n.json(&["status"])["not_saved"].is_null());
    assert!(node.try_wait().unwrap().is_none(), "it is the same node");
    n.ok(&["stop"]);
    assert!(node.wait().unwrap().success());
    assert_eq!(n.json(&["recv", "--as", "desk"])["messages"].as_array().unwrap().len(), 2);
}

/// When something cannot work, the user or agent hears why, and soon.
#[test]
fn a_node_that_cannot_start_says_why() {
    let n = Node::new("wy1");
    n.ok(&["send", "desk", "one"]);
    let listen = n.json(&["status"])["listen"].as_str().unwrap().to_string();
    let text = n.fails(&["send", "desk", "-"], &"word ".repeat(1_000_000));
    assert!(text.contains("the text is too long; send it as a file"), "{text}");
    n.ok(&["stop"]);

    let held = Held::new(&n, false);
    let text = n.fails(&["send", "desk", "two"], "");
    assert!(text.contains("could not start: ") && text.contains("state.json cannot be read"), "{text}");
    drop(held);

    let port = TcpListener::bind(&listen).unwrap();
    let text = n.fails(&["status"], "");
    assert!(text.contains(&format!("could not start: port {listen} is already in use")), "{text}");
    drop(port);

    let config = Path::new(DIR).join(n.0).join("config.toml");
    let good = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, format!("{good}\nnotfy = true\n")).unwrap();
    let text = n.fails(&["status"], "");
    assert!(text.contains("could not start: parse ") && text.contains("unknown field `notfy`"), "{text}");
    std::fs::write(&config, good).unwrap();
    assert_eq!(n.json(&["recv", "--as", "desk"])["messages"][0]["body"], "one");
}

/// Messages wait for a machine, and it gets another name. They go along, also if the node ends right then, if somebody
/// changes the name by hand, or if it cannot be changed.
#[test]
fn waiting_messages_follow_the_name_of_a_machine() {
    let (a, b) = (Node::new("nn1"), Node::new("nn2"));
    pair(&a, &b);
    let waits_for = |name: &str| {
        let p = a.json(&["status"])["peers"][0].clone();
        assert_eq!((&p["name"], &p["queued"]), (&json!(name), &json!(1)));
    };
    b.ok(&["stop"]);
    eventually(10, "it is gone", || a.json(&["status"])["peers"][0]["online"] == false);
    a.ok(&["send", "desk@bee", "one"]);

    let held = Held::file(&a, "config.toml", true);
    a.fails(&["rename", "bee", "cee"], "");
    waits_for("bee");
    // Not for long this time.
    let soon = std::thread::spawn(move || {
        sleep(Duration::from_secs(1));
        drop(held);
    });
    a.ok(&["rename", "bee", "cee"]);
    a.kill();
    waits_for("cee");
    soon.join().unwrap();

    a.ok(&["stop"]);
    let config = Path::new(DIR).join(a.0).join("config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, text.replace("\"cee\"", "\"dee\"")).unwrap();
    waits_for("dee");

    b.ok(&["status"]);
    let m = b.json(&["recv", "--as", "desk", "--wait", "30"])["messages"].clone();
    assert_eq!((m.as_array().unwrap().len(), &m[0]["body"]), (1, &json!("one")), "{m}");
}

/// Messages keep coming while the machine they come from gets a new name.
#[test]
fn messages_under_way_during_a_rename_come_once() {
    let fast = "[guard]\nper_minute = 100000\n";
    let (a, b) = (Node::with("ru1", fast), Node::with("ru2", fast));
    pair(&a, &b);
    let mut s = Session::open(&a, &a.folder("proj"), "s1");
    let old = b.json(&["status"])["peers"][0]["name"].as_str().unwrap().to_string();
    let mut held = Some(Held::file(&b, "config.toml", true));
    let (renaming, started) = (b.cmd(&["rename", &old, "strand"]).spawn().unwrap(), Instant::now());
    let mut sending = vec![];
    for i in 0..60 {
        // By the clock: the renaming waits two seconds for the file, and a slow machine sends only a few messages in that time.
        if started.elapsed() > Duration::from_millis(900) {
            held = None;
        }
        sending.push(s.ask_tool("courier_send", json!({"to": "reader@bee", "text": format!("{i}")})));
        sleep(Duration::from_millis(30));
    }
    let o = renaming.wait_with_output().unwrap();
    assert!(held.is_none() && o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    for id in sending {
        s.result(id);
    }
    let got = b.json(&["recv", "--as", "reader"])["messages"].clone();
    let mut got: Vec<u32> = got.as_array().unwrap().iter().map(|m| m["body"].as_str().unwrap().parse().unwrap()).collect();
    got.sort();
    assert_eq!(got, (0..60).collect::<Vec<_>>());
}

/// The first two commands on a new machine can come at the same moment, for example from two open sessions.
#[test]
fn two_first_commands_at_once_get_one_node() {
    for tag in ["ff1", "ff2", "ff3"] {
        let n = Node::new(tag);
        for c in [0, 1].map(|_| n.cmd(&["status"]).spawn().unwrap()) {
            let o = c.wait_with_output().unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        }
        assert_eq!(n.json(&["status"])["key"], n.ok(&["id"]).trim());
    }
}

/// What the test before this one meets only by chance: the second node looks for the key before the first one has written it.
#[test]
fn a_node_that_ends_at_once_leaves_no_key_of_its_own() {
    let n = Node::new("ff4");
    n.ok(&["status"]);
    let files = ["key", "ipc.token"].map(|f| Path::new(DIR).join(n.0).join(f));
    for f in &files {
        std::fs::rename(f, f.with_extension("kept")).unwrap();
    }
    let text = n.fails(&["node"], "");
    assert!(text.contains("a node is already running"), "{text}");
    for f in &files {
        assert!(!f.exists(), "{}", f.display());
        std::fs::rename(f.with_extension("kept"), f).unwrap();
    }
    assert_eq!(n.json(&["status"])["key"], n.ok(&["id"]).trim());
}

/// The node can end while `recv` still prints what it got from it.
#[test]
fn recv_does_not_show_a_message_again() {
    let n = Node::new("rp1");
    for _ in 0..5 {
        n.ok(&["send", "desk", &"word ".repeat(4000)]);
    }
    // Nobody takes what it prints yet.
    let printing = n.cmd(&["recv", "--as", "desk"]).spawn().unwrap();
    sleep(Duration::from_secs(2));
    n.kill();
    let o = printing.wait_with_output().unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&o.stdout).unwrap()["messages"].as_array().unwrap().len(), 5);
    assert_eq!(n.json(&["recv", "--as", "desk"])["messages"], json!([]));
}

/// Several machines can share one home folder, as on a cluster. If one of them sleeps, another takes over.
#[test]
fn a_node_ends_when_another_machine_took_over() {
    let n = Node::new("to1");
    let mut node = n.cmd(&["node"]).spawn().unwrap();
    eventually(10, "it runs", || n.cmd(&["status"]).output().unwrap().status.success());
    let lock = Path::new(DIR).join(n.0).join("node.lock");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    std::fs::write(&lock, format!("elsewhere {now} 1\n")).unwrap();
    eventually(10, "it ends", || node.try_wait().unwrap().is_some());
    let text = n.fails(&["status"], "");
    assert!(text.contains("agentcourier runs on elsewhere, which shares this home folder"), "{text}");
    std::fs::remove_file(lock).unwrap();
}

/// A Mac can get another name with every network it joins. What starts after that still finds the node.
#[test]
fn a_machine_can_get_another_name() {
    let n = Node::new("mn1");
    n.ok(&["send", "desk", "one"]);
    let o = n.cmd(&["recv", "--as", "desk"]).env("COMPUTERNAME", "another").output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(serde_json::from_slice::<Value>(&o.stdout).unwrap()["messages"][0]["body"], "one");
}
