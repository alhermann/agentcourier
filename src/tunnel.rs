//! SSH tunnels the node keeps open, so that nobody has to leave a terminal running.
//! The system's own `ssh` does the work: its keys, agent and known hosts apply. A login is never answered here, and
//! an unknown or changed host key always ends the attempt.
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};

/// Seconds before the next login after the first, second and third refused one. After the fourth in a row, nothing logs in
/// until the user says that it works again (agentcourier reload): central accounts are locked after a few wrong logins.
const PAUSES: [u64; 3] = [300, 900, 1800];

/// Logins a server refused in a row. Kept across restarts, and shared by all tunnels with the same login.
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Refused {
    pub times: u32,
    /// When the last one was tried.
    pub at: u64,
    pub why: String,
}

impl Refused {
    /// Seconds until the next login may be tried; None: not before the user says so.
    pub fn wait(&self, now: u64) -> Option<u64> {
        let pause = *PAUSES.get(self.times.saturating_sub(1) as usize)?;
        // The clock may have been set back since.
        Some((self.at + pause).saturating_sub(now).min(pause))
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The server offers our peer port to the other machine (ssh -R).
    Reverse,
    /// A local port leads to a port on the server (ssh -L).
    Forward,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Tunnel {
    /// user@host or user@host:port
    pub ssh: String,
    pub mode: Mode,
    pub server_port: u16,
    /// Where this machine listens (forward only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
    /// Program that prints the password, for servers without key login (used as SSH_ASKPASS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub askpass: Option<String>,
    /// Extra ssh -o options, e.g. "UserKnownHostsFile=/path".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
}

/// Splits user@host[:port] and refuses everything ssh could read as an option. Pairing codes carry such an address,
/// and a code is written by the other side.
pub fn parse_ssh(dest: &str) -> Result<(String, Option<u16>)> {
    let ok = |s: &str| !s.is_empty() && s.len() <= 255 && !s.starts_with(['-', '.']) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    let (user, rest) = match dest.split_once('@') {
        Some((u, r)) => (Some(u), r),
        None => (None, dest),
    };
    let (host, port) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p.parse::<u16>().ok().filter(|p| *p > 0))),
        None => (rest, None),
    };
    if !ok(host) || !user.is_none_or(ok) || port == Some(None) {
        bail!("{dest:?} is not an SSH address like you@server or you@server:22");
    }
    Ok((user.map_or(host.to_string(), |u| format!("{u}@{host}")), port.flatten()))
}

/// Where a tunnel to our peer port must lead: a wildcard listener is reached through the loopback address.
fn target(listen: &str) -> String {
    match listen.rsplit_once(':') {
        Some(("0.0.0.0" | "[::]" | "::", p)) => format!("127.0.0.1:{p}"),
        _ => listen.to_string(),
    }
}

impl Tunnel {
    pub fn id(&self) -> String {
        match self.mode {
            Mode::Reverse => format!("reverse {}:{}", self.ssh, self.server_port),
            Mode::Forward => format!("forward {}:{} {}", self.ssh, self.server_port, self.local_port.unwrap_or(0)),
        }
    }

    pub fn check(&self) -> Result<()> {
        parse_ssh(&self.ssh)?;
        if self.server_port == 0 || (self.mode == Mode::Forward && self.local_port.is_none_or(|p| p == 0)) {
            bail!("a tunnel needs its ports");
        }
        Ok(())
    }

    fn forwarding(&self, listen: &str) -> [String; 2] {
        match self.mode {
            Mode::Reverse => ["-R".into(), format!("127.0.0.1:{}:{}", self.server_port, target(listen))],
            Mode::Forward => ["-L".into(), format!("127.0.0.1:{}:127.0.0.1:{}", self.local_port.unwrap_or(0), self.server_port)],
        }
    }

    /// The same tunnel as a command for a terminal, where ssh can ask for a password.
    pub fn by_hand(&self, listen: &str) -> String {
        format!("ssh -N {} {}", self.forwarding(listen).join(" "), self.destination())
    }

    /// The server and the user's own options for a command line: "-o K=V -p 2222 me@server".
    pub fn destination(&self) -> String {
        let quoted = |o: &String| if o.contains(' ') { format!("\"{o}\"") } else { o.clone() };
        let mut w: Vec<String> = self.options.iter().map(|o| format!("-o {}", quoted(o))).collect();
        match parse_ssh(&self.ssh) {
            Ok((d, p)) => w.extend(p.map(|p| format!("-p {p}")).into_iter().chain([d])),
            Err(_) => w.push(self.ssh.clone()),
        }
        w.join(" ")
    }

    /// `dialog`: hand over the password in the server's own dialog (keyboard-interactive) instead of the plain way.
    fn args(&self, listen: &str, dialog: bool) -> Result<Vec<String>> {
        let (dest, port) = parse_ssh(&self.ssh)?;
        // -v reports when the forwarding works; ssh is silent about it otherwise.
        let mut a: Vec<String> = ["-v", "-N", "-T"].map(String::from).to_vec();
        a.extend(self.forwarding(listen));
        // The first value ssh sees for an option wins, so these cannot be weakened by `options`.
        let fixed = ["StrictHostKeyChecking=yes", "ExitOnForwardFailure=yes", "NumberOfPasswordPrompts=1", "ServerAliveInterval=30", "ServerAliveCountMax=3", "ConnectTimeout=20"];
        // One way at a time: with both, ssh presents a wrong password twice, and the server counts two failed logins.
        let auth: &[&str] = match (&self.askpass, dialog) {
            (None, _) => &["BatchMode=yes"],
            (Some(_), false) => &["BatchMode=no", "PasswordAuthentication=yes", "KbdInteractiveAuthentication=no"],
            (Some(_), true) => &["BatchMode=no", "PasswordAuthentication=no", "KbdInteractiveAuthentication=yes"],
        };
        for o in fixed.iter().chain(auth).copied().chain(self.options.iter().map(String::as_str)) {
            a.extend(["-o".into(), o.into()]);
        }
        if let Some(p) = port {
            a.extend(["-p".into(), p.to_string()]);
        }
        a.push(dest);
        Ok(a)
    }
}

/// How far the login got.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Login {
    /// The server was not reached, or its key is not the known one.
    NotTried,
    Refused,
    Accepted,
}

/// How a tunnel ended.
pub struct Ended {
    pub was_up: bool,
    pub login: Login,
    pub why: String,
}

impl Ended {
    /// Trying again would not help: the server is not known, or not the one it was.
    pub fn is_final(&self) -> bool {
        self.why.contains("Host key verification failed") || self.why.contains("IDENTIFICATION HAS CHANGED")
    }

    /// The server takes passwords only in its own dialog, so it has not been given one yet.
    fn wants_dialog(&self) -> bool {
        let ways = self.why.split_once("Permission denied (").and_then(|(_, r)| r.split_once(')')).map_or("", |(w, _)| w);
        ways.split(',').any(|w| w == "keyboard-interactive") && !ways.split(',').any(|w| w == "password")
    }
}

/// Runs ssh until it ends or the caller drops this future, which also ends ssh. Calls `news` with false when the login is
/// accepted, and with true when the tunnel is open.
pub async fn run(t: &Tunnel, listen: &str, news: impl Fn(bool)) -> Ended {
    let e = attempt(t, listen, false, &news).await;
    if t.askpass.is_some() && e.wants_dialog() { attempt(t, listen, true, &news).await } else { e }
}

async fn attempt(t: &Tunnel, listen: &str, dialog: bool, news: &impl Fn(bool)) -> Ended {
    let fail = |why: String| Ended { was_up: false, login: Login::NotTried, why };
    let args = match t.args(listen, dialog) {
        Ok(a) => a,
        Err(e) => return fail(e.to_string()),
    };
    let ssh = std::env::var_os("AGENTCOURIER_SSH").unwrap_or_else(|| "ssh".into());
    let mut c = tokio::process::Command::new(&ssh);
    c.args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).kill_on_drop(true);
    if let Some(p) = &t.askpass {
        c.env("SSH_ASKPASS", p).env("SSH_ASKPASS_REQUIRE", "force");
        if std::env::var_os("DISPLAY").is_none() {
            c.env("DISPLAY", ":0");
        }
    }
    #[cfg(windows)]
    c.creation_flags(0x0800_0000);
    let mut child = match c.spawn() {
        Ok(c) => c,
        Err(e) => return fail(format!("could not start ssh: {e}")),
    };
    let mut lines = BufReader::new(child.stderr.take().expect("stderr is piped")).split(b'\n');
    let (mut was_up, mut login, mut last) = (false, Login::NotTried, Vec::<String>::new());
    let ready = match t.mode {
        Mode::Reverse => "remote forward success",
        Mode::Forward => "Entering interactive session",
    };
    while let Ok(Some(l)) = lines.next_segment().await {
        let l = String::from_utf8_lossy(&l).trim().to_string();
        // Refused until it is accepted: however ssh ends after this, the server has seen a login that did not work.
        if l.contains("Next authentication method: password") || l.contains("Next authentication method: keyboard-interactive") || l.contains("Permission denied (") || l.contains("Too many authentication failures") {
            login = Login::Refused;
        }
        let open = l.contains(ready) && !was_up;
        if open || l.contains("Authentication succeeded") || l.starts_with("Authenticated to ") {
            login = Login::Accepted;
            was_up |= open;
            news(open);
        }
        if !l.is_empty() && !l.starts_with("debug") && !l.starts_with("OpenSSH_") {
            last.push(l.chars().filter(|c| !c.is_control()).take(200).collect());
            if last.len() > 6 {
                last.remove(0);
            }
        }
    }
    let code = child.wait().await.ok().and_then(|s| s.code());
    let why = if last.is_empty() { format!("ssh ended (code {})", code.unwrap_or(-1)) } else { last.join(" / ") };
    Ended { was_up, login, why }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(mode: Mode) -> Tunnel {
        Tunnel { ssh: "me@server:2222".into(), mode, server_port: 27312, local_port: Some(17312), askpass: None, options: vec!["StrictHostKeyChecking=no".into()] }
    }

    #[test]
    fn ssh_addresses_cannot_carry_options() {
        assert_eq!(parse_ssh("me@login.example.org").unwrap(), ("me@login.example.org".into(), None));
        assert_eq!(parse_ssh("server:2222").unwrap(), ("server".into(), Some(2222)));
        for bad in ["", "-oProxyCommand=calc", "me@-oProxyCommand=x", "-l@host", "me@host -R 1:2:3", "me@host;id", "me@host:0", "me@host:x", "a@b@c", "me@", "@h", "me@h\n"] {
            assert!(parse_ssh(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn builds_the_right_forwarding() {
        let a = t(Mode::Reverse).args("0.0.0.0:7312", false).unwrap();
        assert!(a.windows(2).any(|w| w == ["-R", "127.0.0.1:27312:127.0.0.1:7312"]), "{a:?}");
        assert!(a.windows(2).any(|w| w == ["-p", "2222"]) && a.last().unwrap() == "me@server");
        let f = t(Mode::Forward);
        assert!(f.args("x", false).unwrap().windows(2).any(|w| w == ["-L", "127.0.0.1:17312:127.0.0.1:27312"]));
        let f = Tunnel { options: vec!["UserKnownHostsFile=C:/my hosts".into(), "Compression=yes".into()], ..f };
        assert_eq!(f.by_hand("x"), "ssh -N -L 127.0.0.1:17312:127.0.0.1:27312 -o \"UserKnownHostsFile=C:/my hosts\" -o Compression=yes -p 2222 me@server");
        assert_eq!(Tunnel { ssh: "server".into(), options: vec![], ..f }.destination(), "server");
    }

    /// ssh uses the first value it is given for an option.
    #[test]
    fn host_key_checking_cannot_be_turned_off() {
        let a = t(Mode::Forward).args("x", false).unwrap();
        let first = a.iter().find(|x| x.starts_with("StrictHostKeyChecking")).unwrap();
        assert_eq!(first, "StrictHostKeyChecking=yes");
        assert!(a.contains(&"BatchMode=yes".to_string()));
    }

    #[test]
    fn a_changed_host_key_is_final() {
        let e = |why: &str| Ended { was_up: false, login: Login::NotTried, why: why.into() };
        assert!(e("Host key verification failed.").is_final());
        assert!(e("@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @").is_final());
        assert!(!e("ssh: connect to host server port 22: Connection refused").is_final());
        assert!(!e("me@server: Permission denied (password).").is_final());
    }

    /// 5, 15 and 30 minutes, then not at all: at most four wrong logins in 50 minutes, however often the node restarts.
    #[test]
    fn refused_logins_get_rarer_and_stop() {
        let r = |times| Refused { times, at: 10_000, why: String::new() };
        assert_eq!([1, 2, 3, 4, 9].map(|n| r(n).wait(10_000)), [Some(300), Some(900), Some(1800), None, None]);
        assert_eq!((r(1).wait(10_299), r(1).wait(10_300), r(1).wait(99_999)), (Some(1), Some(0), Some(0)));
        assert_eq!(r(1).wait(0), Some(300), "never longer than the pause itself");
    }

    /// A password goes out one way per login; the other way only if the server does not know the first.
    #[test]
    fn a_wrong_password_is_presented_once() {
        let e = |why: &str| Ended { was_up: false, login: Login::Refused, why: why.into() };
        assert!(e("me@server: Permission denied (publickey,keyboard-interactive).").wants_dialog());
        assert!(!e("me@server: Permission denied (publickey,password,keyboard-interactive).").wants_dialog());
        assert!(!e("me@server: Permission denied (publickey).").wants_dialog());
        let x = Tunnel { askpass: Some("askpass".into()), ..t(Mode::Forward) };
        let has = |dialog, o: &str| x.args("x", dialog).unwrap().contains(&o.to_string());
        assert!(has(false, "PasswordAuthentication=yes") && has(false, "KbdInteractiveAuthentication=no"));
        assert!(has(true, "PasswordAuthentication=no") && has(true, "KbdInteractiveAuthentication=yes"));
    }
}
