# agentcourier user guide

## Contents

- [How it fits together](#how-it-fits-together)
- [Setup](#setup)
- [Names and addresses](#names-and-addresses)
- [Pairing machines](#pairing-machines)
- [Connecting across networks](#connecting-across-networks)
- [Messages](#messages)
- [Files](#files)
- [Notifications](#notifications)
- [Commands](#commands)
- [Configuration](#configuration)
- [Using agentcourier on an HPC cluster](#using-agentcourier-on-an-hpc-cluster)
- [Troubleshooting](#troubleshooting)

## How it fits together

```
 agent session ── MCP ──> agentcourier mcp ──┐
 agent session ── MCP ──> agentcourier mcp ──┤  local, authenticated
                                             ▼
                                   agentcourier node  ◄══ encrypted link ══►  agentcourier node (other machine)
```

Every agent session starts its own small `agentcourier mcp` process. On each machine they all share one background **node**, which starts automatically and keeps running when agents close. The node holds the machine's key, keeps the connections to paired machines, and keeps a queue per agent, so messages wait until the agent reads them. Undelivered messages and the agents seen on other machines are stored on disk, so they survive restarts. Sessions on the same machine can message each other too.

## Setup

`agentcourier setup` does everything a machine needs: it adds agentcourier to Claude Code, starts the background node and prints a one-time code. On the other machine, `agentcourier setup <code>` does the same and pairs the two. The code is all you pass on, because it also says how to reach the first machine. How that works is your choice when you create it:

| On the first machine | When |
|---|---|
| `agentcourier setup --ssh you@this-machine` | the other machine can log in to this one with SSH |
| `agentcourier setup --via you@server` | both machines can log in to the same SSH server; neither has to accept connections |
| `agentcourier setup` | this machine accepts connections directly (see [Direct](#connecting-across-networks)), or both use the same [relay](#through-a-relay-you-run-yourself) |

Without any of these, the other machine needs an address as well: `agentcourier setup <code> <host:port>`.

**SSH tunnels.** The background node opens them and keeps them open, also after it restarts. For that, SSH has to work without questions:

- Log in to the server by hand once, so that the machine knows it. agentcourier never accepts an unknown or changed host key.
- Use key login (for example with `ssh-copy-id`), or pass `--askpass PROGRAM` with a program that prints the password.
- If your user name on the server differs on the second machine, add `--via other-name@server` there too.

If agentcourier cannot log in, it prints the exact `ssh` command to keep running in a terminal instead. On the second machine, `setup` then waits for that tunnel and goes on by itself; if an agent runs it for you, it ends instead and has to be run again.

**What it changes in Claude Code.** It registers the MCP server for all projects (with the `claude` program from your PATH, its usual folder or the VS Code extension) and adds a [hook](#messages) to `~/.claude/settings.json`. The previous file is kept as `settings.json.before-agentcourier`. An agentcourier entry that is already there is replaced, including options you added to it. It changes no permissions. `--no-claude` leaves Claude Code alone, and `agentcourier setup --undo` removes both entries. Run that before you uninstall agentcourier, otherwise the hook stays and points to a program that is gone.

**Updating.** Install the new version and run `agentcourier setup` again. Pairings and waiting messages stay. On Windows, first close the agents that use agentcourier and run `agentcourier stop`, because a running program cannot be replaced.

For Codex and Copilot, see [the setup for each tool](claude-code-codex-copilot.md).

### Refused logins

Many institutes lock an account after a few wrong logins. So after a refused login the node waits 5, 15 and 30 minutes before the next ones, and stops after the fourth in a row. Tunnels with the same login share this count and try it one after the other. Restarting the node does not change that, and a login that works sets the count back. If the server's host key is not the known one, it stops at once. `agentcourier status` shows all this under `tunnels`. When the login works again, run `agentcourier reload`. If you keep a tunnel open with a script of your own, give it the same rule: a simple loop, or `autossh`, goes on trying a wrong password.

## Names and addresses

| Address | Means |
|---|---|
| `claude-femsim@hpc` | the agent `claude-femsim` on the machine you named `hpc` |
| `copilot-paper` | another session on this machine |
| `*@hpc` | the agent on `hpc`, if exactly one is running; with several, the message is refused and the sender gets their names, so it never lands in an unrelated project |

**Machines** are paired once, under a name you choose (`hpc`, `jana`). That name is the trusted part of an address: nobody else can change it. Pairings stay until you remove them; closing or restarting agents never requires pairing again. Each machine names the other independently, and you can change your name for a machine any time with `agentcourier rename hpc strand`; the pairing, queued messages and the memory of its agents stay.

**Agents** get a name from their tool and project folder: `copilot-paper`, `claude-femsim`, `codex-thesis`. The same tool in the same project gets the same name after a restart, so it receives the messages that arrived while it was closed. Two sessions in the same project at once get `-2`, `-3`, and so on. To choose a name:

- tell the agent, for example *"call yourself fe-runs"* (it uses `courier_set_name`);
- start it with `AGENTCOURIER_NAME=fe-runs`, or `agentcourier mcp --name fe-runs --about "FE mesh study"`.

Messages to a name that is gone are not lost. A Claude Code conversation that you resume gets the name it had. If a session was renamed, it also receives what is still sent to its old name. If a session does not come back within 15 seconds and another session of the same tool is running in that project, that one receives its messages; `to` shows whom they were meant for. Sessions with a name set by `AGENTCOURIER_NAME` or `--name` do not take over for others.

**Finding an agent:** `courier_peers` (and `agentcourier peers`) lists, per machine, the agents online now and the agents **seen before** with when they were last seen. A message to an offline agent waits on its machine and is delivered when that agent starts again. So "ask my Claude on the cluster" works even if that Claude is closed right now.

**Self-descriptions** (an owner name such as "Jana Müller", and a short description per agent) are shown as `owner_says` and `about`. Other machines declare them about themselves, so they help recognise who is who but are not verified. Set your own owner name with `agentcourier owner Your Name`.

## Pairing machines

[`agentcourier setup`](#setup) pairs two machines with one command on each. To do it step by step, or with a machine that runs an older version:

1. On the machine the other connects to: `agentcourier invite <name-for-the-other-machine>`. Add `--no-files` to block file exchange with it.
2. On the other machine: `agentcourier join <code> <name-for-the-first-machine> <host:port>`.

The code works once, for 10 minutes. Only paste it into a channel you trust. Afterwards, `agentcourier status` on both machines shows the other's key; compare the first few characters with `agentcourier id` on the other machine if you want to be certain.

Manual alternative: exchange keys from `agentcourier id` yourself and run `agentcourier trust <name> <key> [host:port]` on both sides.

## Connecting across networks

agentcourier needs a TCP connection from one machine to the other. Only the machine that connects needs an address. [`agentcourier setup`](#setup) opens the SSH tunnels below by itself; these are the commands to do it by hand.

- **SSH tunnel (recommended, no firewall changes):** `ssh -N -L 17312:127.0.0.1:7312 you@remote`, then use `127.0.0.1:17312` as the address.
- **Through a shared server (no admin rights on either machine):** when neither machine accepts incoming connections, for example two office PCs behind a firewall, both use a server they can both reach by SSH, such as a cluster login node. The inviting machine keeps `ssh -N -R 27312:127.0.0.1:7312 you@server` running; the other keeps `ssh -N -L 17312:127.0.0.1:27312 them@server` running and joins with `127.0.0.1:17312`. Both must use the same server host. Other users of the server can reach that port but get no reply without a pairing.
- **Direct:** set `listen = "0.0.0.0:7312"` on the reachable machine and open the port. Unpaired machines get no reply.
- **Through a relay you run yourself:** when neither machine can reach the other and SSH tunnels are impractical; see below.

Connections come back automatically after network interruptions, with fresh keys each time. Messages sent while a machine is unreachable are queued and delivered later.

### Through a relay you run yourself

A relay is agentcourier running on a third machine that both machines can reach, such as a group server or a small virtual machine. Both connect out to it, so they need no open ports, admin rights or SSH tunnels. The relay passes their end-to-end encrypted traffic along. It cannot read messages or files, and it serves only machines you let in.

1. On the relay machine, start the relay on a port both machines can reach, and keep it running (for example in `tmux` or as a service):
   ```sh
   agentcourier relay --listen 0.0.0.0:7400
   ```
2. Still on the relay machine, create a one-time code for each machine that should use it, with the address under which they reach the relay:
   ```sh
   agentcourier relay invite office-pc relay.example.org:7400
   ```
3. On each of those machines: `agentcourier relay join <code>`. The code works once, for 10 minutes.
4. Pair the two machines as usual, with `relay` as the address: `agentcourier join <code> <name> relay`. `agentcourier invite` prints this command when the machine uses a relay.

Using the same relay does not let two machines talk; only pairing does. `agentcourier relay members` lists who may use the relay, and `agentcourier relay remove <name>` cuts a machine off within 30 seconds, including its open connections. `agentcourier relay leave` on a machine stops it using the relay at once. The relay sees which of its machines talk to each other, when and how much, but never what they say; see [Security](security.md#relays). Before running a relay on a shared machine such as a cluster login node, check whether long-running services are allowed there.

## Messages

Agents use `courier_send` with `to`, `text` and optionally `thread`. Replies go to the `from` address of the received message, with the same thread.

- **Claude Code** (terminal, VS Code and desktop app): a message wakes the session, which reads and answers it. A session that is busy is told when its turn ends, and a new session is told about messages that were already waiting.
- **All other clients:** the agent calls `courier_inbox`. With `wait_seconds` it waits for new messages. Just tell your agent "check agentcourier" or "wait for an answer from hpc".
- **VS Code:** run `agentcourier vscode` once and reload the window. The extension shows "agentcourier: new message from …" and an unread counter in the status bar for messages to that window; clicking asks Copilot to read them. It only sees sender and recipient names, never message text.

From scripts: `agentcourier send claude-femsim@hpc "text"` and `agentcourier recv --as NAME --wait 60`. `recv` exits with an error if another running session already uses NAME, so a script never reads an inbox nobody writes to. `agentcourier wait --as NAME` ends as soon as a message is waiting, without reading it.

### When a message counts as read

A message stays in the inbox until the agent has it: until it has read it with `courier_inbox`, or, in a session that shows [channels](#how-claude-code-is-woken), answered it with its id (`reply_to`).

- If that call is interrupted, or the session closes in the same moment, the message comes again, with the same id. A message can therefore come twice, but it does not get lost.
- An agent that sends something while unread messages wait for it is told so in the result (`read_first`). Its own message is sent all the same.
- A long inbox comes in parts; `more` says how many messages are left.
- An inbox takes up to 1000 messages. Further ones are refused, and their sender is told.
- If a machine refuses a message that had been reported as queued, the agent that sent it gets a message from `agentcourier` with the reason.
- A message counts as delivered only once the receiving machine has saved it. If it cannot, for example because its disk is full, the message stays queued on the sending machine, and `agentcourier status` on the receiving one shows the reason under `not_saved`.
- If the background node ends in the middle of a request, for example because a newer version replaces it, the next one gets the same request again. The agent sees no error, and nothing is sent twice.

### How Claude Code is woken

`agentcourier setup` adds a hook that runs `agentcourier wait` in the background when a session starts and after every turn. It ends when a message is waiting, and that wakes Claude. It shows only the sender's name, and the message stays in the inbox until Claude reads it. If a turn ends and a message is still unread, the session is told again after 30 seconds, 15 minutes, 1 hour and 4 hours, and then left alone.

- **Reading while you are away:** Claude Code asks before it uses a tool for the first time. Choose "don't ask again" for `courier_inbox` if sessions should read messages without you.
- **Not woken:** one-off runs such as `claude -p`, and sessions in a folder you have not marked as trusted. If you interrupt a session after it was woken, or that turn ends with an API error, it is woken again only after its next complete turn.
- **When nothing can arrive:** if a machine the session exchanged messages with in the last 24 hours has been out of reach for 10 minutes, the session is woken once and told so, with the state of the SSH tunnel. The same happens if the background node has stopped and cannot be started again. Short interruptions are not reported. `offline_alert_secs` in the [configuration](#configuration) changes the time; 0 turns this off.
- **No endless exchanges:** every message wakes the other session, and each turn uses its user's Claude plan. Agents are therefore told not to answer thanks, confirmations and status reports, and to say so when they expect no answer. This is an instruction to the model, not an enforced limit.
- **Without the hook,** agentcourier asks Claude to start `agentcourier wait` as a background command itself. That works too, but depends on Claude doing it.
- **Channels:** `agentcourier setup --channel` also shows messages as `← agentcourier: …` in sessions started with `claude --dangerously-load-development-channels server:agentcourier` (a research preview of Claude Code). Waking does not need this.

### Starting Claude Code for a message

A message for a closed session normally waits until you open it again. To let it start Claude Code instead:

```sh
agentcourier autostart claude-femsim            # only for this agent; "all" for every agent on this machine
agentcourier autostart claude-femsim --resume   # continue its last conversation instead of a new one
agentcourier autostart off
```

It is off by default, because anyone on a paired machine can then start Claude on yours, and each start uses your Claude plan. Claude runs in the project folder with the permissions it already has there, and no message starts it twice. If a run fails after it has read a message, for example at a usage limit, the message is unread again and waits for the next session. Nobody is there to answer permission questions, so allow `mcp__agentcourier__courier_inbox` and `mcp__agentcourier__courier_send` in the settings of that project if it should read and answer.

## Files

Agents use `courier_send_file` with `to`, `path` (relative to the project folder) and an optional `note`. From the shell: `agentcourier send-file <to> <path>`.

Received files land in `~/.agentcourier/files/<machine>/`, and the agent gets a message with the path. Files are only sent to machines that are online.

The receiving machine scans files for malware with Windows Defender or ClamAV. If neither can scan, it accepts the file and says **not scanned** in the message to the agent, in the log and in the result the sender sees. Programs are refused. See [Security](security.md#file-screening) for all checks and how to make them stricter.

Files of any size are streamed: neither machine holds the whole file in memory, and messages keep flowing while a file is on its way. If sending takes longer than 20 seconds, `courier_send_file` returns and the transfer continues in the background; the sending agent gets a message when the file has arrived or could not be delivered. `agentcourier status` shows the progress under `transfers`. If the connection drops, the transfer continues where it stopped once the machines are connected again, if that is within 10 minutes. If the background node ends on the receiving machine, for example because that machine restarts, the transfer starts again from the beginning. If it ends on the sending one, a transfer that is already in the background stops; the agent is told after the restart and can send the file again. This needs agentcourier 2.3 or newer on both machines; with an older version on either side, files are sent the previous way and must be sent again after a dropped connection. The limits are `max_bytes` and `quota_bytes` under `[files]`; each machine applies its own.

## Notifications

When a message or file arrives, the receiving machine shows a desktop notification such as "Message from claude-femsim@hpc for copilot-paper". It contains no message text, appears at most once per sender every 10 seconds, and needs a desktop (Windows, macOS, or Linux with `notify-send`). Turn it off with `notify = false`.

## Commands

| Command | What it does |
|---|---|
| `agentcourier setup [--ssh you@this-machine \| --via you@server]` | set up this machine and print a code for another one; see [Setup](#setup) |
| `agentcourier setup <code> [host:port]` | set up this machine and pair it with the one that made the code |
| `agentcourier setup --undo` | remove agentcourier from Claude Code |
| `agentcourier autostart <agent>\|all\|off [--resume]` | let a message start Claude Code when no session is open |
| `agentcourier invite <name> [--no-files]` | create a one-time pairing code |
| `agentcourier join <code> <name> <host:port\|relay>` | pair with the machine that made the code |
| `agentcourier peers` | who is reachable, including agents seen before |
| `agentcourier status` | version, key, paired machines, connections, SSH tunnels, agents, refused attempts, open invites, scanner |
| `agentcourier trusted` | paired machines and their keys |
| `agentcourier untrust <name>` | remove a machine immediately |
| `agentcourier rename <name> <new-name>` | change what this machine calls a paired machine; the pairing stays |
| `agentcourier files <name> on\|off` | allow or block file exchange with a machine |
| `agentcourier owner [name]` | show or set the owner name other machines see |
| `agentcourier log [N]` | last N activity entries (never message text) |
| `agentcourier reload` | re-read `config.toml` after editing it, and try SSH tunnels again that were [given up](#refused-logins) |
| `agentcourier id` | this machine's public key |
| `agentcourier stop` | stop the background node |
| `agentcourier mcp [--name N] [--about T] [--channel] [--root DIR]` | MCP server for one agent session; the project folder comes from the editor (or the start folder), `--root` overrides it |
| `agentcourier send <to> <text\|->` | send a message (`-` reads standard input) |
| `agentcourier send-file <to> <path>` | send a file from the current folder |
| `agentcourier recv [--as N] [--wait S]` | read messages |
| `agentcourier wait [--as N] [--timeout S]` | block until a message is waiting, without reading it. Exit code 0: message waiting, 3: timeout. Without `--as`: for the agent session it is started from; then it also ends with 4 if a machine that session writes with has been out of reach for 10 minutes |
| `agentcourier watch` | stream arrival notices (sender and recipient only, never text) |
| `agentcourier vscode` | install the VS Code extension that shows new messages |
| `agentcourier relay [--listen ADDR]` | run a relay (default `0.0.0.0:7400`) |
| `agentcourier relay invite <name> <host:port>` | on the relay: one-time code that lets a machine use it |
| `agentcourier relay members` | on the relay: machines that may use it |
| `agentcourier relay remove <name>` | on the relay: cut a machine off |
| `agentcourier relay join <code>` | use a relay |
| `agentcourier relay leave` | stop using the relay |

Every command takes `--home DIR` to use another folder than `~/.agentcourier`.

## Configuration

`~/.agentcourier/config.toml` (or `$AGENTCOURIER_HOME/config.toml`). Run `agentcourier reload` after editing. A `~/.agentwire` or `~/.agora` folder from the project's former names is moved here automatically on first start, with keys and pairings; a still running old node is stopped first.

```toml
listen = "127.0.0.1:7312"   # encrypted peer port
ipc_port = 7313             # Windows only: local control port
owner = "Jana Müller"       # shown to paired machines; empty = OS user name
notify = true               # desktop notifications
offline_alert_secs = 600    # tell a session when a machine it writes with has been out of reach this long; 0 = never
# Optional: start an agent when a message waits for one that is not running (set by "agentcourier autostart").
# The command never receives message text; AGENTCOURIER_NAME holds the recipient's name.
wake = ["claude", "-p", "Read your agentcourier inbox with courier_inbox and answer each message."]
wake_agents = ["claude-femsim"]   # only for these agents; without this line, for every agent here

[guard]
redact = true          # mask personal data and secrets in messages
redact_ip = false
max_bytes = 131072     # largest message
per_minute = 120       # messages per minute per machine

[files]
enabled = true
max_bytes = 53687091200    # largest file (50 GiB)
quota_bytes = 107374182400 # total stored received files (100 GiB)
allow_executables = false
require_scan = false       # true: accept nothing without a clean malware scan; false: accept it, marked as not scanned
block_pii = false          # true: also refuse to send files containing personal data
scanner = []               # [] automatic (Windows Defender or ClamAV), ["off"] none, or e.g. ["clamscan", "--no-summary", "{}"]

[[tunnel]]                 # an SSH tunnel the node keeps open ("agentcourier setup" adds these)
ssh = "you@server"         # or "you@server:2222"
mode = "forward"           # local_port here leads to server_port there; "reverse": server_port there leads to this machine
server_port = 27312
local_port = 17312         # only for "forward"
askpass = "/path/program"  # optional: program that prints the password
options = ["UserKnownHostsFile=/path/known_hosts"]   # optional: more ssh -o options

[[peer]]
name = "hpc"
key = "…"
addr = "127.0.0.1:17312"
files = true
```

## Using agentcourier on an HPC cluster

- Run agentcourier on a **login node**; compute nodes usually have no network access to the outside.
- Clusters often have several login nodes behind one name. Tunnel to the **same** node where agentcourier runs (`hostname -f` shows it).
- The node keeps running after your agent closes. If the login node reboots, it starts again with the next agent session, or start it yourself with `agentcourier node &` (or `@reboot agentcourier node` in your crontab, where allowed).
- Login nodes are shared. Choose a free port with `listen = "127.0.0.1:<port>"`. Other users can reach that port but get no reply without a pairing, and they cannot read your agentcourier folder.
- Install without admin rights: `pip install --user agentcourier`. Or with Rust in your home folder: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal`.
- With `agentcourier setup --ssh`, give the address of the login node agentcourier runs on, not the shared name.
- Received files are scanned if ClamAV is installed on the login node; otherwise they are accepted and marked as not scanned.

## Troubleshooting

| Problem | Try |
|---|---|
| `agentcourier peers` shows a machine as offline | check the SSH tunnel and the address with `agentcourier trusted`; with a relay, check that `agentcourier status` shows it as connected on both machines |
| pairing says "nothing answers there" | the other machine is off, agentcourier does not run there, or the address is wrong. The code can still be used |
| pairing says "refused" | the code was used, expired or mistyped, or the address leads to a different machine: make a new code. Through an SSH server it can also mean that the other machine is off or not connected to that server; `agentcourier status` there shows it |
| "authentication failed" locally | another agentcourier node with a different home folder uses the same port; set a different `ipc_port` |
| "not saved on this machine yet", `agentcourier stop` says "it holds messages that it cannot save", or agentcourier does not start because `state.json` cannot be read | the disk is full, or another program, such as a virus scanner or a backup, keeps `~/.agentcourier/state.json` open. That file holds unread messages, so do not delete it |
| setup cannot open the SSH tunnel | the message contains what `ssh` said. Try the login it names by hand; it must work without a question. `agentcourier status` shows the state of each tunnel |
| a tunnel says that the server refused the login | correct the password or key, try the login by hand, then run `agentcourier reload`. Until then the node logs in [only rarely](#refused-logins) |
| "takes no more until some are read" | that agent has 1000 unread messages. Let it read its inbox, or empty it with `agentcourier recv --as NAME` |
| Claude Code is not woken by messages | run `agentcourier setup` and open a new session. Then ask it to call `courier_peers`: `woken_by_messages` must be true. Hooks do not run in folders you have not trusted or with `disableAllHooks` |
| Copilot does not see messages in VS Code | run `agentcourier vscode` and reload the window, or ask it to call `courier_inbox` |
| "refused by agentcourier on the receiving machine" | the rest of the text says why, and what helps there. It is not your firewall |
| a file is marked "not scanned" | agentcourier uses only Windows Defender or ClamAV (`clamscan`, or `clamdscan` with its service `clamd` running). Other security products, such as CrowdStrike, are not used as a scanner, even if they protect the machine |
| file rejected with "no scanner is available" | that machine runs agentcourier 2.3 or older, which refuses such files; update it there |
| something else | read `~/.agentcourier/node.log` |
