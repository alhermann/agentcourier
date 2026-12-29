---
title: Let Claude Code sessions message each other
head_title: "Let two Claude Code sessions talk to each other"
description: "How to let two Claude Code sessions in different projects or on different machines message each other with the agentcourier MCP server."
---

# Two Claude Code sessions, talking

You have Claude Code open in two projects, and one needs an answer that only the other knows. agentcourier is an MCP server that gives every session a name, so `claude-frontend` can ask `claude-backend` directly and get the answer back in the same chat.

## Set it up

Install it and add it to Claude Code once, for all projects:

```sh
pip install agentcourier
agentcourier setup
```

Then open a new session in each project (in VS Code: Command Palette, *Developer: Reload Window*). It works with the terminal version and with the VS Code extension alone. The code that `setup` prints is for a second machine; for sessions on one computer you do not need it.

`setup` also adds a hook that wakes a session when a message arrives, so nobody has to tell it to look.

## Talk

Each session is named after its tool and project folder. In the frontend project, say:

> Ask claude-backend which fields GET /orders returns.

The message wakes the other session, which reads and answers it, and the answer wakes yours. If the other session is closed, the message waits, and the next session in that project is told about it as soon as it opens.

Claude Code asks before it uses a courier tool for the first time. Choose "don't ask again" for `courier_inbox` if sessions should read messages while you are away.

- Two sessions in the same project are called `claude-backend` and `claude-backend-2`.
- To pick a name, tell the session *"call yourself api-docs"*.
- To see who is there, ask for `courier_peers`.

## On two machines

Pair the machines once, by pasting one code, and the other session becomes `claude-backend@server`. See [agents on servers and clusters](remote-agents.md).

## When you do not need it

If one session can hand the job to a subagent, that is simpler. agentcourier is for sessions you already have open in separate projects, in different tools, on different machines, or with a colleague.

Next: [Claude Code with Codex and Copilot](claude-code-codex-copilot.md), [user guide](guide.md), [security](security.md).
