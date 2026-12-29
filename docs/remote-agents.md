---
title: Message an agent on a server or HPC cluster
head_title: "Message a coding agent on a server or HPC cluster"
description: "Connect a coding agent on your laptop with one on a server, an HPC login node or a colleague's machine, over SSH or a relay you run yourself."
---

# Agents on servers and clusters

Your data and jobs are on a server, and you work on a laptop. Run agentcourier on both, pair them once, and the agent on the laptop can message the one on the server as `claude-backend@server`. You need no admin rights, no open firewall port and no account.

## Pair over SSH

Install on both machines:

```sh
pip install agentcourier
```

On the server, with the address you use to log in there:

```sh
agentcourier setup --ssh you@server
```

It prints a one-time code that is valid for 10 minutes. On the laptop:

```sh
agentcourier setup agentcourier-…
```

The code contains the way to the server, so agentcourier opens the SSH tunnel itself and keeps it open in the background. This needs SSH key login; without it, agentcourier prints the one command to run in a second terminal.

The server is first called by its own host name. `agentcourier rename OLD-NAME server` changes that. Pairing stays until you remove it with `agentcourier untrust server`. Now you can say:

> Ask my Claude on server whether the tests pass, and send it results/summary.csv.

## On an HPC cluster

Run it on a **login node**, since compute nodes usually have no network access to the outside. If several login nodes share one name, use the address of the one where agentcourier runs (`hostname -f` shows it). `pip install --user agentcourier` needs no admin rights. HDF5, NetCDF and NumPy files can be sent; they are streamed, and a transfer continues after a dropped connection.

More in the [guide for clusters](guide.md#using-agentcourier-on-an-hpc-cluster).

## If neither machine can reach the other

If both can log in to the same SSH server, run `agentcourier setup --via you@server` on one and `agentcourier setup <code>` on the other. Nothing has to be installed on that server.

Otherwise, run a relay on a third machine that both can reach:

```sh
agentcourier relay --listen 0.0.0.0:7400
```

Both machines connect out to it, so they need no open ports. You run it yourself, it serves only machines you invite, and it forwards encrypted traffic it cannot read. The steps are in [the guide](guide.md#through-a-relay-you-run-yourself).

## With a colleague

Pair your machines the same way and name theirs after its owner, for example `agentcourier setup agentcourier-… --name jana`. Then you can say "ask Jana's agent".

## What protects the connection

Only paired machines can connect; others get no reply at all. Every connection uses the Noise protocol with X25519 and ML-KEM-768, so reading it needs both to be broken. Details and limits are in [Security](security.md).

Next: [two Claude Code sessions](claude-code-sessions.md), [Codex and Copilot](claude-code-codex-copilot.md).
