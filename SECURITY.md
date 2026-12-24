# Security Policy

This repository contains scrutari-recorder, a flight recorder for AI agents.

The recorder runs on a developer's machine, reads agent events as untrusted
input and writes a hash-chained, signed log. It has no network code. Reports
about records that can be altered without detection, input that makes the hook
crash, block the agent or run a command, and secrets that reach the log
unredacted are all in scope and welcome.

The MCP proxy reads every message between an agent and a tool server as
untrusted input. Also in scope: a tool call that reaches the server through
the proxy with no row written for it, and a message the proxy changes, drops
or reorders.

## What it does not protect against

- Root or an administrator on the machine.
- Whoever controls the machine rewriting the whole local log before it is
  exported. A pack shows that nothing changed after the export.
- Someone removing the hook. `recorder status` shows that the hooks are
  missing. It cannot prevent it.
- Events the agent never sent to the hook.
- Tool calls that do not pass through the MCP proxy. An agent that can run
  commands can start a server itself or reach a service another way.
- A wrong clock on the machine.

## Supported versions

There is no release yet. Once there is, only the latest release receives
security fixes.

## Reporting a vulnerability

Email boubacar@scrutari.ai with the subject prefix `[SECURITY]`.
Include what you found, how to reproduce it, the affected version or commit,
and your assessment of the impact.

You will receive an acknowledgment within 2 business days.

We prefer coordinated disclosure. The default disclosure window is
90 days from your first report. If a fix needs more time, we will tell
you why and agree on a new date with you. Please do not open public
GitHub issues for security reports.

## Safe harbor

We will not pursue legal action against researchers who act in good
faith, avoid privacy violations and service disruption, access only the
minimum data needed to demonstrate an issue, and report it privately as
described above.

## PGP

A PGP key for encrypted reports is available on request; ask for it in
your first email.
