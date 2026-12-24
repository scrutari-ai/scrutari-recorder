# Scrutari Recorder

Records what Claude did in Claude Code and in Cowork tasks, signs the record, and shows it on one page.

The pack it exports uses the same format and the same open-source verifier, scrutari-verify, as the Scrutari gateway.

## Install

In Claude Code, run this in your shell, then start a new session:

```
claude plugin install scrutari-recorder --marketplace scrutari-ai/scrutari-recorder-plugin
```

It needs Claude Code 2.1.292 or later.

## What you can ask for

As Claude works, the plugin writes down each prompt, tool call and tool result. Ask Claude for:

- **the recorder report**: one page with the commands that ran, the files that changed, whether tests, builds and linters ran and how they ended, what deserves a second look, and what was not recorded;
- **the shared report**: the same page for someone else, with no prompt text, command text, file name or output;
- **the recorder pack**: a file that anyone can check offline with `scrutari-verify --pack <file>`;
- **the recorder status**: whether this session is being recorded.

## What is kept, and where

Everything stays in `~/.scrutari-recorder` on the machine that runs the session. [PRIVACY.md](PRIVACY.md) has the full list. The source is at [github.com/scrutari-ai/scrutari-recorder](https://github.com/scrutari-ai/scrutari-recorder).

- The signed log and the pack hold a fingerprint of each prompt, tool input and tool output, not the text. They also hold the time, the session, the user name, the host name, the working folder, tool names and permission modes.
- A separate file keeps the text, with known secret shapes removed, so that the report can show it. That file is never put in a pack.
- Claude's replies are not recorded.

## What it runs

On each hook event the plugin runs one program from its `libexec` folder. The program does not use the network, downloads nothing and never blocks Claude. `libexec/SHA256SUMS` lists the checksum of each build.

## Limits

- A pack shows that the record was not changed after the export. It does not show that the machine that made it left the record alone before that.
- In a Cowork task the signing key is new each time, so the verifier reports "issuer not checked". Treat that pack as a session record.
- A record in a Cowork task that is not exported is lost when the task's machine is removed.
- It records on Linux x86-64 and arm64 and on macOS on Apple Silicon. On any other machine it does nothing.
- On a machine where `recorder install` already put the recorder's hooks in place, the plugin leaves the recording to them.

## Tested

Claude Code on a Mac with Apple Silicon, and Cowork cloud tasks on Linux x86-64. The Linux arm64 build is included and is not tested yet.
