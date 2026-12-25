# scrutari-recorder

A flight recorder for AI agents. It records what an agent did in a session (prompts, tool calls and their results) in a hash-chained, signed log.

The log exports as a Scrutari evidence pack, which anyone can check offline with [scrutari-verify](https://github.com/scrutari-ai/scrutari-verify).

Status: records Claude Code sessions through hooks, and the tool calls any agent makes to a local MCP tool server through a proxy. It shows what a session did on one page and exports the record as a pack that scrutari-verify checks. `verify` is not built yet.

## Commands

- `recorder install` creates the recorder home and a signing key, copies the program to `~/.local/bin`, and adds the hook to the Claude Code user settings. Everything else in the settings file is kept. `--print-settings` prints the hooks block for managed settings and changes nothing.
- `recorder uninstall` removes the hook from the Claude Code settings. The key and the log are kept.
- `recorder hook --agent claude-code` reads one agent event from stdin and appends it to the log. Claude Code runs it. It always exits 0 and prints nothing.
- `recorder mcp --agent <name> --server <label> -- <command>` runs an MCP tool server behind the recorder and records every tool call and its result. See "MCP proxy" below.
- `recorder prompt --agent <name>` records the prompt an agent was given, read from standard input. It is for agents recorded through the proxy, which sees tool calls and not the prompt. See "MCP proxy" below.
- `recorder status` shows the key, the log, missed events, and which hooks are in place.
- `recorder export --out <file>` signs any rows not signed yet and writes the whole log as one evidence pack. It never overwrites a file.
- `recorder verify` will check a pack with the scrutari-verify library.
- `recorder report` shows on one page what the latest session did: commands, files, whether tests, builds and linters ran, what deserves a second look, and what was not recorded. `--share` prints the form for someone else, which holds no prompt text, command text, file name or output. `--list` shows the sessions and `--session <id>` picks one.
- `recorder steps` prints what a session did, step by step, as JSON lines: each prompt, tool call and tool result, in the order they were recorded, with the text kept beside the log. `--session <id>` picks a session and `--run <id>` prints every session of one run as one list. With neither, it prints the latest session, or its whole run. A text is printed only when its fingerprint is the one in the signed row. The output holds recorded text, so treat it like the log itself.

## Try it

The plugin needs no build: see "Claude plugin" below. To build the recorder from source:

```
cargo build --release -p recorder-cli --locked
target/release/recorder install
```

`install` copies the program to `~/.local/bin/recorder`. If that folder is not on your `PATH`, it prints the line that adds it.

Start a new Claude Code session, give it a prompt that uses a tool, and exit. Then:

```
recorder status
recorder report
```

To hand the record to someone else:

```
recorder report --share
recorder export --out session.jsonl
scrutari-verify --pack session.jsonl
```

The log is in `~/.scrutari-recorder/log`. A signed entry holds a fingerprint of each prompt, tool input and tool output, never the text, so a pack holds none either. The text, with known secret shapes removed, is kept in a separate file beside the log for the owner to read. `config.toml` in the recorder home can turn that file off.

## Agents

Claude Code and Cowork tasks are recorded through hooks. Each agent is read through its own adapter in `recorder-adapters`, so another agent that runs a hook on each event can be added without touching the rest.

Any other agent, one you built yourself included, can be recorded at its MCP tool servers.

## MCP proxy

`recorder mcp` stands between an agent and one MCP tool server that the agent starts as a local command. In the agent's MCP configuration, put the recorder in front of the server's own command:

```
recorder mcp --agent billing-bot --server files -- npx -y @modelcontextprotocol/server-filesystem /srv/data
```

`--agent` and `--server` are names you choose: lower-case letters, digits and hyphens, up to 32 characters. The agent needs no other change.

Each `recorder mcp` is one session. An agent with several tool servers has one session for each. To join them, the agent gives every server of one run the same `--run <id>`, an id of the same form that it makes anew for each run:

```
recorder mcp --agent billing-bot --server files --run 7f3a9c -- npx -y @modelcontextprotocol/server-filesystem /srv/data
recorder mcp --agent billing-bot --server ops --run 7f3a9c -- ops-tools
```

`recorder report --list` then shows the run beside each session, and `recorder steps --run 7f3a9c` prints the calls to both servers in the order they happened.

The proxy does not see what the agent was asked. The agent can hand that over itself, before it acts on it:

```
printf '%s' "$PROMPT" | recorder prompt --agent billing-bot --run 7f3a9c
```

The prompt becomes a short session of the run, handled like every other text: redacted, fingerprinted, and kept beside the log only when the content settings allow it. The recorder did not see the prompt arrive, so the session start row says `source: agent`, and `recorder steps` marks the step with `reported_by_agent`. The command fails, and records nothing, when the prompt is empty, is not UTF-8 text, or is longer than `hook.max_event_bytes`.

- Every message passes unchanged, in both directions.
- Each `tools/call` request and its reply become rows in the same log, under the tool name `mcp__<server>__<tool>`. The row of a call is written before the server gets the call.
- If that row cannot be written, the call is not sent to the server and the agent gets a JSON-RPC error. The failed write also leaves a gap row. Set `mcp.on_write_failure = "pass"` in `config.toml` to let such a call through with only the gap row.
- It reads both forms of the protocol: sessions that open with `initialize`, and the 2026-07-28 revision, which has no opening request.

What it does not record: the model's replies, tool lists, resource reads, a prompt the agent does not hand over, and anything the agent does without going through the proxy. An agent that can run commands can reach a service another way. Remote MCP servers are not supported. If the Claude Code hooks are installed too, a call made through the proxy is recorded by both.

Settings, in `config.toml` under `[mcp]`:

| Key | Default | Meaning |
|---|---|---|
| `on_write_failure` | `refuse` | `refuse` or `pass`, as above |
| `max_message_bytes` | 16777216 | A longer message is not passed on and ends the session |
| `max_open_calls` | 1024 | Calls that may wait for a reply. One more is refused |
| `write_budget_ms` | 1000 | Longest wait for the log when one row is written |
| `stop_wait_ms` | 5000 | How long the server gets to exit after the agent closes |

## Claude plugin

A Cowork task runs on its own Linux machine, so it is recorded through a plugin, not through `recorder install`. The same plugin records Claude Code on Linux and on a Mac with Apple Silicon. On a machine where `recorder install` already put the hooks in place, the plugin leaves the recording to them.

Install the published plugin in Claude Code from your shell. Then start a new session and ask Claude for the recorder report:

```
claude plugin install scrutari-recorder --marketplace scrutari-ai/scrutari-recorder-plugin
```

To build the plugin folder yourself, you need zig and cargo-zigbuild, and a Mac for the macOS build:

```
cargo run -p xtask --locked -- plugin
cd target/plugin/scrutari-recorder
zip -r ../scrutari-recorder.plugin . -x "*.DS_Store"
```

Upload `target/plugin/scrutari-recorder.plugin` on the Plugins page in Claude (Add, then Upload plugin). In a task, ask Claude for the recorder pack.

A pack from a Cowork task is a session record. It shows that no entry was changed after the export. It does not show that the task left its own record alone before the export, because the agent controls the machine that holds the key and the log. The signing key is new in every task, so scrutari-verify reports "issuer not checked".

The plugin has recorded Claude Code on a Mac with Apple Silicon and a Cowork cloud task on Linux x86-64. A task from the desktop app on arm64 is not tested yet.

## Development

```
make tools
make hooks
make gate
```

`make tools` installs cargo-deny, cargo-audit, cargo-machete and scrutari-verify. `make hooks` runs the gate before every push. `make gate` checks formatting, file lengths, forbidden patterns, crate boundaries, clippy, tests, docs, the test vectors in `vectors/`, advisories, licenses, unused dependencies, and that the toolchain and every crate are at the latest stable release. It builds in `target/gate`, apart from the build output of an IDE or a plain `cargo` run, so nothing else can leave stale files in it.

## License

Apache-2.0. See `LICENSE`.
