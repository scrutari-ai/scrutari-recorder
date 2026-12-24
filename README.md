# scrutari-recorder

A flight recorder for AI agents. It records what an agent did in a session (prompts, tool calls and their results) in a hash-chained, signed log.

The log exports as a Scrutari evidence pack, which anyone can check offline with [scrutari-verify](https://github.com/scrutari-ai/scrutari-verify).

Status: records Claude Code sessions, shows what a session did on one page, and exports the record as a pack that scrutari-verify checks. `verify` is not built yet.

## Commands

- `recorder install` creates the recorder home and a signing key, copies the program to `~/.local/bin`, and adds the hook to the Claude Code user settings. Everything else in the settings file is kept. `--print-settings` prints the hooks block for managed settings and changes nothing.
- `recorder uninstall` removes the hook from the Claude Code settings. The key and the log are kept.
- `recorder hook --agent claude-code` reads one agent event from stdin and appends it to the log. Claude Code runs it. It always exits 0 and prints nothing.
- `recorder status` shows the key, the log, missed events, and which hooks are in place.
- `recorder export --out <file>` signs any rows not signed yet and writes the whole log as one evidence pack. It never overwrites a file.
- `recorder verify` will check a pack with the scrutari-verify library.
- `recorder report` shows on one page what the latest session did: commands, files, whether tests, builds and linters ran, what deserves a second look, and what was not recorded. `--share` prints the form for someone else, which holds no prompt text, command text, file name or output. `--list` shows the sessions and `--session <id>` picks one.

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

Claude Code and Cowork tasks today. Each agent is read through its own adapter in `recorder-adapters`, so another agent that runs a hook on each event can be added without touching the rest.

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
