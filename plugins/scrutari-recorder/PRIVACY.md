# Privacy

Scrutari Recorder runs on the machine where Claude runs. It has no network code. It sends nothing to Scrutari AI or to anyone else.

## What it writes

All of it goes into `~/.scrutari-recorder` on that machine, in files only your user can read.

| File | What it holds |
|---|---|
| The signed log | One entry per session start, prompt, tool call, tool result and session end. An entry holds the time, the session id, your user name, the host name, the working folder, the tool name, the permission mode, the size of the text and a keyed fingerprint (HMAC-SHA256) of it. It does not hold the text |
| The text file beside the log | The text of each prompt, tool input and tool output, with known secret shapes removed, and the key of its fingerprint. The report reads it. Set `content.mode = "fingerprint"` in `config.toml` to keep no text at all |
| The signing key | Made on the machine, used to sign the log |

Claude's replies are not recorded.

## What leaves the machine

Nothing, unless you ask for a pack. A pack is a copy of the signed log with the public half of the signing key. It does not contain the text file or the private key. You decide who gets it.

In a Cowork task these files are on the task's machine and are removed with it.

## Removing it

Remove the plugin to stop recording. Delete `~/.scrutari-recorder` to delete what was recorded.

## Contact

boubacar@scrutari.ai
