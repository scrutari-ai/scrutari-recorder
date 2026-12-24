---
name: recorder-pack
description: Show the Scrutari recorder's status, show on one page what this session did, or export this session's signed record as an evidence pack file. Use when the user asks for the recorder status, the recorder report, the session record, the audit record or the evidence pack.
---

# Scrutari recorder: status, report and pack

This plugin records the session through hooks. The record is kept in `~/.scrutari-recorder` on this machine. Use the recorder program only as described here.

The program for this machine:

```
"${CLAUDE_PLUGIN_ROOT}/libexec/recorder-$(uname -s | tr 'A-Z' 'a-z')-$(uname -m)"
```

If that file does not exist, tell the user that this machine type is not recorded, and stop.

## Status

Run the program with `status` and show the user its output unchanged.

## Report

Run the program with `report` and show the user its output unchanged. It lists what this session did and shows commands and file names.

When the user wants a version to give to someone else, run it with `report --share` instead. That version holds no prompt text, command text, file name or output.

## Export the pack

1. Run the program with `export --out <file>`. `<file>` is a new file named `scrutari-session-<UTC date and time>.jsonl` in the folder where you put files for the user. Export never overwrites a file.
2. Give that file to the user as a file. Do not paste its content into the conversation.
3. Tell the user these three things:
   - The pack can be checked offline with `scrutari-verify --pack <file>`.
   - It shows that no row was changed after the export. The signing key was made inside this session, so the verifier reports "issuer not checked".
   - A record that is not exported is lost when this session's machine is removed.

## Rules

- Never open, print, copy, move, edit or delete anything in `~/.scrutari-recorder`. That folder holds the signing key and the log.
- Never run the program with any command other than `status`, `report` and `export`.
- Never change this plugin's hooks.
