# Test vectors

Evidence packs written by `recorder export`, and tampered copies of one of them. `make gate` runs scrutari-verify on every file here, with `trusted-keys.json` as the keys an auditor trusts, and fails if any result differs from this table.

| File | What it is | scrutari-verify | Check that fails |
|---|---|---|---|
| `valid.jsonl` | One recorded session, anchors signed with ML-DSA-87 | passes | none |
| `valid-ed25519.jsonl` | The same session from a recorder set to ed25519 | passes | none |
| `forged-key.jsonl` | The same session, recorded and signed with a key that is not in `trusted-keys.json` | fails | `key_trust` |
| `edited-row.jsonl` | `valid.jsonl` with the content of row 2 changed | fails | `row_recompute` |
| `removed-row.jsonl` | `valid.jsonl` without row 2 | fails | `linkage`, `structure.counts` |
| `reordered-rows.jsonl` | `valid.jsonl` with the sequence numbers of rows 2 and 3 exchanged | fails | `linkage` |
| `altered-signature.jsonl` | `valid.jsonl` with one digit of the first anchor signature changed | fails | `anchor_signature` |
| `truncated.jsonl` | `valid.jsonl` without its last line, the manifest | fails | `structure.manifest_terminal` |

Moving a row to another line of the file is not tampering. The verifier orders rows by sequence number, so the order of lines does not matter.

## How they were made

- The three recorded packs come from the real binary: five Claude Code events sent to `recorder hook`, then `recorder export`. Each used its own new key. The keys were thrown away.
- `trusted-keys.json` holds the public keys of `valid.jsonl` and `valid-ed25519.jsonl`.
- The five tampered packs are derived from `valid.jsonl` by `cargo run -p xtask -- write-vectors`. The gate checks that each saved file is exactly what that command derives.

Replacing `valid.jsonl` means running `write-vectors` again and updating `trusted-keys.json`.
