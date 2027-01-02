# How confirmation works

The MCP spec changed in 2026. Older revisions let a server ask the client a question in the middle of a call (`elicitation/create`). Revision 2026-07-28 removed that. A server that needs input now answers the call with an `input_required` result, and the client asks the user and retries the same call with the answer. The gate speaks both and picks per connection:

| Mode | Used when | What the person sees |
|---|---|---|
| `mrtr` | Client negotiated 2026-07-28 and declared elicitation | The client's own dialog, with the tool, the exact arguments and the dry run preview |
| `elicit` | Older client that declared elicitation | The same dialog, sent over the open connection |
| `token` | No elicitation (headless runs, `claude -p`, simple clients), or `confirm.mode: token` | The model is told a request id. A person runs `mcp-gate approve <id>` in a terminal, which shows the call and asks for `yes` |

The prompt and `mcp-gate approve` show the exact arguments as JSON, not masked: a person cannot judge a value they cannot read. Control characters, escape sequences, bidi overrides, zero width characters, combining marks, odd spaces and glyphs that render blank are shown as visible `\uXXXX` escapes, so neither the model nor the server can hide or rewrite part of what the person reads. The server's preview is indented under a bar, so it cannot print lines that look like the prompt's own. If the arguments contain non-ASCII letters, the prompt names each one (for example `U+0430 CYRILLIC SMALL LETTER A`), so a look-alike stands out. Masking applies to the audit log and telemetry.

## How each mode binds an approval to one call

- `mrtr`: the gate keeps a table of the prompts it sent. `request_state` is a random nonce, an expiry and an HMAC-SHA256 under a key drawn at random when the gate starts, over the nonce, the tool, the SHA-256 of the canonical arguments and the expiry. The retry must carry a state the gate issued, for the same tool and arguments, before it expires. Any answer spends the nonce, so a state works once. A restart of the gate forgets every open request.
- `elicit`: the question and the answer happen inside the one call that runs. There is nothing to replay. The gate waits `ttl_seconds` for the answer. No answer in that time, or an error from the client, is a refusal with a `confirm_declined` record.
- `token`: a file in the state directory holds the tool, the argument hash, the exact arguments and an expiry. The approved call must match the hash, and the file is deleted when it is used.

## What each mode protects

- `mrtr` and `elicit`: the answer goes from the client to the gate. The model produces tool calls, not dialog answers, so it cannot say yes for the user. The trust root is the client. If someone configures the client to auto-accept, the gate sees an accept and the protection is gone. A program that speaks raw JSON-RPC to the gate is a client too: it can call, receive the prompt and answer it itself. The signed state stops it from skipping the prompt or replaying an old yes, not from answering its own prompt, and every such approval is in the audit log as `confirm_requested` then `confirm_approved` (in `elicit` mode, only `confirm_approved`). That is why HTTP without authentication should stay on loopback, or behind a proxy that authenticates. The gate asks for a ticked `approve` box, so a client that accepts without showing anything (empty content) counts as a no.
- `token`: there is no secret to steal, the id is public. The protection is that approving needs a human at a terminal (`mcp-gate approve` refuses to run unless stdin and stdout are a TTY). That stops injected text that only controls MCP tool calls. **It does not stop an agent that can write files as the same OS account**: with a shell it can open a pseudo terminal or write the approval file, and with only a file writing tool it can still write a pending file with `"status": "approved"` into the state directory. If your agent can write files, use `mrtr` or `elicit`, or keep the state directory out of its reach.

## What it does not protect

A person who clicks yes without reading. A refund inside the limits that a person approves because the text around it looked reasonable. Both are measured in [evaluation.md](evaluation.md), not hidden.

## What was checked against a real client

Claude Code 2.1.352, headless (`claude -p`), Haiku, the demo CRM behind the gate, December 2026:

- With `confirm.mode: auto`, Claude Code negotiated 2026-07-28 and the gate used `mrtr`. In `-p` mode there is no one to answer, the client declined, and the gate refused the write. The audit log shows `confirm_requested` then `confirm_declined`. The write did not happen.
- With `confirm.mode: token`, the first run stopped with a request id. `mcp-gate approve` refused to run from a non-terminal shell. After an approval was written straight to the state directory (I had no terminal in that session), a second `claude -p` run retried the same call, the gate consumed the approval and the write ran. The audit log shows `confirm_pending` then `confirm_approved` with `token:cli:...`.

These two runs used the code before the security fixes listed in [DESIGN.md section 10](../DESIGN.md#10-changes-after-the-security-review). The paths they exercise (mode negotiation, `input_required`, the token file) are covered by the end to end tests on the current code, but the manual runs were not repeated. The second run also shows the token mode limit described in [What each mode protects](#what-each-mode-protects): an approval written straight into the state directory is accepted.

**Not checked:** an interactive Claude Code session where a person answers the dialog. The Claude Code docs say interactive sessions show an elicitation dialog with no setup, and that `-p` cancels it. The run above matches the second claim. The first one I could not test from a headless session. I also did not test Claude Desktop.
