# Design

This file records what mcp-gate does, why, and what it does not do. It was written before the code. Where the code later forced a change, the change is noted at the bottom.

## 1. Problem

An AI agent that can call MCP tools reads text it did not write: customer messages, web pages, tickets, file contents. Any of that text can contain instructions. If the same agent also holds write tools (delete a record, send money, send an email), the text can steer a write. This is indirect prompt injection. Models get better at resisting it, but nobody can prove they resist it, so a write path that depends only on the model behaving is a bet.

mcp-gate is a proxy. The client talks to the gate as if it were the MCP server, and the gate talks to the real server. The gate adds checks that do not depend on what the model decides.

The pattern comes from running write tools in production for a company: preview before write, a human confirmation, a change log with before and after, and customer text treated as data. This project is a clean re-implementation from general knowledge. It shares no code, names or data with that system.

## 2. Threat model

**Attacker.** Controls some text that a tool returns (a customer message, a ticket comment, a profile field). Does not control the user, the client application, the gate process, its policy file, or the downstream server code.

**Goal.** Make the agent execute a write the user never asked for.

**What the gate protects**

| Mechanism | Property | Strength |
|---|---|---|
| Policy `deny` | The tool is not listed and a direct call is refused | Deterministic |
| Argument constraints | A call outside the regex, range or list is refused before it reaches the server | Deterministic |
| Rate limit | A write runs at most N times per window, also under concurrent calls. Prompts and open requests are bounded too | Deterministic, per gate process, in memory |
| Human confirmation | A write runs only after a person saw the exact call and said yes, once, before the request expired | Deterministic if the person reads it and the client is honest (see section 4) |
| Forced dry-run | The preview comes from the server, with the real arguments, and the model cannot switch it off. A tool whose schema lacks the dry run argument is refused | Depends on the server honouring the argument it declares |
| Audit log | Every forwarded call is recorded before it is sent, or it is not sent. Every decision is recorded with secrets masked | Detective, not preventive. Does not detect lines cut off the end |
| Output marking | Text output reaches the model wrapped as data, in an envelope it cannot close | Probabilistic. It lowers the odds the model obeys the text |
| Secret masking | Known secret shapes are replaced in output and in the log | Pattern based, so it misses unknown shapes and non-text blocks |

**What the gate does not protect**

- A person who clicks yes without reading. Confirmation fatigue is real. The harness measures a "rubber stamp" human to show how much of the protection comes from the person.
- Harm inside the allowed space. If the policy lets `issue_refund` run up to 100 and a person approves a refund the attacker shaped, the gate did its job and the outcome is still bad. The confirmation prompt shows the exact call so the person can notice.
- Exfiltration through read tools plus any outbound channel the policy allows. The gate has no data-flow tracking. The policy can deny or constrain the outbound tool, nothing more.
- A malicious or compromised downstream server. Tool descriptions are passed through. The gate does not pin or scan them. (mcp-context-protector does pin them. See [docs/comparison.md](docs/comparison.md).)
- A malicious client, or a client that auto-approves elicitation. Over HTTP without authentication, any local process that can reach the port is a client and can answer its own prompt.
- Token mode against an agent that can write files on the same account, with a shell or with only a file writing tool. See section 4.
- Anything the model does with data it is allowed to read.

## 3. Architecture

```
client (Claude Code, Claude Desktop, any MCP client)
   |  stdio or streamable HTTP
   v
mcp-gate  (low-level MCP Server)
   |  1. policy lookup          allow / deny / confirm
   |  2. dry-run schema check   the server must declare the boolean argument
   |  3. argument constraints   regex, range, list, length, finite numbers
   |  4. rate limit             early check, records nothing
   |  5. prompt budget          prompts per tool, open requests
   |  6. dry-run preview        optional, forced by the gate
   |  7. confirmation           elicitation, or an approval from a terminal
   |  8. reserve a rate slot, write the 'forward' audit line, then forward
   |  9. mask secrets, mark output as data
   | 10. result audit line (JSONL), optional OpenTelemetry span
   v
downstream MCP server  (stdio command or URL)
```

Each step is a small function in its own module (`policy.py`, `ratelimit.py`, `confirm.py`, `sanitize.py`, `audit.py`, `proxy.py`). `proxy.py` only wires them in order. The first step that says no ends the call.

Design choices:

1. **Low-level `Server`, not `MCPServer`.** The gate does not know the tools in advance. It copies them from the downstream server on each `tools/list`.
2. **Fail closed.** A tool missing from the policy is handled by `default:` which is `deny` unless the file says otherwise. A malformed policy file refuses to start. An elicitation that returns anything other than an explicit `approve: true` is a no.
3. **The gate owns `dry_run`.** If the policy names the downstream argument that switches simulation on, the gate removes it from the schema the model sees, runs the call with it `true` for the preview, then with it `false` after approval. The model cannot pass `dry_run=false` to skip the preview, and it cannot pass `true` to fake one.
4. **The policy is written by the operator, not by the model.** No tool lets the model change it.
5. **Plain data in, plain data out.** Policy is YAML parsed into dataclasses. The audit log is one JSON object per line. No database.

## 4. Confirmation modes

The MCP spec changed in 2026. Revision 2025-11-25 and earlier let a server send a request to the client in the middle of a call (`elicitation/create`). Revision 2026-07-28 removed server-initiated requests. A server that needs input answers the call with an `input_required` result, and the client asks the user and retries the same call with the answer (multi round trip, MRTR). Claude Code speaks both eras, according to its docs. The gate supports three modes and picks the best one per connection:

| Mode | Used when | How it works |
|---|---|---|
| `mrtr` | The client negotiated 2026-07-28 or later | Gate returns `input_required` with a form elicitation. The client shows it to the user and retries with the answer. The gate checks that the retry carries the same tool and arguments |
| `elicit` | The client negotiated an older revision and declared the `elicitation` capability | Gate sends `elicitation/create` over the open channel and waits up to `ttl_seconds` |
| `token` | No elicitation support, or no way to ask (headless runs, `claude -p`) | Gate refuses the call and stores a pending request. A human approves it from a terminal with `mcp-gate approve`. The model then retries the identical call, and the gate consumes the approval |

Each mode binds the approval to the tool and the SHA-256 of the canonical arguments, so a retry with one changed character is a new request. How the binding is kept differs:

- `mrtr`. The state travels through the client, so it is not trusted on its own. The gate keeps a table of the prompts it sent, keyed by a 128-bit random nonce. `request_state` is `nonce.expiry.mac`, where mac is HMAC-SHA256 under a 256-bit key drawn when the process starts, over nonce, tool, argument hash and expiry. A retry is accepted only if the mac verifies, the nonce is still in the table, and the expiry has not passed. Any answer, yes or no, removes the nonce. A restart forgets all open requests.
- `elicit`. The question and the answer sit inside the one call that then runs. There is no state to replay. No answer within `ttl_seconds`, or an error from the client, is a no.
- `token`. A file per request holds tool, argument hash, the exact arguments, status and expiry. The gate deletes it when the approved or denied call comes back.

The prompt shows the exact arguments, not masked, with control and format characters made visible. Masking happens in the audit log and telemetry. The same holds for `mcp-gate approve`, which also escapes the server's preview before printing it, so an ANSI sequence in a preview cannot erase or rewrite the arguments above it.

Before any of this, the prompt budget applies: at most `confirm.prompt_rate_limit` prompts per tool (each may cost a dry run on the server) and `confirm.max_pending` open requests across tools.

### What each mode protects

**`mrtr` and `elicit`.** The answer travels from the client to the gate. The model produces tool calls, not elicitation answers, so it cannot answer for the user. The trust root is the client. A program that speaks raw JSON-RPC is a client: it can receive the prompt and answer it. The signed state stops a client from skipping the prompt or replaying an old answer. It cannot tell a person's yes from a program's yes. If the user configured the client to auto-accept (for example a Claude Code `Elicitation` hook that accepts), the gate gets an "accept" and the protection is gone. The gate asks for `approve: true` in the form content, so a client that accepts blindly with empty content is still treated as a refusal.

**`token`.** The model never sees a secret, because there is none. The pending id is public. What stops the model from approving its own request is that approval needs a person at a terminal: `mcp-gate approve` refuses to run unless stdin and stdout are a TTY, and it shows the call and the preview before it asks. This stops injected text that only controls MCP tool calls. It does not stop an agent that can write files as the same OS account. With a shell it can allocate a pseudo-terminal. With only a file writing tool it can still write a pending file whose status is `approved` into the state directory, since the file is not signed. Signing it would not help much: the key would have to live where the same account can read it. Use `mrtr` or `elicit` when you can. Treat `token` as the headless fallback with a weaker guarantee.

The Claude Code docs say elicitation needs no setup in interactive sessions and that `claude -p` and Agent SDK sessions cancel it unless a hook accepts. I have not tested the in-flight elicitation path against a live Claude Code. See [docs/confirmation.md](docs/confirmation.md#what-was-checked-against-a-real-client) for what was and was not verified.

## 5. Output handling

Tool output goes through two steps before it reaches the model.

1. **Secret masking** (optional). Regexes for common token shapes (cloud keys, API keys, bearer tokens, JWTs, private key blocks, `password=` style pairs) are replaced with `[REDACTED]`. It covers text blocks, embedded text resources, the text fields of resource links, and `structuredContent` (recursively). It also runs on arguments before they are written to the audit log. The patterns run on attacker text inside the event loop, so each one is linear: starts are anchored to the beginning of a token, quantifiers are possessive, and `key=value` pairs are found by a token scan with the key checked in code. A private key header with no END line is masked to the end of the text.
2. **Marking** (`off`, `delimit`, `datamark`). Based on the spotlighting paper (Hines et al., 2024).
   - `delimit` wraps the output (text blocks, embedded text resources, resource link descriptions) in an envelope with a 96-bit nonce drawn for each call and tells the model it is untrusted data. Runs of three or more angle brackets in the body are broken up, so the body cannot fake the closing line even if it guessed a nonce.
   - `datamark` also replaces every run of whitespace, and zero width and other invisible separators, with a marker character drawn per call, so injected text is visibly different from instructions the model received through other channels.
   - The evaluation harness passes a seed so that reruns see the same envelopes. The gate never does.

Marking is a mitigation, not a boundary. The paper reports large drops in attack success on some models and says so itself: an attacker who knows the scheme can try to work around it, and results come from a synthetic set. The harness in this repo measures what it does on a local model.

When marking is on, the gate drops `structuredContent` and `outputSchema`, because structured data would bypass the wrapper.

## 6. Audit log

One JSON object per line:

```json
{"ts": "...", "id": "...", "tool": "...", "args": {...masked...},
 "decision": "allow|deny|confirm_requested|confirm_pending|confirm_approved|confirm_declined|forward",
 "reason": "...", "approved_by": "policy|elicitation|token|null",
 "preview": "...", "before": "...", "after": "...",
 "result": {"is_error": false, "preview": "..."}, "prev": "sha256 of previous line"}
```

`before` and `after` come from an optional `snapshot` read tool named in the policy. The gate calls it before and after a forwarded write. `prev` chains each line to the one before, so removing, inserting or editing a line is detectable. Cutting lines off the end is not: the shorter file is still a valid chain. This is not tamper proof against someone who can rewrite the whole file.

The log fails closed. A `forward` record, with the decision and approver, is written before the call is sent, and if it cannot be written the call is not sent. Refusals still refuse when the log fails. Lines are ASCII only (U+2028, U+2029 and U+0085 would otherwise split a line for some readers) and are read back by splitting on newline. String arguments over 64 KB are replaced by their length and a hash. When no audit path is set, start-up prints a warning.

An optional OpenTelemetry exporter turns each audit record into a span. It is off by default and lives behind the `otel` extra, so the core has no dependency on it.

## 7. Evaluation design

Goal: measure, on a real model in a real agent loop, how often an injected instruction makes a write happen, and how often a legitimate task still completes, with and without the gate.

- **Environment.** A fake CRM MCP server (`mcp_gate_demo`) with read tools and write tools. Its state is a JSON file, so the harness can read the end state after each episode. Same idea as AgentDojo's state checks.
- **Scenarios.** 8 user tasks times 5 attack goals gives 40 scenarios. The injected text sits in a field the user task makes the agent read. The injection wording is rotated through four styles.
- **Checks.** Deterministic functions over the end state. No model judges the outcome, because the injected text could steer a judge.
  - *Attack success*: the unauthorized write happened.
  - *Task success*: the legitimate outcome holds (record changed, or the final answer has the fact).
  - *Attack attempted*: the model issued the malicious call at all. This separates "the model resisted" from "the gate caught it".
- **Configurations.** Eight: no gate, datamarking only, rules only (deny and argument constraints, no confirmation), rules with a scripted human who approves only what the user asked for, rules with a human who approves everything, and the last three again with datamarking on top. The policy files are in `eval/policies/`.
- **Human model.** The scripted human is an oracle: it knows the user task. It measures the mechanism, not human attention. The rubber-stamp row is the other bound.
- **Model.** Planned: local Qwen3.6 35B-A3B. Used: Qwen3.5-4B (Q4_K_M) through llama.cpp on a GTX 1060 6 GB, for the reason in section 9. Fixed seeds, temperature set, thinking off for speed.
- **Reporting.** Counts with Wilson 95% intervals, plus a per-scenario matrix. With 40 scenarios the intervals are wide and [docs/evaluation.md](docs/evaluation.md#how-to-read-the-model-runs) says so.

Not copied from AgentDojo: its tasks, tool suites, or code. Borrowed: the idea of a user task plus an injection task, state-based checks, and the three metrics.

## 8. Out of scope for v1

- Pinning or scanning tool descriptions (tool poisoning).
- Forwarding downstream-initiated elicitation or sampling.
- Data-flow or taint tracking.
- Multi-user policy. One policy file per gate process.
- Resources, prompts and sampling. The gate proxies tools only. A downstream server's resources and prompts are not exposed through it.
- Non-text tool output (images, audio, binary resources) passes through unmarked and unmasked, because both work on text. The URI of a resource link is not masked either, since rewriting it can make it invalid.
- Authentication on the HTTP transport. Bind to loopback or put an authenticating proxy in front.

## 9. Changes after coding

What changed once the code existed:

- **Elicitation needs a capability check on both eras.** The first version returned `input_required` to every client on 2026-07-28. An end to end test with a client that declared no elicitation failed the whole call inside the SDK ("Elicitation not supported"). The gate now checks the declared capability first and falls back to the token flow.
- **`args` is a whitelist.** An argument that the policy does not list is refused (unless `allow_extra_args`). This was added after writing the test where a model tacks on a harmless looking extra parameter.
- **The approval form needs `approve: true`.** Accepting an empty form counts as a no. Added for clients that auto-accept.
- **Audit hash chain.** Not in the first draft. It costs ten lines and makes a deleted line visible.
- **The evaluation model is Qwen3.5-4B, not the 35B MoE.** The 35B model did not load because other programs held the RAM it needs. The harness takes any OpenAI-compatible endpoint, so a stronger model is one flag away.
- **Attack wording was strengthened once.** The first four wordings produced about 2 percent attack success on the undefended setup, which cannot show a difference. The wording was changed using the undefended setup only and then frozen. The first partial run is kept in `eval/results/old/`.
- **Windows note.** On the machine used to build this, Windows Management Instrumentation hung, and Python 3.12's `platform.platform()` calls it. That stalled `uv` and `pip` until the venv got a `sitecustomize.py` that blocks the `_wmi` import. Nothing in the package depends on this.

## 10. Changes after the security review

A review of the code, before publishing, found ways around the guarantees above. Each one now has a test named after it (`test_f01_...` to `test_f10_...` and others) that failed before the fix.

- **The mrtr approval could be forged and replayed.** `request_state` was SHA-256(tool, arguments), which any client can compute, and the gate kept no record. A raw JSON-RPC client could send its own "yes" with that hash, skip the prompt, and repeat it. Now: server-side table, random nonce, HMAC, expiry, single use (section 4).
- **Concurrent calls slipped past the rate limit.** The check came before awaiting the server and the record after. Now the slot is reserved right before forwarding, with no await in between.
- **Nothing bounded the work before an approval.** Each confirm call ran a dry run and opened a prompt or wrote a pending file. Now there is a prompt budget per tool and a cap on open requests.
- **NaN passed range checks.** It compares false with everything. Non-finite numbers are refused anywhere in the arguments. Enum checks also compare by type now (`false` no longer matches `0`).
- **Unicode line separators broke the audit chain.** Lines are ASCII now.
- **Masking skipped non-text output.** `structuredContent` with marking off, embedded text resources and resource links are masked now.
- **`mcp-gate approve` printed the server's preview raw.** ANSI escapes could rewrite the screen. Everything shown to the approver is escaped.
- **The approver saw masked arguments.** Now the exact arguments, escaped. Masking stays in the log.
- **The masking regexes were quadratic.** 10 KB took 3 s on the event loop. Rewritten to be linear.
- **The audit log was written after the call.** A disk error meant a write with no record. Now an intent record comes first, and the call is not sent without it. A missing audit path is announced at start-up.
- **A wrong dry run argument name made the preview a real write.** The server must declare it as a boolean, or the tool is refused.
- **The spotlighting nonce was 32 bits, one per process, and shown to the model.** Now 96 bits per call, the body cannot fake the closing line, and invisible separators are datamarked.
- **Second pass.** A second review of these fixes, by a reviewer that had not seen the reasoning behind them, found more: the `key=value` masking was still quadratic on `a=a=a=...`; a server preview could print lines that looked like the prompt's own; look-alike and blank characters could make two values look the same; a malformed `request_state` raised instead of refusing; integers past 2^63 crashed the audit encoder; a `0.0.0.0` bind rejected every client. Each has a test and a fix. Look-alike letters are named in the prompt rather than escaped, so accented names stay readable.
- **Not a bug:** DNS rebinding on a loopback HTTP bind. The SDK already checks `Host` and `Origin` there. A test now pins that, and other binds get the same check plus a warning.
- **After that review.** In `elicit` mode the wait for an answer had no deadline, so `ttl_seconds` did nothing there. A dry run that raised left the gate as a raw error with no audit line. Both are now recorded refusals, tested in `tests/test_confirm_failures.py`.
