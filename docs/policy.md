# Policy and output handling

```yaml
version: 1
default: deny                       # unlisted tools are refused and hidden
output: {mark: datamark, mask_secrets: true}
confirm:
  mode: auto
  ttl_seconds: 300                  # an unanswered request expires
  max_pending: 20                   # open requests across all tools
  prompt_rate_limit: {calls: 10, per_seconds: 60}   # prompts per tool
audit: {path: .mcp-gate/audit.jsonl}

tools:
  get_customer: {action: allow}

  issue_refund:
    action: confirm                 # a person approves each call
    dry_run: {arg: dry_run}         # the gate runs it as a preview first, and owns this argument
    rate_limit: {calls: 5, per_seconds: 3600}
    snapshot:                       # read before and after, stored in the audit log
      tool: get_customer
      args: {customer_id: "$customer_id"}
    args:                           # a whitelist: any other argument is refused
      customer_id: {min: 1, max: 9999, required: true}
      amount: {min: 0.01, max: 100, required: true}

  delete_customer: {action: deny}
```

Unknown keys, bad regexes and bad values stop the gate at start-up. Regexes must match the whole value. The full annotated example is [`examples/crm-policy.yaml`](../examples/crm-policy.yaml).

## Rules worth knowing

- An argument the call leaves out is not checked unless its rule says `required: true`. Mark ids and amounts as required.
- Numbers must be finite. NaN and Infinity are not JSON, but the SDK parsers accept them, so the gate refuses them anywhere in the arguments, along with integers of 2^63 or more. `bool` is never a number, and `enum` compares by type, so `false` does not match `0`.
- `dry_run.arg` must name a boolean argument that the server declares in its input schema. If it does not, the tool is not listed and calls to it are refused, because a "preview" sent with an argument the server ignores would be a real write. The gate cannot tell whether a server that declares the argument honours it. If the dry run itself fails with an exception, the call is refused and recorded, and nobody is asked.
- The rate limit counts calls the gate forwards. The slot is taken just before forwarding, with no await in between, so concurrent calls cannot share the last one, and it is kept if the server then fails. A refused or declined call does not use a slot.
- Work done before a person answers is bounded separately: at most `prompt_rate_limit` prompts per tool (each one may cost a dry run), and at most `max_pending` open requests.

## Output handling

- **Masking** (`mask_secrets: true`) runs on text blocks, on the text of embedded text resources, on the name, title and description of resource links, and recursively on `structuredContent`. It does not touch images, audio, binary resources or the URI of a resource link. It is pattern based: it catches common token shapes and `password=`, `token:` style pairs, and misses shapes it does not know. Every pattern runs in linear time, because it runs on attacker text inside the event loop.
- **Marking** (`mark: delimit` or `datamark`) wraps text blocks, embedded text resources and resource link descriptions in an envelope with a 96-bit nonce drawn fresh for each call. Runs of three or more angle brackets inside the body are broken up, so the body cannot fake the closing line. `datamark` also replaces whitespace and invisible separators (zero width space, word joiner, BOM) with a marker character drawn per call. When marking is on, `structuredContent` and `outputSchema` are dropped, because structured data would bypass the wrapper.
