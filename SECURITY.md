# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability
reporting on this repository ("Security" tab, "Report a vulnerability"). If that is not
available, open an issue that says only "security contact requested" and no details, and a
maintainer will reach out.

Include the gate version, the policy file (with secrets removed), the client you used, and
the smallest sequence of calls that shows the problem.

## What counts as a vulnerability

- A call that the policy says to deny, or that fails an argument rule, still reaches the
  downstream server.
- A write marked `confirm` runs without a person's approval, or runs with different
  arguments than the ones the person saw.
- An approval, in any mode, that works twice, works after it expired, works for a different
  tool or different arguments, or works without the gate having asked.
- A call that reaches the downstream server without a `forward` record in the audit log.
- More calls forwarded in a window than the rate limit allows.
- A secret that the masking should catch but that reaches the audit log in the clear.
- Input that makes masking or policy checks take more than linear time.
- Text from the model or the server that, shown to the approver, hides or rewrites part of
  the call.
- A way for tool output to break out of the marking envelope.

## What does not count

These are documented limits, listed in [DESIGN.md](DESIGN.md), the [README](README.md) and [docs/](docs):

- A person who approves a bad call.
- An agent that can write files on the same account approving its own token-mode request.
- A client, or any process that can reach an unauthenticated HTTP gate, answering its own
  approval prompt. The client is the trust root for `mrtr` and `elicit`.
- Lines cut off the end of the audit log.
- Prompt injection that the marking did not stop. Marking lowers the odds. It is not a boundary.
- Harm done by a call that the policy allows.
- Problems in the downstream server.

## Supported versions

Only the latest release.
