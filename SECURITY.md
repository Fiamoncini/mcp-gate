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
- A token approval that works twice, works after it expired, or works for a different tool
  or different arguments.
- A secret that the masking should catch but that reaches the audit log in the clear.
- A way for tool output to break out of the marking envelope.

## What does not count

These are documented limits, listed in DESIGN.md and in the README:

- A person who approves a bad call.
- An agent with a shell on the same account approving its own token-mode request.
- Prompt injection that the marking did not stop. Marking lowers the odds. It is not a boundary.
- Harm done by a call that the policy allows.
- Problems in the downstream server.

## Supported versions

Only the latest release.
