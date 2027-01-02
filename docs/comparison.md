# How mcp-gate differs from other projects

I looked at what exists before building this. These are the closest projects, from their READMEs. I did not run them all, so "does not do" means "I found no sign of it in the docs".

- **mcp-context-protector** (Trail of Bits, Apache-2.0, now archived). Wraps a server, pins its configuration by trust on first use, blocks calls when tool descriptions change, can scan responses with a guardrail and quarantine flagged ones. It guards against a server that changes under you. mcp-gate does not pin anything. mcp-gate checks each call against a policy and asks a person, which context-protector does not do. They could be stacked.
- **mcp-scan, now Snyk Agent Scan** (Apache-2.0). A scanner that looks for poisoned tool descriptions, shadowing and toxic flows, run before or beside use. It is not an inline gate on live calls. Different time of use.
- **Invariant Guardrails and Gateway** (Apache-2.0). A rule language over agent traces and a proxy that applies it, tied to a hosted explorer for blocking rules. The ideas are close, since rules over calls. mcp-gate is local, YAML only, and adds human confirmation and an evaluation.
- **agentgateway, Microsoft mcp-gateway, MetaMCP, Docker MCP Gateway.** Infrastructure gateways: federation, authentication, RBAC, containers, multi-tenant. Some of them filter tools per profile. None of them, as far as I could find, check argument values, ask a person per call, or measure injection outcomes. mcp-gate is a single-user developer tool, not a platform. (Docker's and MetaMCP's repositories were archived when I looked.)
- **Lasso mcp-gateway** (MIT). Plugins that mask secrets and PII and call an external service for injection detection. No per-tool policy or confirmation that I could find.
- **ressl/mcp-firewall** (AGPL-3.0, alpha). The closest in spirit: a per-tool allow, approve and audit gateway with policy files. It is AGPL, which many companies cannot adopt. I did not read its code or measure it. If you need something that exists today and can live with AGPL, look at it.
- **AgentDojo** (ETH Zurich, MIT). A benchmark: user tasks, injection tasks, state-based checks, and utility and attack success metrics, with defenses such as delimiting, a detector, a prompt reminder and a tool filter. It evaluates a defended model pipeline, not a gate on real MCP calls. I borrowed the structure of the evaluation and none of its tasks or code.

## What I think is different here, and how sure I am

- The combination of per-argument rules, per-call human confirmation with a dry run preview, an audit log with before and after, and output marking in one small local proxy. Moderately sure. I did not find the same set, but I did not check every repository.
- The confirmation works across both MCP eras and falls back to something usable when the client cannot ask. Fairly sure it is uncommon, since the 2026 change is recent.
- The evaluation runs a real agent loop through the real gate and reports counts with intervals, per scenario, including a rubber stamp human. Many gateways publish no measurement. This one has a small measurement, with the limits listed in [evaluation.md](evaluation.md#limitations-plainly).

## What it lacks that others have

Tool description pinning, authentication on the HTTP transport, a UI, multi-user policy, injection detectors, and a larger or adaptive attack set.
