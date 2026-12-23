# Threat model

Status: prototype. No external review.

## Assets

- The user's data reachable through MCP tools (files, mail, accounts).
- The ability to act: send, write, delete, pay.
- The policy, the lock file, the approval queue, the audit log and the admin token.

## Actors and trust boundaries

| Party | Trust |
|---|---|
| Human who writes the policy and approves calls | trusted |
| mcp-warden process, its host and user account | trusted |
| AI agent (MCP client) | **not trusted**: assume it can be fully steered by text it reads |
| Content returned by tools (web pages, mail, files) | **not trusted** |
| MCP server definitions (names, descriptions, schemas) | not trusted until pinned; watched for changes |
| MCP server code | **must be trusted to run**: it is a local process with the user's rights |

Boundaries: agent to gateway (stdio), gateway to each server (stdio), human to gateway (CLI, local HTTP).

## Attacks and mitigations

| Attack | Mitigation | Limit |
|---|---|---|
| Agent calls a tool it should not have | default deny; hidden from the list and blocked when called | only as good as the policy |
| Arguments outside the intended scope | regex, enum, length, root path, URL host rules; unlisted arguments refused when a tool has rules | rules are per argument, not about meaning |
| `../` or symlink escape | symlinks and `..` resolved before the check; the resolved path is what the server gets | a link swapped between check and use (TOCTOU) |
| URL tricks (`user@host`, look-alike suffix, backslash, non-ASCII) | refuse ambiguous forms, compare the parsed host exactly | the server may follow redirects or resolve DNS to a private address |
| Indirect prompt injection leading to exfiltration | session taint: sensitive tools need a human or are denied | coarse; relies on correct `reads_untrusted` and `sensitive` flags |
| Invisible instructions in content | provenance-guard removes invisible characters and flags instruction-like text | the flags are a heuristic and miss rephrasings and other languages; visible instructions still reach the agent |
| Tool description poisoning | descriptions and schemas are scanned; suspicious ones are not pinned without `tools approve` | a well written malicious description passes |
| Rug pull (definition changes later) | SHA-256 pin in a lock file | behaviour can change while the definition stays the same |
| Approval reuse or argument swap | one-time, bound to session and argument hash, expiring; a newer taint source voids it | the human can approve a bad call |
| Web page attacking the admin API (CSRF, DNS rebinding) | loopback only, bearer token, Host check, no CORS, JSON content type | other software running as the same user can read the token file |
| Log editing | hash chain, `audit verify` | a full rewrite or a cut at the end by someone who owns the machine is not detected unless the head hash was noted elsewhere (`--expect-head`) |
| Secrets ending up in the log or queue | key and value patterns redacted | pattern based; unknown formats are stored. Ordinary private data in arguments is stored in clear |
| Huge or malformed messages, hangs, crashes | size cap, strict JSON, timeouts, in-flight limit, at most 50 pending approvals per session | no rate limit, no memory or CPU limit on servers |

## Not covered

- **An agent with another way to act.** If the agent has a shell, its own file or network access, or other
  MCP servers configured directly, it goes around the gateway. It could also read the token file or edit the
  database and approve its own calls. Use the gateway only where it is the sole route to these tools, and
  keep `state_dir` outside anything the agent can read or write.
- **Malicious server code.** A server can do anything its user account can do, without any tool call.
  Run untrusted servers in a sandbox or container.
- **Taint across sessions.** Restarting the gateway clears the taint. If the agent keeps its conversation,
  the poisoned text is still in its context. Restart both together.
- **Taint through side channels.** Untrusted data stored by one tool and read back through a tool not marked
  `reads_untrusted` comes back clean. Error messages and tool definitions do not taint unless the tool is
  marked (definitions are scanned instead).
- **The agent's text answer.** The agent can still be talked into telling the user something false, or into
  writing a link that leaks data when a chat window renders it. No tool call is involved.
- **Leaks through non-sensitive tools.** A tainted agent can still use any tool not marked `sensitive`,
  including a web fetch whose URL carries data. Mark every tool that can send data out as `sensitive`.
- **Images and audio** are passed through without any analysis.
- **MCP features other than tools.** Resources, prompts, sampling and elicitation are not proxied.
