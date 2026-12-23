# Admin API, version 1

A small HTTP/JSON API for the approval queue and the audit log. It is meant for local user interfaces
(a dashboard or a mobile app can be built on it; neither exists yet).

## Running it

- `mcp-warden run` starts it inside the gateway process (unless `admin_enabled = false`). If the port is
  already taken, the gateway keeps running without it and says so on stderr.
- `mcp-warden admin --policy policy.toml` serves only the API. State is shared through SQLite, so it can
  decide approvals created by any gateway that uses the same `state_dir`.

Default address: `127.0.0.1:8765` (`admin_host`, `admin_port`). There is no TLS. A phone app would need a
tunnel or a TLS proxy that keeps the `Host` header one of the accepted values; that setup is not provided.

## Security rules

| Rule | Behaviour |
|---|---|
| Token | `Authorization: Bearer <token>` on every request, `/v1/health` included. Wrong or missing: `401`. |
| Token source | `MCP_WARDEN_TOKEN` (16 characters or more), else `<state_dir>/admin.token`, created with mode 0600. |
| Host header | Must be `127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>` or the configured host. Else `403`. |
| CORS | No CORS headers are sent; `OPTIONS` is not handled. |
| Writes | `Content-Type: application/json` required (`415`), body up to 10 000 bytes. |

Errors have the form `{"error": "text"}`.

## Approval object

| Field | Type | Meaning |
|---|---|---|
| `id` | string | 16 hex characters |
| `session_id` | string | gateway session that asked |
| `server`, `tool` | string | downstream server and tool |
| `arguments` | object | arguments of the call, secret-looking values replaced by `[redacted]` |
| `risk` | `"low"`, `"medium"`, `"high"` | high: tainted and direct evidence (flags, hidden text, value found in untrusted text); medium: tainted, or tool marked sensitive; low: otherwise |
| `reasons` | string[] | why a human is asked. May quote argument values: show them as plain text, never as HTML or Markdown |
| `taint_sources` | string[] | `server__tool` names that tainted the session |
| `status` | `"pending"`, `"approved"`, `"rejected"`, `"expired"` | |
| `created_at`, `expires_at`, `decided_at` | string or null | UTC, ISO 8601, e.g. `2026-12-23T03:00:00.000Z` |
| `note` | string | note given with the decision, up to 500 characters |
| `args_hash` | string | SHA-256 of server, tool and the original arguments |

Life cycle: `pending` to `approved` or `rejected`, or to `expired`. An approval allows one call with exactly
those arguments, in that session, before `expires_at`. An approved entry that is used keeps the status
`approved` (the audit log records `approval_consumed`). One that is not used in time becomes `expired`.
If the session reads a new untrusted source after the approval was created, the approval is not used and a
new one is requested. Expired counts as rejected.

## Endpoints

### GET /v1/health

`200 {"status": "ok", "version": "0.1.0"}`

### GET /v1/approvals?status=pending

`200 {"approvals": [Approval, ...]}`, newest first, at most 200. `status` is optional; other values give `400`.

### GET /v1/approvals/{id}

`200 Approval` or `404`.

### POST /v1/approvals/{id}/decision

```json
{"decision": "approve", "note": "checked with the sender"}
```

`decision` is `approve` or `reject`; `note` is optional. Returns `200` with the updated Approval.
`404` unknown id, `409` already decided or expired, `400` bad body.

### GET /v1/audit?after=0&limit=100

`200 {"events": [Event, ...], "next_after": 42}`. Events with `seq > after`, oldest first; `limit` 1 to 500.
Poll with `after = next_after`.

Event: `{"seq": 1, "ts": "...", "session_id": "...", "event": "...", "data": {...}, "prev_hash": "...", "hash": "..."}`

Event names: `session_start`, `tool_call`, `tool_result`, `blocked`, `taint`, `approval_created`,
`approval_decided`, `approval_consumed`, `approval_expired`, `tool_blocked_definition`, `pin`, `server_exit`.

### Example

```sh
TOKEN=$(cat .warden/admin.token)
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8765/v1/approvals?status=pending"
```

A client should only send the token to a port it knows the gateway holds. If another program already listens
there, `run` starts without the API, and a client that does not check would hand that program the token.

There is no push channel, no paging of approvals and no per-user identity: whoever holds the token can decide.
