# Support workflow boundary

Enable chat only after the deployment has verified that its n8n workflow
implements the entire `support.v1` contract, including non-persistence,
append-only isolation and erasure. The contract marker is a configuration
acknowledgment. It cannot itself prove the retention behavior of an external
workflow. Keep the feature off with legacy workflows.

Clients POST JSON to `/api/support/chat` through the same-origin browser guard.
The service selects access on every request. The browser may send a current
subscription key or an authenticated account ID, never both. Omitting both
opens the guest dialog. A signed dialog handle expires after one hour, carries
no history ID and must stay in memory only. A 403 requires clearing the previous
dialog before retrying. Collapse and reopen on the same page can reuse a handle.

The service sends a fresh HTTPS POST using dedicated HTTP Basic credentials.
The workflow must require authentication, reject unknown contract versions
and return a JSON object with `contract` set to `support.v1`. No browser headers
are forwarded. Disable storage of payloads in execution traces, errors and logs.

| Mode | Requests to the workflow | Required behavior |
| --- | --- | --- |
| `temporary` | `sendMessage` with ephemeral `sessionId` and `chatInput` | No persistent messages, transcripts, AI memory or execution logs. |
| `append` | `sendMessage` with ephemeral `sessionId`, opaque `historyId` and `chatInput` | Write both turns, marked unauthenticated, to history. Never use that history as assistant context or return it. Context isolation follows the temporary session ID. |
| `full` | `sendMessage` or `loadPreviousSession` with `sessionId` equal to `historyId` | Use the account history. Send requests contain `chatInput`. |

For a send, echo `mode` and return a non-empty `output` string.
For a history read, echo `mode` and return `messages` as a list of objects with
`role` (`user` or `assistant`), `text`, and the boolean `unauthenticated`.
Every request contains `contract` and `action`. Responses are limited to 1 MiB.

Final deletion queues only the opaque history ID in the account transaction.
The background worker sends `action: deleteHistory` with `historyId` and no
session or mode. Acknowledge with `{"contract":"support.v1","deleted":true}`
only once the history and its copies under the workflow's control are erased.
Deletion must be idempotent and prevent late writes for deleted IDs.
A failed or missing acknowledgement leaves the deletion queued for a later run.
