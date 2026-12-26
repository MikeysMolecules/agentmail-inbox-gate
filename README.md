# agentmail-inbox-gate

Offline MIT preflight for AgentMail inbox fixtures. It reads local JSON or JSONL and reports problems before an agent replies, sends, or trusts a webhook. It does not call AgentMail, send mail, or open a network connection.

## What it checks

The checks follow public AgentMail shapes:

* Messages and threads use `thread_id` or MCP `threadId`. A message reply carries `in_reply_to` and `references`. Sources: https://docs.agentmail.to/openapi.json and the MCP manifest in https://github.com/agentmail-to/agentmail-mcp
* `reply_to_message` requires `messageId`. `get_thread` requires `inboxId` and `threadId`.
* Webhook deliveries are signed by Svix with `svix-id`, `svix-timestamp`, and `svix-signature`. Source: https://docs.agentmail.to/webhook-verification.md
* MCP event deliveries use Standard Webhooks headers `webhook-id`, `webhook-timestamp`, and `webhook-signature`. Source: https://docs.agentmail.to/integrations/mcp-events.md
* Sends, replies, forwards, and draft sends use an `Idempotency-Key` header. Source: https://docs.agentmail.to/idempotency.md
* MCP events documentation notes that mail an inbox sends to itself does not trigger `message.received`, because a task that acts on an event could otherwise loop.

Rules:

| ID | Meaning |
| --- | --- |
| AMG001 | Input is not valid JSON |
| AMG002 | Thread ID is missing |
| AMG003 | In-Reply-To or References threading is broken |
| AMG004 | Webhook is unsigned or unverified |
| AMG005 | Auto reply or self reply loop |
| AMG006 | Idempotency key is missing on a send |
| AMG007 | Unsafe attachment |
| AMG008 | Unsafe redirect |
| AMG009 | Secret shaped value is present |
| AMG010 | Prototype pollution key is present |
| AMG011 | Duplicate JSON key hides an earlier value |
| AMG012 | Input exceeds a size or depth cap |

A webhook fixture should include the delivery headers and a verification object, for example `"verification": { "secret_configured": true, "verified": true }`. The gate does not recompute the signature, because that would need the signing secret. It fails closed when the signature headers are missing, when verification is marked false, or when neither a configured secret nor a successful verification is declared.

## Usage

```sh
node bin/agentmail-inbox-gate.mjs fixtures/pass.json
node bin/agentmail-inbox-gate.mjs fixtures/blocked.json --json
```

Exit codes:

* 0 PASS
* 2 BLOCKED
* 1 usage or IO error

## Safety

The reader rejects symlinks, hard links, and paths that contain a parent segment. Unreadable files exit 1. Oversized files, deep nesting, and malformed JSON do not pass. Output strips ANSI and control characters. Parsed objects use a null prototype. Secret shaped values are reported without printing the value.

## License

MIT. See LICENSE.
