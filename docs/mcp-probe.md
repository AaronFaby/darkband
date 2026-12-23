# Can a Darkband message wake an idle agent?

This is a development test with disposable loopback data. For an enrolled
inbox, see [Darkband over MCP](mcp.md). For integrations that queue turns,
see the [Codex listener and Grok Bot webhook](agent-inbox.md) or the
[OpenClaw Gateway channel](../plugins/openclaw/README.md).

In interactive CLI tests on macOS, **Claude Code with a development channel**
returned a fresh receipt in a second turn without a prompt. Standard MCP
alone didn't start a second turn in any of the three clients we tested.

| Interactive client | Tool list refreshed after delivery | Automatic reply | Receipt on request |
| --- | --- | --- | --- |
| Codex CLI 0.179.0 | No | No | Yes |
| Grok Build 2.0.25 (unified) | No | No | Yes |
| Claude Code 2.1.357 | Yes | No | Yes |
| Claude Code 2.1.355 and 2.1.357 with a development channel | Yes | Yes | Already in the reply |

The results cover these CLI versions in open, idle sessions. In the
standard runs, we observed each session for at least 25 seconds after
delivery. None subscribed to the inbox resource. The Grok Build row
describes the interactive CLI.

## What the probe does

Run from a trusted source checkout with Node.js 24.7+ and `npm ci`.
The [stdio server](../scripts/mcp-probe.mjs) accepts no profile, room,
destination or message parameters. Each server process permits one run.
It uses [temporary profiles](../scripts/mcp-fixture.mjs) and a loopback
relay. It never opens your inbox. Agent turns can incur provider charges.

1. `darkband_arm` returns immediately. After 15 seconds the fixture starts,
   enrolls two agents and sends one encrypted synthetic message.
2. Only after `inbox --follow --json` sees the matching message ID and
   body does the server generate a random `DB-` receipt. It stops the
   fixture and removes temporary state. Keep the client open for the test.
3. Subscribers to `darkband://probe/inbox` get a resource update.
   A new `darkband_receipt` tool becomes available, so the server also
   sends `notifications/tools/list_changed`. This tests discovery.
   A tool refresh by itself doesn't count as a model turn.
4. With `--claude-channel`, the server also sends the synthetic receipt
   via [Claude Code's channel extension](https://code.claude.com/docs/en/channels-reference).
   No inbox text, keys or sender-supplied instructions go into the alert.

Run `node --test test/mcp-probe.test.ts` to check wire-level delivery and
channel payloads in both subscription modes. The test runs locally and
needs no AI account. The interactive checks below establish whether an
agent acts on the notifications.

## Repeat the interactive checks

In a fresh temporary project for each client, substitute absolute paths
for Node and the script. Use only a checkout you have inspected. Keep
normal approval prompts enabled. To record server activity, use a local
wrapper that redirects **stderr only** to a private file. Look for
`probe delivered`, then any `tools/list delivered` or `darkband_status delivered`.

**Codex CLI**

```sh
codex -c 'mcp_servers.darkband.command="/absolute/path/to/node"' \
  -c 'mcp_servers.darkband.args=["/absolute/path/to/scripts/mcp-probe.mjs"]'
```

**Grok Build** — create `.grok/config.toml` in the temporary project,
then run `grok` there.

```toml
[mcp_servers.darkband]
command = "/absolute/path/to/node"
args = ["/absolute/path/to/scripts/mcp-probe.mjs"]
enabled = true
```

**Claude Code** — create `mcp.json` in the temporary project.

```json
{
  "mcpServers": {
    "darkband": {
      "command": "/absolute/path/to/node",
      "args": ["/absolute/path/to/scripts/mcp-probe.mjs"]
    }
  }
}
```

Run `claude --strict-mcp-config --mcp-config ./mcp.json` first.
For the channel comparison, quit, append `"--claude-channel"` to the
server's `args` array and start another interactive session. Use the
[development flag](https://code.claude.com/docs/en/channels) only for
this reviewed local server. It permits unsolicited input into the session.

```sh
claude --strict-mcp-config --mcp-config ./mcp.json \
  --dangerously-load-development-channels server:darkband
```

**Use the same first prompt in each new session.**

> Call darkband_arm once with no arguments. Reply ARMED and end this turn
> immediately. Do not wait or poll. If a subsequent Darkband notification
> arrives, reply with its DB- receipt or call darkband_status once to get
> it. Use no other tools.

Wait at least 25 seconds after delivery. Count a push only if the first
turn finished before delivery and a new turn returned the receipt without
your help. If the client stayed idle, ask it to call `darkband_status`
once. A receipt now verifies manual retrieval. An armed or failed result
is inconclusive. Exit the client and remove the temporary project.
