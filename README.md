# mcp-gatehouse
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-nickgeorgeseo-mcp-gatehouse-99f5ca58/badge.svg)](https://www.tensorblock.co/mcp/servers/github-nickgeorgeseo-mcp-gatehouse-99f5ca58)


**Project page & docs:** [nickgeorgeai.com/open-source/mcp-gatehouse](https://nickgeorgeai.com/open-source/mcp-gatehouse) · [PyPI](https://pypi.org/project/mcp-gatehouse/)

<!-- mcp-name: io.github.nickgeorgeseo/gatehouse -->

[![CI](https://github.com/nickgeorgeseo/mcp-gatehouse/actions/workflows/ci.yml/badge.svg)](https://github.com/nickgeorgeseo/mcp-gatehouse/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mcp-gatehouse)](https://pypi.org/project/mcp-gatehouse/)
[![Python](https://img.shields.io/pypi/pyversions/mcp-gatehouse)](https://pypi.org/project/mcp-gatehouse/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![mcp-gatehouse MCP server](https://glama.ai/mcp/servers/nickgeorgeseo/mcp-gatehouse/badges/score.svg)](https://glama.ai/mcp/servers/nickgeorgeseo/mcp-gatehouse)

[![Gatehouse MCP server](https://mcprush.com/badge/gatehouse-mcp/card.svg)](https://mcprush.com/to/gatehouse-mcp?ref=badge)

**A safety gate for MCP servers.** It checks every tool call before the
tool runs, and it writes down every call in a log.

An MCP server gives an AI tools to use, like "look up an order" or
"cancel an order." Most servers let the AI use every tool at full power.
They don't keep a record of what it did. That's fine for a demo. It's not
fine once the AI can change your real orders, books, or customer data.

`mcp-gatehouse` puts a gate inside your server. Before any tool runs, the
gate asks three questions:

1. **Who is asking?** The call must come from a known user.
2. **Are they allowed?** Your rule must say yes, for the exact record the
   call is about.
3. **Is it safe?** For risky tools, a person must say yes first.

If any answer is missing, the call does not run. Every call, yes or no,
goes in the log.

![An agent wants to cancel order 4418. The gate asks three questions before any tool runs: who's asking (a verified caller), is it allowed (the policy says it's the caller's own order), and is it safe (a person approves). The approval card for cancel_order, marked destructive, is approved, and the call runs once and is logged. Everything else fails closed: no verified caller, someone else's order, a policy that hangs past 5 seconds, a change during approval. Every call writes one audit line. Ends on pip install mcp-gatehouse.](https://raw.githubusercontent.com/nickgeorgeseo/mcp-gatehouse/main/docs/explainer.gif)

## Install

```bash
pip install mcp-gatehouse
```

You need Python 3.10 or newer. pip also installs the official
[`mcp` Python SDK](https://github.com/modelcontextprotocol/python-sdk) for
you. There is nothing else to set up: no proxy, and no extra service.

> **Upgrading from 0.6?** Version 0.7 refuses a tool whose text hides
> characters people can't see. Some real text counts, like emoji
> sequences, no-break spaces, and Windows line endings. If your server
> won't start, the error tells you where to look. To wait, pin
> `mcp-gatehouse<0.7`. The
> [release notes](https://github.com/nickgeorgeseo/mcp-gatehouse/blob/main/CHANGELOG.md#breaking-tools-with-hidden-characters-are-refused)
> list every case.
>
> **Upgrading from 0.5?** Version 0.6 is stricter. Every tool now needs a
> rule (`authorize=`). A stdio server now needs a `local_caller=`, or it
> says no to every call. To keep the old behavior for now, pin
> `mcp-gatehouse<0.6`. Then follow the
> [short upgrade steps](https://github.com/nickgeorgeseo/mcp-gatehouse/blob/main/CHANGELOG.md#breaking-authorization-is-a-runtime-invariant).

## Try the demo

The package comes with a small demo server: an order desk. Each order has
an owner. You can see and change only your own orders. Order 4420 belongs
to someone else.

**1. Add it to Claude Code:**

```bash
claude mcp add gatehouse-demo -- uvx mcp-gatehouse --audit-log /tmp/gatehouse-audit.jsonl
```

**2. Ask Claude to:**

- list your orders,
- look up order 4420 (it says no, because that order isn't yours),
- cancel one of your orders (a form pops up, so tick the box to say yes).

**3. Watch the log:**

```bash
tail -F /tmp/gatehouse-audit.jsonl
```

Here is what that looks like:

![Claude Code is asked to cancel order 4418; the server's approval form appears in Claude Code, naming who the call is for, the arguments, and the order as the server loaded it; ticking Approve lets it run. Asked to cancel order 4420, which belongs to someone else, the policy refuses it and no form appears. The audit log shows each call with its caller: pending, ok, then denied for someone else's order](https://raw.githubusercontent.com/nickgeorgeseo/mcp-gatehouse/main/docs/claude-code-approval.gif)

Claude asks to cancel order 4418. The gate asks *you*, right in Claude
Code, and the cancel runs. Then Claude tries order 4420. The rule says no
before anyone is asked. The log shows each call, who it was for, and why
it was refused.

A few more things about the demo:

- An order that has shipped can't be cancelled.
- If nobody answers the form within two minutes, the answer is no.
- A cancel over $500 says so on the form.

You can also watch the [1:21 video](https://youtu.be/9_S4NAPcYjM). It shows
the install, a cancel refused and one approved, and the log. It has no
sound.

### Other ways to run the demo

**Claude Desktop.** Add this to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "gatehouse-demo": {
      "command": "uvx",
      "args": ["mcp-gatehouse", "--audit-log", "/tmp/gatehouse-audit.jsonl"]
    }
  }
}
```

Claude Desktop can't show the approval form yet. So there, a cancel is
always refused. Reading orders and adding notes still work.

**Cursor and VS Code** show the form, just like Claude Code. Other apps
fall back to a yes/no question in the terminal, when the server has one.
The guide explains
[which apps can ask in the terminal](docs/guide.md#the-demos-terminal-prompt).

**By hand.** Run `mcp-gatehouse-demo` after `pip install mcp-gatehouse`.
The log goes to the first of these that is set:

1. the `--audit-log` path,
2. the `MCP_GATEHOUSE_AUDIT_LOG` setting,
3. `./audit.jsonl` (or `~/.mcp-gatehouse/audit.jsonl` if that folder
   can't be written to).

The server prints the path it picked.

## Add it to your own server

Build your `MCPServer` the normal way. Then make the gatehouse first, and
add every tool through it:

```python
from typing import Annotated

from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel

from mcp_gatehouse import (
    AccessTier, Allow, AuditLog, AuthorizationRequest, Caller, ConditionalWrite, Deny,
    ElicitationApprover, Gatehouse, Load, Policy, terminal_approver,
)

class Order(BaseModel):
    """Your record. Any Pydantic model, dataclass or mapping will do."""
    id: str
    owner: str
    status: str

mcp = MCPServer("order-desk")
gatehouse = Gatehouse(
    mcp,
    # Ask in the client's own UI; prompt on the terminal if it can't show a form.
    policy=Policy(approver=ElicitationApprover(fallback=terminal_approver)),
    audit=AuditLog(path="~/order-desk/audit.jsonl"),
    # Over stdio nobody signs in, so say who the calls are for.
    local_caller=Caller(client_id="local", subject="alice"),
)

def load_order(order_id: str) -> Order | None:
    """Your system of record. None means there's no such order."""
    ...

def owner_only(request: AuthorizationRequest) -> Allow | Deny:
    order = request.resources["order"]
    return Allow() if order.owner == request.caller.subject else Deny("not the owner")

@gatehouse.tool(tier=AccessTier.READ, authorize=owner_only)
def lookup_order(order_id: str, order: Annotated[Order, Load(load_order)]) -> str:
    """Look up an order's status."""
    return order.status

@gatehouse.tool(
    tier=AccessTier.DESTRUCTIVE,
    authorize=owner_only,
    consistency=ConditionalWrite(),  # the cancel's UPDATE checks the order's version
)
def cancel_order(order_id: str, order: Annotated[Order, Load(load_order)]) -> str:
    """Cancel an order. Runs only if it's the caller's and the approver says yes."""
    ...

mcp.run()
```

Here is what each part does:

- **`Gatehouse(mcp, ...)`** wraps your server. Every tool goes through it.
- **`local_caller`** says who the calls are for. Over stdio, nobody signs
  in, so you have to say. Over HTTP, the gate uses the user who signed in
  through the SDK's login instead. The guide shows
  [how to set up sign-in over HTTP](docs/guide.md#signing-callers-in-over-http).
- **`tier`** says how risky a tool is: `READ`, `WRITE`, or `DESTRUCTIVE`.
  By default, a `DESTRUCTIVE` tool needs a person to say yes.
- **`authorize=owner_only`** is your rule. It gets the caller and the
  order. It returns `Allow()` or `Deny("why")`.
- **`Load(load_order)`** fetches the order from the `order_id` the AI sent.
  The AI only sees `order_id`. Your rule checks the order, and the tool
  gets that same order.
- **`ConditionalWrite()`** is your promise that the cancel only works if
  the order hasn't changed since the check. A `WRITE` or `DESTRUCTIVE` tool
  that loads a record must pick one of these: `Transaction(...)`,
  `ConditionalWrite()`, or `AcceptRace("why")`.
- **`ElicitationApprover`** asks the person with a form in their app. If
  the app can't show forms, `terminal_approver` asks in the terminal.

Everything else about your server works the same as before.

For a full server you can copy, see
[`examples/orders_server.py`](examples/orders_server.py). For Postgres,
with row locks and row-level security, see
[`examples/orders_postgres.py`](examples/orders_postgres.py).

## What you get

- **A rule on every tool.** A tool with no rule can't be added, so the
  server won't start.
- **Checks on the real record.** The gate loads the record, and your rule
  checks it. The AI can't make up a record or reach someone else's.
- **No way around the gate.** Tools, resources, and prompts added outside
  the gate are refused.
- **Safe lists.** When a tool returns a list, each item is checked. Items
  the caller may not see are removed.
- **Risk levels.** Each tool is `READ`, `WRITE`, or `DESTRUCTIVE`. This also
  sets the hints MCP apps read (`readOnlyHint`, `destructiveHint`), and you
  can't make those hints lie.
- **Approvals.** Pick which levels need a person to say yes. Ask in the app
  (Claude Code, Cursor, VS Code), in the terminal, or anywhere you write
  code for, like Slack or a ticket. If no approver is set, the answer is no.
- **An audit log.** One line for every call: allowed, denied, failed, or
  cancelled. It says when, for whom, and why. Write it to a file, or send it
  to your own logs or to OpenTelemetry.
- **Hidden secrets.** Values like `api_key`, `password`, and `token` are
  masked in the log and on the approval form. Spelling doesn't matter:
  `apiKey`, `API-Key`, and `api_key` all count.
- **A block list.** Turn off any tool by name.
- **A time limit.** If loading the record and checking the rule take more
  than five seconds, the call is refused.
- **No hidden text.** If a tool's name, description, or settings hide
  characters that people can't see, the tool can't be added. See
  [which characters are refused](docs/guide.md#authorization-a-runtime-invariant).

## How it works

Every check is on by default. You can turn one off for a tool, but you
have to write it down in code, and the log shows that you did.

| Check | Set it with | Turn it off with | The log shows |
|---|---|---|---|
| A known caller, on every call | the SDK's login (`token_verifier`) | `local_caller=` (stdio only) | `"source": "local"` |
| A rule, on every tool | `authorize=` | `authorize=any_caller` | `authz: "open"` |
| Each item checked, on tools that return lists | `authorize_items=` | `authorize_items=any_item` | `items: "open"` |
| Check and write as one step, on `WRITE` and `DESTRUCTIVE` tools that load a record | `consistency=` | `consistency=AcceptRace("why")` | `consistency: "accept-race"` |

Your rules are plain Python. If your team already uses a policy engine,
your rule can call it. See [`examples/policy_opa.py`](examples/policy_opa.py)
and [`examples/policy_cerbos.py`](examples/policy_cerbos.py).

### What it doesn't do

`mcp-gatehouse` is a gate *inside* your server. It is not:

- **A proxy or gateway.** Nothing runs in front of your server.
- **A login system.** It reads who signed in. It doesn't sign anyone in or
  make tokens.
- **A guard for your database.** It only checks calls that come through
  this server. A script that talks straight to your database skips the
  gate. So lock down the database too.
- **A mind reader.** A tricked AI can still do things the user is allowed
  to do but didn't ask for. Approvals on risky tools help catch that.

See [SECURITY.md](SECURITY.md) for more.

## Learn more

The [full guide](docs/guide.md) covers every detail:

- [signing callers in over HTTP](docs/guide.md#signing-callers-in-over-http)
- [writing rules](docs/guide.md#policies), and
  [time limits](docs/guide.md#deadlines)
- [checking and writing as one step](docs/guide.md#the-check-and-the-write)
- [checking lists](docs/guide.md#lists)
- [approving in the app](docs/guide.md#approve-in-the-client), and
  [other ways to approve](docs/guide.md#other-approvers)
- [the audit log](docs/guide.md#the-audit-log): every field, and where to
  send it
- [what the gate checks, and what it trusts](docs/guide.md#what-the-gate-verifies-and-what-it-trusts)

Release notes are in [CHANGELOG.md](CHANGELOG.md).

## Compatibility

Works with version 2 of the official `mcp` Python SDK (`mcp>=2.3,<3`) and
Python 3.10 to 3.14. It includes type hints (`py.typed`). If the SDK
changes in a way the gate can't guard, creating a `Gatehouse` fails, so
your server never runs unguarded.

| `mcp-gatehouse` | SDK | Server class |
|---|---|---|
| `0.7.x` | `mcp>=2.3,<3` | `MCPServer` |
| `0.6.x` | `mcp>=2.3,<3` | `MCPServer` |
| `0.5.x` | `mcp>=2,<3` | `MCPServer` |
| `0.4.x` | `mcp>=2,<3` | `MCPServer` |
| `0.3.x` | `mcp>=2,<3` | `MCPServer` |
| `0.2.x` | `mcp>=2,<3` | `MCPServer` |
| `0.1.x` | `mcp>=1.27,<2` | `FastMCP` |

**Still on SDK v1?** You don't need to do anything. `0.1.x` requires
`mcp<2`, so pip keeps installing it. It gets no new features, but it still
gets security fixes.

**Moving from SDK v1 to v2?** `FastMCP` is now `MCPServer`, imported from
`mcp.server.mcpserver`. See the SDK's
[migration guide](https://py.sdk.modelcontextprotocol.io/v2/migration/).

## Who built this

[Nick George](https://nickgeorgeai.com). I build and run MCP servers in
production for a reverse logistics tech company. I also build them for
other businesses at [nickgeorgeai.com](https://nickgeorgeai.com). This
library is the permission and logging setup from that work, packaged up
for anyone to use. The
[project page](https://nickgeorgeai.com/open-source/mcp-gatehouse) explains
why I built it and how it works.

New to MCP? Start with
[What is an MCP server?](https://nickgeorgeai.com/mcp)

## License

[MIT](LICENSE)
