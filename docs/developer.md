# Contributing

## Development setup

```bash
git clone git@github.com:terok-ai/terok-clearance.git
cd terok-clearance
make install-dev
```

### System dependencies

uv pulls in `dbus-python` (used by `python-dbusmock` in the test
suite for a private session bus).  It has no wheel and builds from
source against the system D-Bus and GLib development headers, so
those need to be installed before `make install-dev` — otherwise the
build fails with `dbus/dbus.h: No such file or directory`.

```bash
# Fedora / RHEL
sudo dnf install dbus-devel glib2-devel python-devel gcc

# Debian / Ubuntu (adjust the python3.X-dev version to match your interpreter)
sudo apt install libdbus-1-dev libglib2.0-dev python3.12-dev gcc
```

The test matrix containers install these automatically — see
``tests/containers/Containerfile.*``.

## Commands

```bash
# Before every commit
make lint             # ruff check + format check
make format           # auto-fix lint issues

# Before pushing
make test-unit        # unit tests with coverage
make check            # core local suite (lint + test-unit + tach + typecheck + security + docstrings + deadcode + reuse)

# Other
make tach             # check module boundary rules
make typecheck        # mypy static type check
make security         # bandit SAST scan
make docstrings       # docstring coverage (95% minimum)
make reuse            # SPDX license compliance
make docs             # serve documentation locally
```

## Conventions

- **Python 3.12+** with modern type hints (`X | None`, not `Optional[X]`)
- **ruff** for linting and formatting (100 char line length)
- **SPDX headers** on all `.py` files — use `make spdx NAME="Real Human Name" FILES="path"`
- **Docstrings** on all public functions (95% coverage enforced in CI)
- **Module boundaries** enforced by tach (`tach.toml`) — run `make tach` after changing imports
- **Documentation filenames** under `docs/` use `lowercase.md` (e.g. `developer.md`) to match MkDocs convention; root-level files (`README.md`, `AGENTS.md`) stay UPPERCASE

## Testing

### Unit tests

```bash
make test-unit    # runs tests/ with coverage
```

The current test suite does not require a desktop session or notification
daemon. Generated reports go under `reports/`.

For asynchronous verdict races, use `asyncio.Event` barriers to stop at
dispatch and release the reply after a lifecycle change. Advance only the
hub's injected clock, not the event loop clock; bound waits and reap every
task. `test_verdict_lifecycle.py` covers these interleavings.
`test_verdict_client.py` also uses a real temporary Unix/varlink socket to
apply a fake effect and drop its reply. Neither test needs a desktop,
Podman, or a real firewall. These tests do not prove nftables or container
namespace behavior, which needs separate host-level validation.

## Architecture

### Module structure

```text
domain/             — typed events and the in-process ApprovalInbox
wire/               — varlink interface definitions, typed errors, socket helpers
hub/                — ClearanceHub varlink server + event ingester
verdict/            — VerdictServer / VerdictClient (applies verdicts via `terok-shield allow|deny`)
client/             — ClearanceClient (varlink RPC), EventSubscriber, MultiSocketSubscriber
notifications/      — shared ApprovalPresenter, Notifier backends and factory
runtime/            — shared serve() helpers for the standalone entry points
cli/ + commands.py  — the `terok-clearance-hub` CLI registry
__init__            — public API re-exports
```

### Reusable approval inbox

`ApprovalInbox[T]` is an independent, in-memory library component. A trusted
adapter supplies an immutable subject and one async effect callback returning
`DecisionOutcome`. It owns transport timeouts, source discovery and authoritative
invalidation. The core imports neither Shield tooling, varlink nor D-Bus;
applications share the library, not running hub instances.

`offer(id, subject, deadline)` fixes the binding and monotonic deadline.
`decide(id, action, revision=...)` accepts only Allow/Deny on the current Pending
revision while the source is available. The claim precedes the first await;
an exception, cancellation or unconfirmed reply leaves Unknown, without retry.
Invalidation removes ownership, so a late completion cannot resurrect a request.
Revisions distinguish bindings within this inbox's lifetime, not across restarts.

`watch()` yields a complete initial snapshot, then coalesced current state.
One wakeup flag per observer replaces an event queue: slow observers skip
intermediate states, not retained requests. Close the iterator when finished.
Source unavailability is separate from an empty inbox. Capacity defaults to
1024 records; admission fails explicitly instead of evicting retained decisions.
Adapters retire expired Pending/Applied records with `expire()`; Applying and
Unknown require explicit invalidation.

Shield uses this same core. Its adapter coalesces Pending observations by
container and effective destination (domain or IP), retaining the first ID and
deadline. Packet ports do not narrow today's grant. Duplicate observation IDs
are not additional authorizations. This is not durable replay suppression:
retired or discarded IDs are not retained as delivery receipts.

### Presentation and Shield delivery

`ApprovalPresenter(notifier, describe=..., decide=...)` is the reusable consumer.
The adapter describes an immutable subject as `ApprovalPrompt` and receives the
captured `ApprovalRequest` plus action in its async decision callback. Feed
complete snapshots with `await presenter.update(snapshot)`; this admits state
and schedules coalesced rendering without waiting for desktop I/O. The adapter
owns source polling/watch tasks and calls `await presenter.close()` at shutdown.
It neither shares a running Shield hub nor gains any new effect permissions.

Shield's additive `WatchApprovals` stream sends a complete initial snapshot and
current state thereafter. `Decide(epoch, request_id, revision, action)` references
that exact binding; the hub chooses the effect subject. The random hub epoch
fences stale client identity after replacement, **not** kernel/container runs.
`EventSubscriber` projects this stream through the shared presenter. Its ordinary
`Subscribe` stream remains lossy lifecycle/audit delivery and never reconstructs
approval authority. Reader messages and legacy `Verdict` calls are unchanged.

Read-only reconnect starts from current state; writes are never replayed.
Unavailable sources disable Pending actions. Local claims prevent stale Pending
snapshots from restoring actions. Matching Applied confirmation resolves Unknown;
absence alone does not. Expired Pending/Applied requests disappear at the nearest
admission deadline. Unknown/Applying are not silently expired.

Multi-socket discovery retires vanished sources unless a child still has an
unconfirmed decision. Such exceptional children keep their memory-only attention
rows and read-only reconnect until confirmation or explicit UI stop. There is no
persistent queue, history replay, repeated verdict or background reconciliation
of uncertain effects. Reliable reader handoff and durable state remain separate
work. Tests use controlled async barriers and temporary Unix sockets; no live
firewall or desktop is needed for these invariants.

Current `asyncvarlink` stream teardown has a dependency limitation: an idle
server-side observer can remain registered after the client disconnects, until
the next state change or hub shutdown. Its send-failure cleanup can also emit
an un-awaited `aclose` warning. Local client transports are closed, but immediate
server-side cleanup on arbitrary wire EOF is not guaranteed. This does not
replay decisions or restore consumed authorization; it needs a separate
transport-lifecycle fix, not a heartbeat or an approval retry loop.

### Verdict outcomes

Each observed request has one immutable binding and admission deadline.
A decision claims it before dispatch; concurrent clicks, late failures and
cancellation cannot restore that authorization. An identical observation
does not extend the deadline. Each UI-to-hub and hub-to-helper dispatch
owns its connection and has a reply deadline, independent of the admission
deadline. Stream reconnection cannot close another decision's connection;
a lost reply is never automatically retried.

**Unknown** means application was not confirmed, not that policy is unchanged.
It remains an attention-requiring, action-free notification, explicitly warning
that the action may have taken effect. A matching confirmed reply or Applied
snapshot resolves it. Lifecycle invalidation removes hub ownership but cannot
prove non-application to a UI with an unconfirmed claim, so that UI retains
Unknown. The legacy `verdict_applied` event still carries `ok=false` for older
consumers. Expiry limits new decisions, not remote effects already in flight.

State is in-memory, not durable. Hub lifecycle invalidation or shutdown discards
its retained records; UI shutdown discards its uncertainty rows. Running-instance
fencing and serialization with external policy writers are not provided here.
Consequently no **Repeat** action is exposed: opening that path requires a
verified backend contract, not just another request to the same container name.

### Dependency rules

Module boundaries are enforced by tach — see the layer assignments in
`tach.toml`.  The public API surface is the `__init__` re-export list.
