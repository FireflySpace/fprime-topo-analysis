# F´ Topology Analysis

A standalone static analyzer for F´ (F Prime) topologies. It depends on an
fprime checkout only as an *input*, never as a host.


Static analyses over an F´ topology, for concurrency defects that no single
source of truth can see on its own.

## Why the analysis is hybrid

An F´ concurrency bug lives across two artifacts:

| Question | Answered by |
| --- | --- |
| Which output port is wired to which input port? | the FPP topology (`fpp-to-json`) |
| Does that input port lock a mutex, or queue a message? | the FPP topology |
| Which output ports does *this handler* actually call? | the C++ implementation |

Neither half is sufficient. A C++-only tool cannot resolve a port call, because
`someOut_out()` dispatches through a port object wired at topology-init time —
the far end exists only in the FPP model. An FPP-only tool has to assume every
handler may call every output port, which is sound but reports chains the code
never takes.

So the topology supplies the inter-component edges, `libclang` supplies the
intra-component ones, and the analyses run over the join.

```
                 ┌─ inter-component edges ─┐                            guarded_port_analyzer.py
fpp-to-json ─────┤  + sync/guarded/async   ├──►  topology_graph.py  ──►  async_queue_analyzer.py
                 └─ tagging per input port ┘     (the tagged graph,      checks.py (14 checks)
                                             ▲    thread origins, and    (policy only)
component_call_graph.py ──► port_flow.py ────┘    the one traversal)
   (libclang: which output ports
    a handler actually calls)
```

The layering is deliberate:

1. **`component_call_graph.py` + `port_flow.py`** — the C++ port connection
   engine. Resolves each handler to the output ports it really invokes.
2. **`topology_graph.py`** — builds the whole topology as one graph, with every
   input port tagged sync / guarded / async (and commands tagged per mnemonic),
   and owns the single chain traversal that walks it.
3. **The analyzers** — each is *only* a policy over that traversal. Every hop is
   handed to a callback that returns either the state to descend with or `STOP`.
   The deadlock analysis carries the held-lock stack and stops at async hops;
   the priority analysis carries nothing and records async hops before stopping.
   Neither re-implements the walk, so they cannot drift apart about what "async"
   means. Adding an analysis means adding a callback, not another traversal.

## Tools

### `fprime-lint` — the unified front door

`fprime-lint` is one entry point over every analysis below. Use it two ways.

**Aggregate** — run *all* finding-producing analyses over one graph load and get
a single ranked report (ERROR > WARNING > INFO), grouped by analysis with a
per-analysis count. The graph and C++ flow map are built **once** and shared by
every analysis, so this is the cheap way to see everything at once:

```bash
fprime-lint MyDeployment --fail-on error      # aggregate (no subcommand)
fprime-lint all MyDeployment                   # explicit alias for the aggregate
```

The **same issue on different instances of one component type** collapses to a
single row, mirroring the data-race deep-dive's per-type collapse. When dozens of
`*.filters.ctrl/pos/rate` instances of one filter component each invoke the same
unconnected `getSourceSignal`, that is one thing to fix — so it prints once,
named by the component type (`Sig.Filter.getSourceSignal`), tagged with the
instance count and listing the instances (capped with `(+N more)`) rather than
repeating the row per instance. Findings that genuinely differ (different
component type, rule code, severity or relative subject) stay separate. The
summary reports both counts:

```
Findings:  312 issue(s) across 1350 instance(s)   —   121 error · 1013 warning · 216 info
```

the first being distinct issues (the primary count the severity rollup and the
"Findings by analysis" index are over), the second the raw occurrences.
Consolidation is **display-only**: `--fail-on` still gates over every real
occurrence (each instance is a genuine one), and `--severity`/`--select` behave
as before.

**Deep-dive** — a git-style subcommand delegates to one analyzer and preserves
its full rich output (call chains, ABBA witnesses, mermaid, rate columns):

```bash
fprime-lint data-race MyDeployment --call-chains
fprime-lint guarded-port MyDeployment --call-chains
fprime-lint async-queue MyDeployment --rates
fprime-lint assert MyDeployment
fprime-lint check MyDeployment                 # the checks.py registry
```

Shared flags — the source-path positional plus `--deployment`, `-j`, `-v`,
`--json`, and `--fail-on` — come from the same `cli.py` plumbing the standalone
tools use, so they mean the same thing everywhere. The aggregate adds:

* `--select <ids>` — a comma-list to run a subset (e.g.
  `fprime-lint --select data-race,assert MyDeployment`). The ids are the
  analysis ids `--list` prints.
* `--list` — name the available analyses (id, one-line description, whether each
  needs C++ flow) and the deep-dive subcommands.
* `--explain <FTA-NNNNN>` — print a rule code's label and full description, then
  exit. See "Rule codes and terse output" above.
* `--json` — emit the merged findings as one JSON array on stdout, each entry
  tagged with its `analysis`/`check` id, its `instances` list and
  `instance_count`, plus a per-analysis `summary`.
* `--fail-on <severity>` — one exit-code gate over the **union**: the process
  exits with the count of findings at or above that severity.
* `--severity <error|warning|info>` — a min-level *output* filter (same vocabulary
  as `--fail-on`): `error` shows only errors, `warning` shows warnings and errors,
  `info` shows all. It trims the detail sections and the `--json` findings array
  only; the summary rollup, the "Findings by analysis" index and the `--fail-on`
  gate always reflect the full unfiltered union (so `--severity error --fail-on
  warning` hides warnings from the printout but still exits on them). When active,
  the summary carries a `(showing: … and above)` note so nothing looks lost.
* `--all-deployments` — analyze *every* deployment topology found under the path
  in one run (mutually exclusive with `--deployment`). See below.

**All deployments at once** — `fprime-lint --all-deployments <path>` discovers
every `deployment topology` under the path and reports on all of them together.
The expensive work — the libclang C++ call-flow pass over every component — is
per-component and deployment-independent, so when several deployments share one
build cache (one `compile_commands.json`) the flow map is built **once** and
reused for every deployment's topology graph; only the per-deployment FPP model
differs. A discovered deployment that has not been generated (no model or no
`compile_commands.json`) is skipped with an INFO note rather than failing the run
— this path works off already-built artifacts and never rebuilds.

```bash
fprime-lint --all-deployments MyProject          # every deployment, one report
fprime-lint --all-deployments MyProject --json   # with per-finding attribution
```

Findings identical across deployments (same analysis id, severity, subject and
message) collapse to one row tagged with the deployments they hold in — e.g.
`(all 4 deployments)` or `(flightA_top, flightB_top)` — while a finding unique
to a subset stays attributed to that subset. The instance consolidation above
**composes** with this: a group can span both instances and deployments, so a row
carries its deployment scope **and** its instance count together, e.g.
`(all 2 deployments, 3 instances)`. The report opens with a summary block
(deployments analyzed and skipped, each deployment's finding count, and how many
issues are common to all vs deployment-specific), then keeps the
group-by-analysis layout with each row's attribution. `--json` adds a
`deployments` list, `common_to_all` flag, and the `instances`/`instance_count`
per finding. `--fail-on` gates over the merged union across all deployments;
`--select`, `--severity`, `--output`, `-j` and `-v` behave as in the
single-deployment aggregate.

The aggregate's uniform findings come from the `checks.py` registry directly.
The three analyses whose native result is not a registry `Finding` —
guarded-port deadlocks, async-queue priority inversions and re-queue drops, and
tainted-assert reachability — are mapped into findings by small adapters so they
rank and de-duplicate alongside the checks; their full detail stays in the
matching deep-dive subcommand. Analyses that need C++ call flow are skipped with
a note (not guessed) when it is unavailable, exactly as `fprime-topology-checks`
does.

The standalone `fprime-*-analyzer` / `fprime-topology-checks` entry points below
remain for back-compat, but `fprime-lint` is the primary interface.

### Rule codes and terse output

Every finding carries a stable `FTA-NNNNN` rule code. Reports are deliberately
terse: each finding is a headline plus bare data tokens, with no per-finding
prose. The headline reads

```
[SEV] FTA-NNNNN  <subject>  <short label>
```

and the "flavor" — what a severity verdict means and why a finding matters — is
stated once, in a legend at the top of the report, not repeated on every line.
An individual line is data you look up; the full description of any code is one
command away:

```bash
fprime-lint --explain FTA-30101   # prints the code's label and long description
```

Codes are grouped into per-analysis blocks by the leading digit (`FTA-1xxxx`
data-race, `FTA-2xxxx` guarded-port/sync-cycle, `FTA-3xxxx` assert, …), and each
distinct finding variant has its own code (an assert via byte stream, command
and parameter are three codes; a crossed-owner buffer and a buffer that cannot
leave are two). The `code` field is also emitted on every JSON finding. The full
registry (generated from `rules.py`):

<!-- BEGIN RULE REGISTRY -->
| Code | Label | Analysis |
| --- | --- | --- |
| `FTA-10101` | member data race | `data-race` |
| `FTA-10102` | latent race (unresolved) | `data-race` |
| `FTA-10201` | sync port multi-thread | `single-thread-port` |
| `FTA-20101` | ABBA deadlock | `guarded-port` |
| `FTA-20102` | self-deadlock | `guarded-port` |
| `FTA-20103` | lock-order ABBA | `guarded-port` |
| `FTA-20104` | atomic re-lock | `guarded-port` |
| `FTA-20201` | sync recursion (bounded) | `sync-cycle` |
| `FTA-30101` | assert via byte stream | `assert` |
| `FTA-30102` | assert via command | `assert` |
| `FTA-30103` | assert via parameter | `assert` |
| `FTA-30104` | assert via input | `assert` |
| `FTA-40101` | buffer crossed owner | `buffer-ownership` |
| `FTA-40102` | buffer cannot leave | `buffer-ownership` |
| `FTA-50101` | invokes unconnected port | `unconnected-port` |
| `FTA-50301` | command port unwired | `cmd-tlm-paths` |
| `FTA-50302` | time port unwired | `cmd-tlm-paths` |
| `FTA-50303` | event port unwired | `cmd-tlm-paths` |
| `FTA-50304` | telemetry port unwired | `cmd-tlm-paths` |
| `FTA-50401` | disconnected instance | `disconnected-instance` |
| `FTA-50402` | floating instance | `disconnected-instance` |
| `FTA-60101` | active unmonitored | `ping-coverage` |
| `FTA-60102` | queued unmonitored | `ping-coverage` |
| `FTA-60103` | vacuous ping | `ping-coverage` |
| `FTA-60104` | driver task unmonitored | `ping-coverage` |
| `FTA-60201` | FATAL path unreliable | `fatal-path` |
| `FTA-70101` | producer outranks drain | `async-queue` |
| `FTA-70102` | self re-queue drop | `async-queue` |
| `FTA-70201` | self-enqueue overflow | `queue-fanout` |
| `FTA-70202` | queue fan-out ratio | `queue-fanout` |
| `FTA-70301` | mutex priority spread | `priority-inversion-window` |
| `FTA-70401` | mutex across CPUs | `cpu-affinity` |
| `FTA-80101` | deep sync chain | `stack-depth` |
| `FTA-80201` | rate-group mutex sharing | `rate-group-mutexes` |
| `FTA-90101` | dead telemetry channel | `dead-telemetry` |
| `FTA-90102` | dead event | `dead-telemetry` |
| `FTA-90201` | undocumented param | `undocumented-interface` |
| `FTA-90202` | undocumented command | `undocumented-interface` |
| `FTA-90203` | undocumented telemetry | `undocumented-interface` |
| `FTA-90204` | undocumented event | `undocumented-interface` |
| `FTA-90301` | runtime heap allocation | `dynamic-allocation` |
| `FTA-90302` | init heap allocation | `dynamic-allocation` |
<!-- END RULE REGISTRY -->

### Quick start

Install the analyzer in your working environment. Each command accepts an
optional project or deployment source directory and defaults to the current
directory:

```bash
cd MyProject/MyDeployment
fprime-lint                 # every analysis, one ranked report
fprime-topology-checks      # or a single tool directly
```

The same analysis can be launched from elsewhere by naming the source
deployment:

```bash
fprime-topology-checks path/to/MyDeployment
```

The command identifies the deployment topology and runs an incremental
`fprime-util build` before analysis, so changed FPP and C++ inputs are generated
and built. It uses the nearest `.venv` at or above the selected deployment. A
project path must contain one deployment; when it contains several, run from
the deployment source directory you want to analyze — or name it with
`--deployment`:

```bash
fprime-topology-checks path/to/Project --deployment MyTopology
```

Auto-discovery keys off the `deployment topology` declaration introduced in FPP
3.3.0. On older projects (or any that declare a deployment with the plain
`topology NAME` form), pass `--deployment NAME` to select it explicitly.

Tab-completion, including `--deployment` names, is provided via
[argcomplete](https://kislyuk.github.io/argcomplete/). Enable it per command:

```bash
eval "$(register-python-argcomplete fprime-lint)"
eval "$(register-python-argcomplete fprime-guarded-port-analyzer)"
eval "$(register-python-argcomplete fprime-async-queue-analyzer)"
eval "$(register-python-argcomplete fprime-topology-checks)"
eval "$(register-python-argcomplete fprime-assert-analyzer)"
```

Add those lines to your shell rc file to make completion permanent, or run
`activate-global-python-argcomplete` once for all argcomplete-enabled commands.

C++ flow extraction uses all logical CPU cores. Pass `-j N` to cap the worker
count. Successful translation-unit results are cached privately; unchanged
deployments reuse the merged flow map, and partial changes reparse only affected
translation units.

### `guarded_port_analyzer.py` — deadlock detection

The lock-order graph's nodes are **all** the locks a synchronous chain can hold,
not just the implicit guarded-port mutex, and any cycle through them is a
deadlock. Four lock contexts are modeled:

* **guarded-port mutex** (`m_guardedPortMutex`) — every component instance owns
  one; the generated `*_handlerBase` locks it around the handler, so **every port
  the handler invokes is invoked with that mutex held**;
* **explicit `Os::Mutex` members** — from the extractor's `locks_taken`, held
  across the handler's synchronous subtree;
* **the parameter lock** (`m_paramLock`) — held across `parameterUpdated` /
  `parametersLoaded` (a hook calling out to a guarded port is an edge from it),
  and taken briefly by `paramGet_<NAME>` (a handler reading a parameter is an
  edge to it);
* **mutex-backed `Utils::Atomic` handles** — a call made while an `operator()` /
  `operator->` handle is alive runs with the atomic's mutex held.

The tool walks every lock-holding entry point, carrying the held-lock set, and
records each nested acquisition as a lock-order edge — the same relation a
runtime checker like lockdep learns. Cycles in that graph are reported:

| Finding | Meaning |
| --- | --- |
| `SELF_DEADLOCK` | One chain re-enters a guarded mutex it already holds. `Os::Mutex` is not recursive, so this hangs unconditionally. |
| `ABBA` | A guarded-port lock-order cycle two distinct **real threads** can drive in opposite orders, one taking A-then-B while the other takes B-then-A. |
| `LOCK_ORDER_ABBA` | The same, for a cycle that spans an explicit mutex, the parameter lock, or a `Utils::Atomic` handle — not only guarded-port mutexes. |
| `ATOMIC_REENTRANT` | One full-expression takes two locked handles on the same mutex-backed `Utils::Atomic` (or re-enters one while a handle is held), double-locking a non-recursive `Os::Mutex`. Hangs unconditionally, needs no second thread. |

A **real thread** (`<thread:…>`) is an active/queued instance's own thread, or a
thread a component spawns itself in C++ via `Os::Task` — a driver's read or
reconnect loop, which the FPP model cannot show. The C++ analysis recovers each
`Os::Task` routine and the output ports it drives, so the driver thread is
tracked from those ports onward (each task is its own thread — a socket driver's
read and reconnect loops are two). Unconnected ports are **not** threads: an
unconnected getter is dead or pulled by reference, so treating it as a hand-driven
thread only manufactures phantom hazards.

A cycle no two distinct real threads are known to drive in opposite orders — only
one thread reaches it, or its only other attribution is `<unknown>` — is latent
and **not reported**: it becomes a real ABBA only once a second thread reaches
either side.

Dispatch rules that drive the walk:

* **guarded** input — takes the target's mutex, chain continues on this thread
* **sync** input — takes no mutex, chain continues on this thread
* **async** input — message is queued and the caller's locks are released, so
  the chain **ends**

Commands are resolved per mnemonic, since `sync`/`guarded`/`async` is declared
per command rather than on the `command recv` port.

```bash
fprime-guarded-port-analyzer MyDeployment --fail-on error
```

Pass `--call-chains` to print, for each finding edge, the full call chain from
every driving thread's origin (an async input or an unconnected port) down to
the guarded entry — the piece that precedes the witness and shows *how* each
thread arrives at the lock. It is also emitted per edge in the JSON output.

### `async_queue_analyzer.py` — queue pressure and drain context

For every component queue, the analyzer reports which producers feed it, on
which threads, at what priorities, and how fast it would fill when the rate is
statically knowable. Standard F Prime rate-group frequencies are derived from
the deployment timer interval, `RateGroupDriver` divider configuration, topology
port indices, and C++ handler flow. It can render Markdown, JSON, and Mermaid
output.

Pass `--rates` to include the inferred frequency and queue-rate columns. Rate
inference requires no configuration file.

Priority inversion is reported two ways, which cover different things:

* **Producer above consumer** — a producer thread at a higher priority than the
  queue's drain thread. Classified per connection by
  `classify_priority_relation`, which also accounts for passive callers and the
  emit context.
* **Self re-queue drop** — a chain that returns to the queue it started on at a
  lower port priority, so the rest of an urgent chain waits behind everything
  queued above it. The per-connection classification cannot see this, because
  it spans a chain rather than one connection.

`TopologyGraph` supplies pattern-expanded connections, topology closure, port
aliases, imported subtopologies, and dispatch kinds. The libclang call-flow
analysis resolves producer calls through the C++ AST and follows helper calls
transitively. A guarded handler is treated like a synchronous handler for
priority purposes because it runs on the caller's thread.

### `checks.py` + `topology_checks.py` — the check registry

Fifteen analyses over the same graph, each a policy returning uniform findings.
`fprime-topology-checks --list-checks` names them. A check declares whether it
needs C++ call-flow analysis and is skipped with a note rather than reporting
on guesses.

| Check | Finds |
| --- | --- |
| `priority-inversion-window` | Spread of task priorities contending one mutex |
| `unconnected-port` | A reachable handler invokes an unconnected output port (asserts) |
| `disconnected-instance` | A would-assert handler that no real thread reaches (floating/unused) |
| `sync-cycle` | A cycle of sync ports — recursion bounded by a data condition, not deadlock |
| `ping-coverage` | Unmonitored threads, and pings that prove nothing |
| `data-race` | Members reached by two threads with an unsynchronized writer |
| `buffer-ownership` | Cross-pool buffer returns and leak sinks |
| `stack-depth` | Deepest synchronous chain per thread |
| `rate-group-mutexes` | A rate-group member whose mutex another thread also takes |
| `fatal-path` | A FATAL report that can be queued or dropped |
| `queue-fanout` | Fan-out onto a queue; error only for a provable self-enqueue |
| `cmd-tlm-paths` | Unwired command, time, event and telemetry ports |
| `cpu-affinity` | Mutexes contended across pinned CPUs |
| `dead-telemetry` | Declared channels never written and events never emitted |
| `undocumented-interface` | Params, commands, telemetry and events with no FPP `@` doc annotation |

### Data race detection

`data-race` answers "which threads reach this member, and does any of them
write it unsynchronized". It needs three facts the extractor records per
handler: which members it **reads**, which it **writes**, and which **lock**
members it takes.

Four access patterns are safe and are not reported:

* only one thread reaches the member;
* every access is a read;
* every accessor is a guarded port, serialized by the component mutex;
* every accessor takes a common lock member — a component that protects its own
  state with an explicit `Os::Mutex` is synchronized just as well, and without
  this the check reports every member such a component owns.

What remains is reported as one warning per member — no dual-writer/torn-read
split, because both are unsynchronized shared state and the fix is the same. The
report shows **who** touches the member: the accessing handlers grouped into
writers and readers, each with its dispatch kind and the threads that reach it.

The dedicated `fprime-data-race-analyzer` groups these by component type
(collapsing instances of one component with the same field), and `--call-chains`
prints, for each accessor, the full port call chain from every reaching thread's
origin down to the handler — the same tracing the deadlock analysis gives a lock,
so a surprising "reached by two threads" is auditable rather than a verdict.

### `assert_analyzer.py` — input-tainted assert reachability

A tripped `FW_ASSERT` calls the assert hook, which on flight hardware is a FATAL
and a reboot. So an assert whose condition an **external input** can falsify is
not a correctness bug but an availability (DoS) hazard: a crafted command, a
malformed frame, or an out-of-range parameter reboots the vehicle.

The extractor records, per handler, the `FW_ASSERT` sites whose condition
references one of the handler's **own parameters** — the external-input surface
(a command arg, a `Fw::Buffer`, an index/size). `fprime-assert-analyzer` joins
that with the topology to classify each by how the input arrives, ranked
unauthenticated-first:

| Source | Meaning | Severity |
| --- | --- | --- |
| `ByteStream` | A buffer/deframed-data handler whose port is reachable from an external-facing producer (deframer, byte-stream driver, com stub). An **unauthenticated** attacker can trip it. | error (external) / warning |
| `cmd` | A command handler (`cmd:<MNEMONIC>`). Trippable only over an **authenticated** command link. | warning |
| `input` | Any other reached input port carrying a tainted value. | warning (external) / info |

Each finding names the component, handler, `file:line`, the condition, the
tainted argument, the exposure, and the threads that reach it. Text, `--json`,
`--fail-on` and `--per-instance` work as in the other analyzers.

The taint heuristic is **direct parameter reference** only, kept deliberately
high-signal for v1. A value derived through a local (`frameSize = scanPos + 1`
off a buffer) is not tracked, so a buffer-derived assert can be missed; a
parameter-value assert inside `parameterUpdated` reads a local from
`paramGet_*`, not the handler's `id` argument, so param-set taint is
under-reported. Both are the safe direction — under-report, never a false FATAL
claim.

```bash
fprime-assert-analyzer MyDeployment --fail-on error
```

### `component_call_graph.py` — C++ handler → output port resolution

Builds a member-function call graph from `compile_commands.json` and computes,
for each handler, the transitive closure of what it calls and which output ports
those functions invoke:

```
bufferSendIn_handler
  -> BufferManager::returnBuffer                    (private helper)
    -> BufferManagerComponentBase::bufferDeallocate_out
      -> m_bufferDeallocate_OutputPort              (port invocation)
```

A port invocation is recognized from the generated `m_<port>_OutputPort` member
and from `<port>_out` invoker names, so telemetry, event, parameter and time
helpers resolve through the same closure without special-casing. The analyzer
commands invoke this engine automatically for the selected deployment.

**Strictness.** A handler containing a call libclang cannot resolve (through a
function pointer or a delegate) is marked `opaque`. Any unresolved handler —
opaque, absent, or a component missing from the C++ analysis — is a **hard
error**.
The analyses refuse to run rather than assume the handler calls every output
port.

That assumption is sound in the formal sense, but on a real deployment it makes
nearly every guarded component appear to reach nearly every other, so real
defects drown. Refusing to guess is the honest answer: it says the C++ analysis
did not cover this code, rather than printing a result built on a guess.

`--permissive` opts into the over-approximation deliberately. It is useful for a
worst-case sweep, not for reporting findings.

The C++ analysis must cover every component in the topology. The selected
deployment therefore needs to compile every component it instantiates.

A compilation database describes the whole project, while a deployment build
only autocodes the modules that deployment links. Sources for the rest are
listed and never generated, and implementation files that include their missing
generated header fail the same way. The extractor recognizes both and reports
them as skipped rather than as failures — they are components the deployment
does not instantiate. If one of them *is* instantiated, strict mode names it as
unresolved.

### `port_flow.py` — the shared engine

Answers one question for both analyses: *given component C entered at handler
P, which output ports can be invoked?* Sharing it means the
deadlock analysis and the priority analysis cannot disagree about what a handler
can reach, or about what "async" means.

### `topology_graph.py` — the tagged graph

One graph per topology, with every port tagged sync, guarded, or async, and
every traversal in the package going through `outward_hops` so no two analyses
can disagree about what "the calls out of a handler" means, or see them in a
different order.

### `cli.py` — shared entry-point plumbing

Every analyzer starts from an F Prime project or deployment source directory.
The shared CLI layer identifies the deployment, prepares its generated analysis
inputs, builds one `TopologyGraph`, and applies the same strictness rules to
unresolved handlers.

### Related: `priority_buffer_analyzer.py` (lives in fprime, not here)

fprime's own `cmake/autocoder/scripts/priority_buffer_analyzer.py` generates
`PriorityBufferSizes.hpp` for `Os::Generic::PriorityMemQueue`. It is
intra-component by construction — it sizes each priority level from the
component's own async ports and commands — so it needs no inter-handler C++ analysis and stays
where it is. See `Os/Generic/docs/sdd.md`.

## What is deliberately not modeled

* **User-written threads and callbacks.** Only F´ port calls are followed.
* **Runtime guards.** A handler that calls a port only under a condition the
  analysis cannot evaluate is treated as though it always does. This is why
  `unconnected-port` reports such a conditional call as a warning rather than an
  error: a data-condition guard — a flag only set when a feature is wired — is a
  common and legitimate reason for a reachable path never to be taken. An
  unconditional call (on every path) is the error tier; a handler no real thread
  reaches is not this check's concern at all and surfaces as
  `disconnected-instance`.
* **Run-time port routing.** A dispatcher's port array reaches every component,
  but one opcode routes to exactly one of them. Counts through a wide port array
  are upper bounds, which is why `queue-fanout` excludes them from its error
  tier.

## Suppressions

Both analyzers accept a suppression file for orderings enforced outside the
topology. Each entry hides a real edge, so keep them commented:

```
# fileUplink always takes bufferManager before tlmChan; enforced by review
myDeployment.fileUplink -> myDeployment.tlmChan
```

## Tests

```bash
uv sync --locked --extra test
FPRIME_ROOT=/path/to/fprime pytest
```

The suite covers synthetic topologies that pin down one dispatch rule at a
time, topologies built from **real F´ components** (`Svc.TlmChan`,
`Svc.BufferManager`, `Svc.EventManager`), the C++ extractor, an end-to-end case
where C++ call flow removes a false positive the topology alone reports, and
report rendering — including that two runs over one topology produce the same
bytes, which is what makes a checked-in baseline diffable — and the CLI paths a
user hits when something is wrong. Tests skip themselves when the FPP tool chain
or `libclang` is unavailable.

Lint settings live in `pyproject.toml`; the package is kept clean against them,
so `ruff check .` should pass before a push.
