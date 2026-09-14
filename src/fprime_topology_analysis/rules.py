#!/usr/bin/env python3
"""The rule-code registry - one stable code per finding type.

Every finding this package emits carries an ``FTA-NNNNN`` code. The code is the
stable handle a reader looks a finding up by; the long description lives here so
the reports themselves stay terse (a headline plus data tokens) and the "flavor"
- what a verdict means and why it matters - is stated once, per code.

Codes are grouped into per-analysis blocks by the leading digit so the range is
memorable:

* ``FTA-1xxxx`` data-race
* ``FTA-2xxxx`` guarded-port / sync-cycle
* ``FTA-3xxxx`` input-tainted assert
* ``FTA-4xxxx`` buffer-ownership
* ``FTA-5xxxx`` unconnected-port (both checks) / command-telemetry paths
* ``FTA-6xxxx`` ping-coverage / FATAL path
* ``FTA-7xxxx`` async-queue / queue-fan-out / priority-inversion / CPU affinity
* ``FTA-8xxxx`` stack-depth / rate-group mutexes
* ``FTA-9xxxx`` dead telemetry and events / undocumented interface / dynamic
  (heap) allocation

Within a block the middle two digits identify the analysis and the last two the
finding variant, so ``FTA-30101`` is the first (byte-stream) variant of the
first assert-block analysis.
"""

from dataclasses import dataclass
from typing import Dict, Iterable, List

# ----------------------------------------------------------------------
# Code constants - reference these, never a bare "FTA-..." literal, so a
# renumbering is a one-line change and a typo is a NameError, not a silent miss.
# ----------------------------------------------------------------------

# FTA-1xxxx  data-race
FTA_DATA_RACE = "FTA-10101"
# A member reached by one real thread and a guarded/sync accessor reached only by
# an unattributed (<unknown>) thread - a latent race if that resolves to a
# distinct second thread. Surfaced at INFO so it is not silently dropped, without
# joining the proven-race WARNING pile.
FTA_DATA_RACE_LATENT = "FTA-10102"
FTA_SINGLE_THREAD_PORT = "FTA-10201"

# FTA-2xxxx  guarded-port / sync-cycle
FTA_GUARDED_ABBA = "FTA-20101"
FTA_GUARDED_SELF = "FTA-20102"
# A lock-order cycle spanning more than the guarded-port mutex - it involves at
# least one explicit Os::Mutex, the parameter lock, or a Utils::Atomic handle.
FTA_LOCK_ORDER_ABBA = "FTA-20103"
# A single full-expression double-locks one non-recursive mutex-backed atomic.
FTA_ATOMIC_REENTRANT = "FTA-20104"
FTA_SYNC_CYCLE = "FTA-20201"

# FTA-3xxxx  input-tainted assert (one code per taint source)
FTA_ASSERT_BYTESTREAM = "FTA-30101"
FTA_ASSERT_CMD = "FTA-30102"
FTA_ASSERT_PARAM = "FTA-30103"
FTA_ASSERT_INPUT = "FTA-30104"

# FTA-4xxxx  buffer-ownership
FTA_BUFFER_CROSSED = "FTA-40101"
FTA_BUFFER_CANNOT_LEAVE = "FTA-40102"

# FTA-5xxxx  unconnected-port / command-telemetry paths / disconnected instance
FTA_UNCONNECTED_REACHABLE = "FTA-50101"
FTA_CMD_PORT_UNWIRED = "FTA-50301"
FTA_TIME_PORT_UNWIRED = "FTA-50302"
FTA_EVENT_PORT_UNWIRED = "FTA-50303"
FTA_TLM_PORT_UNWIRED = "FTA-50304"
FTA_DISCONNECTED_INSTANCE = "FTA-50401"
# An instance no thread of control reaches on any input, and not a thread itself.
FTA_FLOATING_INSTANCE = "FTA-50402"

# FTA-6xxxx  ping-coverage / FATAL path
FTA_PING_ACTIVE_UNMONITORED = "FTA-60101"
FTA_PING_QUEUED_UNMONITORED = "FTA-60102"
FTA_PING_VACUOUS = "FTA-60103"
# A passive component with its own Os::Task loop (a driver thread) that no ping
# reaches - its read/reconnect thread can wedge unnoticed.
FTA_PING_TASK_UNMONITORED = "FTA-60104"
FTA_FATAL_PATH = "FTA-60201"

# FTA-7xxxx  async-queue / queue-fan-out / priority-inversion / CPU affinity
FTA_ASYNC_PRODUCER_OUTRANKS = "FTA-70101"
FTA_ASYNC_REQUEUE_DROP = "FTA-70102"
FTA_QUEUE_SELF_ENQUEUE = "FTA-70201"
FTA_QUEUE_FANOUT = "FTA-70202"
FTA_PRIORITY_WINDOW = "FTA-70301"
FTA_CPU_AFFINITY = "FTA-70401"

# FTA-8xxxx  stack-depth / rate-group mutexes
FTA_STACK_DEPTH = "FTA-80101"
FTA_RATE_GROUP_MUTEX = "FTA-80201"

# FTA-9xxxx  dead telemetry and events (901xx) / undocumented interface (902xx) /
# dynamic (heap) allocation (903xx)
FTA_DEAD_CHANNEL = "FTA-90101"
FTA_DEAD_EVENT = "FTA-90102"
FTA_UNDOCUMENTED_PARAM = "FTA-90201"
FTA_UNDOCUMENTED_COMMAND = "FTA-90202"
FTA_UNDOCUMENTED_TELEMETRY = "FTA-90203"
FTA_UNDOCUMENTED_EVENT = "FTA-90204"
# A heap allocation reached on a runtime path (a handler / task and its callees).
FTA_DYNAMIC_ALLOC_RUNTIME = "FTA-90301"
# A heap allocation only in a constructor / init* / configure* context.
FTA_DYNAMIC_ALLOC_INIT = "FTA-90302"


@dataclass(frozen=True)
class Rule:
    """One finding type: a stable code, a terse label, the flavor, its analysis."""

    code: str
    #: <= 4 words, shown on the finding headline
    label: str
    #: The "flavor" - what the verdict means and why it matters. Stated here once
    #: (surfaced by ``--explain``) so per-finding output stays data-only.
    description: str
    #: The analysis id that emits it (matches the check/adapter id).
    analysis: str


def _r(code: str, label: str, analysis: str, description: str) -> Rule:
    assert len(label.split()) <= 4, f"{code} label must be <= 4 words: {label!r}"
    return Rule(code, label, description, analysis)


#: Every rule, keyed by code. The single source of truth for labels and flavor.
RULES: Dict[str, Rule] = {
    rule.code: rule
    for rule in (
        _r(
            FTA_DATA_RACE,
            "member data race",
            "data-race",
            "A component member is reached by two or more distinct real threads "
            "with at least one unsynchronized writer, and nothing (a common lock, "
            "the component mutex, or an all-async serialization) already orders "
            "them. Concurrent read/write of the same field is a torn read or lost "
            "update. There is no dual-writer/torn-read split - both are the same "
            "unsynchronized shared state and take the same fix.",
        ),
        _r(
            FTA_DATA_RACE_LATENT,
            "latent race (unresolved)",
            "data-race",
            "A component member is reached by one real thread and by a guarded/sync "
            "accessor (typically a guarded getter) that no thread origin accounts "
            "for - it resolves only to <unknown>. If that unattributed caller is a "
            "genuine second thread, this is a real data race; the tool cannot "
            "prove the second thread here, so it is surfaced at INFO ('latent - "
            "thread unresolved') rather than promoted to the proven-race WARNING. "
            "It exists so a real hazard whose second thread is unattributed is not "
            "silently dropped by the two-distinct-real-threads gate, without "
            "re-introducing the false-positive flood that counting <unknown> as a "
            "thread once caused.",
        ),
        _r(
            FTA_SINGLE_THREAD_PORT,
            "sync port multi-thread",
            "single-thread-port",
            "A sync input port a maintainer marked `# fprime-lint single-thread` - "
            "asserting a single-caller contract - is reached by two or more "
            "distinct real threads. The generated sync handler runs on its "
            "caller's thread, so multiple callers on different threads run it "
            "concurrently with no queue or mutex to serialize them, breaking the "
            "contract the port relies on (the Svc.Framer.dataIn single-caller "
            "case). The directive is a plain `#` comment the fpp compiler ignores; "
            "only fprime-lint reads it, and on an interface port it applies to "
            "every component that imports the interface.",
        ),
        _r(
            FTA_GUARDED_ABBA,
            "ABBA deadlock",
            "guarded-port",
            "A guarded-port lock-order cycle two distinct real threads can drive "
            "in opposite orders: one takes A-then-B while the other takes "
            "B-then-A, so the chains can wedge against each other. Every port a "
            "guarded handler invokes synchronously runs with that component's "
            "mutex held, which is how the second mutex nests.",
        ),
        _r(
            FTA_GUARDED_SELF,
            "self-deadlock",
            "guarded-port",
            "One synchronous chain re-enters a guarded mutex it already holds. "
            "Os::Mutex is not recursive, so this hangs unconditionally the moment "
            "the chain is taken - it needs no second thread.",
        ),
        _r(
            FTA_LOCK_ORDER_ABBA,
            "lock-order ABBA",
            "guarded-port",
            "A lock-order cycle two distinct real threads can drive in opposite "
            "orders, spanning more than the guarded-port mutex: at least one node "
            "is an explicit Os::Mutex member, the parameter framework lock "
            "(m_paramLock, held across parameterUpdated / parametersLoaded), or a "
            "mutex-backed Utils::Atomic handle held across a call. The lock-order "
            "graph models all of these as nodes, and any cycle through them is a "
            "deadlock exactly as a guarded-port ABBA is.",
        ),
        _r(
            FTA_ATOMIC_REENTRANT,
            "atomic re-lock",
            "guarded-port",
            "One full-expression takes two locked handles (operator-> / operator()) "
            "on the same mutex-backed Utils::Atomic, or re-enters one while a bound "
            "handle is still alive. The second acquisition re-locks a non-recursive "
            "Os::Mutex the first already holds, so it self-deadlocks unconditionally "
            "the moment the statement runs - it needs no second thread.",
        ),
        _r(
            FTA_SYNC_CYCLE,
            "sync recursion (bounded)",
            "sync-cycle",
            "A cycle of purely synchronous ports calling each other. No mutex is "
            "taken, so it is not a deadlock; each traversal recurses on a fixed "
            "stack. This is bounded, not unconditionally unbounded, when the loop "
            "terminates on a data condition - the AOS framer, for instance, stops "
            "once the outstanding packet is fully framed (bounded by "
            "frames-per-packet). It is unbounded only if no data condition ever "
            "ends the chain. A guarded hop in the cycle would make it the deadlock "
            "analyzer's business instead, so those are excluded here.",
        ),
        _r(
            FTA_ASSERT_BYTESTREAM,
            "assert via byte stream",
            "assert",
            "An FW_ASSERT whose condition an external byte stream / buffer input "
            "can falsify. A tripped assert calls the assert hook, which on flight "
            "hardware is a FATAL and a reboot, so this is an availability (DoS) "
            "hazard, not a correctness bug. Byte-stream taint is the worst case: "
            "when the port is reachable from an external-facing producer "
            "(deframer, byte-stream driver, com stub), an UNAUTHENTICATED "
            "attacker can trip it (error); otherwise a warning.",
        ),
        _r(
            FTA_ASSERT_CMD,
            "assert via command",
            "assert",
            "An FW_ASSERT whose condition a command argument can falsify. A "
            "tripped assert reboots the FSW, so a crafted command is an "
            "availability hazard - but only over an authenticated command link, "
            "so it ranks below unauthenticated byte-stream taint.",
        ),
        _r(
            FTA_ASSERT_PARAM,
            "assert via parameter",
            "assert",
            "An FW_ASSERT whose condition an out-of-range parameter value can "
            "falsify. A tripped assert reboots the FSW; parameters are set over an "
            "authenticated link, so this is a warning.",
        ),
        _r(
            FTA_ASSERT_INPUT,
            "assert via input",
            "assert",
            "An FW_ASSERT whose condition some other tainted input argument can "
            "falsify. A warning when the port traces to an external driver, "
            "otherwise informational (internal input only).",
        ),
        _r(
            FTA_BUFFER_CROSSED,
            "buffer crossed owner",
            "buffer-ownership",
            "A component allocates buffers from one manager but returns them to a "
            "different manager. A buffer manager asserts on a buffer it did not "
            "hand out, so the mismatched return trips a FATAL.",
        ),
        _r(
            FTA_BUFFER_CANNOT_LEAVE,
            "buffer cannot leave",
            "buffer-ownership",
            "A component receives buffers on a Fw.BufferSend input but declares no "
            "Fw.BufferSend output and is not itself a manager (it serves no "
            "Fw.BufferGet). A buffer that arrives here can never be forwarded or "
            "freed - it leaks.",
        ),
        _r(
            FTA_UNCONNECTED_REACHABLE,
            "invokes unconnected port",
            "unconnected-port",
            "A reachable handler invokes an output port nothing is wired to, and "
            "calling an unconnected output port asserts (a FATAL/reboot on flight "
            "hardware). Severity reflects certainty under one code: ERROR when the "
            "call is unconditional - on every path through the handler, so it "
            "asserts every time the handler runs; WARNING when only conditionally "
            "reachable - a data-condition guard (a flag set only when the feature "
            "is wired) is a common, legitimate reason the path is never taken, so "
            "it is a hazard, not a claim. The handler's own input port must be "
            "reached by at least one real thread; an unreached handler cannot "
            "assert and is reported as a disconnected instance (FTA-50401) instead.",
        ),
        _r(
            FTA_CMD_PORT_UNWIRED,
            "command port unwired",
            "cmd-tlm-paths",
            "A component defines commands but its command port is not connected to "
            "a dispatcher, so none of its commands can ever be sent. fpp-check "
            "does not require this wiring; a deployment does.",
        ),
        _r(
            FTA_TIME_PORT_UNWIRED,
            "time port unwired",
            "cmd-tlm-paths",
            "A component's Fw.Time output is unconnected, so every event and "
            "channel it emits is timestamped zero. A warning: the data still "
            "flows, but its timestamps are useless.",
        ),
        _r(
            FTA_EVENT_PORT_UNWIRED,
            "event port unwired",
            "cmd-tlm-paths",
            "A component's event (Fw.Log) output is unconnected, so its events go "
            "nowhere and never reach the ground.",
        ),
        _r(
            FTA_TLM_PORT_UNWIRED,
            "telemetry port unwired",
            "cmd-tlm-paths",
            "A component's telemetry (Fw.Tlm) output is unconnected, so its "
            "channels go nowhere and never reach the ground.",
        ),
        _r(
            FTA_DISCONNECTED_INSTANCE,
            "disconnected instance",
            "disconnected-instance",
            "A component instance has an input-port handler that would invoke an "
            "unconnected output port, but that input port is reached by no real "
            "thread - nothing in this deployment drives it. The handler never "
            "runs, so it cannot assert; the instance is floating/unused for that "
            "path (e.g. a biquad whose getFilteredSignal port is wired nowhere "
            "because only its push port is used). Informational: not a crash, but "
            "a sign of dead wiring or an instance included but not connected.",
        ),
        _r(
            FTA_FLOATING_INSTANCE,
            "floating instance",
            "disconnected-instance",
            "A component instance has no thread of its own and no real thread "
            "reaches any of its input ports, so nothing in this deployment drives "
            "it. Unlike FTA-50401 it need not invoke any unconnected output - it is "
            "simply inert: a 0-output-port provider nothing calls (posixTime, "
            "staticMemory reached only at init) or a fully-connected-but-idle "
            "instance. Informational: dead wiring or an instance included but never "
            "exercised, not a crash.",
        ),
        _r(
            FTA_PING_ACTIVE_UNMONITORED,
            "active unmonitored",
            "ping-coverage",
            "No health ping reaches this active component, so a wedged thread goes "
            "unnoticed by the health monitor.",
        ),
        _r(
            FTA_PING_TASK_UNMONITORED,
            "driver task unmonitored",
            "ping-coverage",
            "A passive component spawns its own Os::Task loop (a driver's "
            "read/reconnect thread, recovered from the C++ - the FPP kind is "
            "passive, so the FPP-only view misses it) and no health ping reaches "
            "it. That thread is a real thread of control: it can wedge blocked in "
            "recvfrom/::read or spin in a reconnect retry, and nothing times it "
            "out. Warning, like an unmonitored active component.",
        ),
        _r(
            FTA_PING_QUEUED_UNMONITORED,
            "queued unmonitored",
            "ping-coverage",
            "No health ping reaches this queued component, so a stalled queue "
            "drain goes unnoticed. Informational: a queued component has no thread "
            "of its own, so the risk is lower than for an active one.",
        ),
        _r(
            FTA_PING_VACUOUS,
            "vacuous ping",
            "ping-coverage",
            "The health ping port is sync/guarded, not async, so it is answered on "
            "the pinger's own thread. It proves nothing about the pinged "
            "component's thread or queue while still reporting healthy - a "
            "false sense of liveness.",
        ),
        _r(
            FTA_FATAL_PATH,
            "FATAL path unreliable",
            "fatal-path",
            "A component emits a FATAL event, but its reporting path can queue the "
            "report behind other work or drop it under load before it leaves the "
            "vehicle - so the one event that most needs to be seen may not be.",
        ),
        _r(
            FTA_ASYNC_PRODUCER_OUTRANKS,
            "producer outranks drain",
            "async-queue",
            "A producer feeds an async queue on a thread that outranks the queue's "
            "drain thread, so the producer can enqueue faster than the drain "
            "empties and outrun it. An active producer above the drain is the "
            "clear inversion; a queued producer above it is softer.",
        ),
        _r(
            FTA_ASYNC_REQUEUE_DROP,
            "self re-queue drop",
            "async-queue",
            "Work arriving at a high-priority port is re-queued onto a "
            "lower-priority port of the same component, so the rest of an urgent "
            "chain waits behind everything already queued above the lower "
            "priority, on the same queue.",
        ),
        _r(
            FTA_QUEUE_SELF_ENQUEUE,
            "self-enqueue overflow",
            "queue-fanout",
            "One message on a port enqueues more messages back onto the same "
            "component's own queue than the queue can hold. The thread is inside "
            "the handler, so nothing drains them meanwhile; under the assert "
            "policy the overflow is a FATAL. This is a proof, not a ratio.",
        ),
        _r(
            FTA_QUEUE_FANOUT,
            "queue fan-out ratio",
            "queue-fanout",
            "One stimulus fans out to more messages onto another component's queue "
            "than that queue holds. The target drains on its own thread "
            "concurrently, so this is an amplification ratio to weigh, not a proof "
            "of overflow. Counts through a run-time-routed port array are upper "
            "bounds - only one array entry actually fires.",
        ),
        _r(
            FTA_PRIORITY_WINDOW,
            "mutex priority spread",
            "priority-inversion-window",
            "One instance's mutex is taken by threads spanning a wide range of "
            "task priorities. While the lowest-priority holder is in the critical "
            "section, the highest-priority waiter is blocked. This is BOUNDED when "
            "the OS mutex uses priority inheritance - F' Os/Posix/Mutex.cpp sets "
            "PTHREAD_PRIO_INHERIT, so the wait is bounded by one critical-section "
            "length, not unbounded. The tool now detects the linked Os mutex "
            "protocol from the build: when priority inheritance is in effect every "
            "spread is INFO (context, not a defect); WARNING is reserved for an Os "
            "layer that does not inherit, or one the build did not let us "
            "determine.",
        ),
        _r(
            FTA_CPU_AFFINITY,
            "mutex across CPUs",
            "cpu-affinity",
            "An instance's mutex is contended by threads pinned to different CPUs, "
            "which execute in genuine parallel, so any lock-order finding on it is "
            "more likely to be hit. The asymmetry matters: same-CPU threads still "
            "interleave by preemption, so affinity only raises confidence, never "
            "lowers it.",
        ),
        _r(
            FTA_STACK_DEPTH,
            "deep sync chain",
            "stack-depth",
            "A long synchronous call chain runs to completion on one thread's "
            "stack each time it is entered. Every component in the chain adds its "
            "frames to the same declared stack; a deep chain is worth checking "
            "against the stack size.",
        ),
        _r(
            FTA_RATE_GROUP_MUTEX,
            "rate-group mutex sharing",
            "rate-group-mutexes",
            "A rate-group member is scheduled through a guarded port, so the cycle "
            "takes that member's mutex, and another thread also takes the same "
            "mutex. The other thread can hold it when the cycle runs, stalling the "
            "rate group past its budget. When the linked Os mutex inherits priority "
            "the stall is bounded to one critical section, so this is a WARNING "
            "only when that section itself is long - blocking file I/O (a blocking "
            "third-party library call) blows the budget even bounded - and INFO "
            "for a trivial getter / param-set. Without priority inheritance the "
            "stall is unbounded and every case is a WARNING.",
        ),
        _r(
            FTA_DEAD_CHANNEL,
            "dead telemetry channel",
            "dead-telemetry",
            "A component declares a telemetry channel, but nothing calls its "
            "tlmWrite_ anywhere in the C++. The channel is in the dictionary yet "
            "never populated, so ground sees a value that never updates - a latent "
            "defect, not a crash.",
        ),
        _r(
            FTA_DEAD_EVENT,
            "dead event",
            "dead-telemetry",
            "A component declares an event, but nothing logs it anywhere in the "
            "C++. The event is in the dictionary yet can never fire.",
        ),
        _r(
            FTA_UNDOCUMENTED_PARAM,
            "undocumented param",
            "undocumented-interface",
            "A component parameter carries no FPP `@` doc annotation, so it reaches "
            "the dictionary and the ground with no description. Documentation "
            "hygiene, not a runtime defect - informational. Reported once per "
            "component type, since the annotation is shared by every instance.",
        ),
        _r(
            FTA_UNDOCUMENTED_COMMAND,
            "undocumented command",
            "undocumented-interface",
            "A component command carries no FPP `@` doc annotation. Only "
            "user-declared commands are checked; auto-generated parameter set/save "
            "commands inherit the parameter's annotation and are covered by the "
            "parameter finding instead. Informational; reported per component type.",
        ),
        _r(
            FTA_UNDOCUMENTED_TELEMETRY,
            "undocumented telemetry",
            "undocumented-interface",
            "A telemetry channel carries no FPP `@` doc annotation, so the channel "
            "reaches the dictionary with no description of what it measures. "
            "Informational; reported once per component type.",
        ),
        _r(
            FTA_UNDOCUMENTED_EVENT,
            "undocumented event",
            "undocumented-interface",
            "An event carries no FPP `@` doc annotation, so the event reaches the "
            "dictionary with no description of what it signifies. Informational; "
            "reported once per component type.",
        ),
        _r(
            FTA_DYNAMIC_ALLOC_RUNTIME,
            "runtime heap allocation",
            "dynamic-allocation",
            "A component reaches a dynamic (heap) allocation on a runtime path - a "
            "port/command handler, a parameter hook, or a spawned task, and their "
            "transitive callees. Flight software generally forbids heap allocation "
            "after initialization: a runtime new/delete/malloc/free/make_unique can "
            "fragment or exhaust the heap over a long mission, and allocation "
            "latency/failure is unbounded and hard to test. The message names the "
            "allocation kind and the file:line; the subject is "
            "`<ComponentType>.<method>`. Detected structurally in the C++ "
            "(CXXNewExpr/CXXDeleteExpr, the C allocator free functions, and "
            "std::make_unique / std::make_shared); placement-new (`new (buf) T`) is "
            "in-place construction, not a heap allocation, and is not flagged.",
        ),
        _r(
            FTA_DYNAMIC_ALLOC_INIT,
            "init heap allocation",
            "dynamic-allocation",
            "A dynamic (heap) allocation reached only from a constructor / init* / "
            "configure* context - never from a runtime handler, task or their "
            "callees. Topology setup legitimately allocates once at initialization "
            "(buffer pools, work queues), so this is informational, not a hazard - "
            "surfaced so an allocation that later becomes reachable at runtime does "
            "not go unnoticed. Same detection as the runtime variant (FTA-90301); "
            "only the reaching context differs.",
        ),
    )
}


def rule(code: str) -> Rule:
    """The rule for a code, or raise KeyError for an unknown one."""
    return RULES[code]


def label(code: str) -> str:
    """The terse headline label for a code, or "" when the code is unknown/blank."""
    found = RULES.get(code)
    return found.label if found else ""


def explain(code: str) -> str:
    """The full ``--explain`` text for a code.

    Raises:
        KeyError: if the code is not in the registry.
    """
    found = RULES[code]
    return (
        f"{found.code}  {found.label}   [{found.analysis}]\n\n{found.description}"
    )


def headline(severity: str, code: str, subject: str, suffix: str = "") -> str:
    """The terse finding headline: ``[SEV] FTA-NNNNN  subject  <label>  <suffix>``.

    The label is looked up from the registry so it is never out of sync with the
    code. An empty code/label (e.g. a raw synthetic finding) degrades gracefully
    to ``[SEV] subject``, so this stays a drop-in for the old headline.
    """
    # One space after the severity tag, two between code / subject / label, so a
    # bare (codeless) finding reads exactly like the old "[SEV] subject" line.
    body = "  ".join(part for part in (code, subject, label(code)) if part)
    line = f"[{severity}] {body}"
    return f"{line}  {suffix}" if suffix else line


def legend(codes: Iterable[str]) -> List[str]:
    """The top-of-report legend: what a severity verdict means, which codes appear,
    and the ``--explain`` hint. Individual finding lines are data to look up here."""
    seen = sorted({code for code in codes if code in RULES})
    lines = [
        "Legend:",
        "  [ERROR]    proven or unconditional on the reaching path",
        "  [WARNING]  a real hazard, not proven to fire on every run",
        "  [INFO]     context to weigh; not a defect on its own",
    ]
    if seen:
        lines.append("  Codes in this report:")
        lines.extend(f"    {code}  {RULES[code].label}" for code in seen)
    lines.append(
        "  Explain any code:  fprime-lint --explain FTA-NNNNN"
    )
    return lines


def registry_markdown() -> str:
    """The rule registry as a Markdown table, for the generated README section."""
    lines = [
        "| Code | Label | Analysis |",
        "| --- | --- | --- |",
    ]
    lines.extend(
        f"| `{rule.code}` | {rule.label} | `{rule.analysis}` |"
        for rule in sorted(RULES.values(), key=lambda r: r.code)
    )
    return "\n".join(lines)
