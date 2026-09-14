#!/usr/bin/env python3
"""
Component Call Graph Extractor

Extracts, for every F' component implementation, the set of output ports each
input-port (or command) handler can actually invoke.

The FPP topology says which output port is wired to which input port, and which
input ports take the guarded mutex. It does not say which output ports a given
handler calls - that lives in the C++ implementation, behind ordinary member
calls. Without it, any topology-level analysis has to assume every handler may
call every output port, which is sound but very imprecise.

This tool closes that gap. For each translation unit in ``compile_commands.json``
it builds a call graph over member functions, then computes, for each handler,
the transitive closure of the functions it calls and the output ports those
functions invoke:

    bufferSendIn_handler
      -> BufferManager::returnBuffer            (private helper)
        -> BufferManagerComponentBase::bufferDeallocate_out
          -> m_bufferDeallocate_OutputPort      (port invocation)

An output port invocation is recognized two ways: a reference to the generated
``m_<port>_OutputPort`` member, and a call to a generated ``<port>_out`` method.
Telemetry, event, parameter and time helpers resolve through the same closure
once the generated ``*ComponentAc.cpp`` is parsed, since those helpers are just
member functions that touch the corresponding special port member.

Soundness: a handler that makes a call libclang cannot resolve (a call through a
function pointer or a delegate) is marked ``opaque``. Consumers must fall back to
the conservative "may call any output port" assumption for opaque handlers
rather than trusting a partial answer.
"""

import glob
import hashlib
import json
import logging
import multiprocessing
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from contextlib import suppress
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field

from tqdm import tqdm

logger = logging.getLogger(__name__)

# v2 adds per-component `tasks` (Os::Task threads a component spawns itself).
# v3 adds per-handler `input_asserts` (FW_ASSERT sites tainted by a handler arg).
# v4 adds per-handler `tlm_writes`/`events_emitted` (declared-but-dead detection).
# v5 reworks `input_asserts` from source-token matching to clang decl/type taint,
# and adds a resolved `source` per assert (bytestream/param/input).
# v6 adds per-handler `looped_ports`, and the parameter hooks (parameterUpdated /
# parametersLoaded) as handlers keyed `param:updated` / `param:loaded`.
# v7 adds per-handler lock-context facts (reads_param / atomic_scoped_ports /
# atomic_reentrant); kept in sync with port_flow.FLOW_FORMAT_VERSION.
# v8 adds `allocations`: per-handler the heap-allocation sites reachable in its
# call closure (runtime hazards), a whole-component `allocations` aggregate, and
# per-task `allocations`.
# v9 rebuilds the lock facts as one held-lock model: `scoped_ports` (generalized
# from the old atomic-only `atomic_scoped_ports` to every lock kind, keyed by lock
# id - the deadlock lock-order edges), `scoped_calls`, `held_locks` (the lock ids
# a handler holds while touching state - the data-race coordination set) and
# `nested_locks`. m_paramLock is modeled as leaf-only (never held across
# parameterUpdated).
# v10 adds a top-level `priority_inheritance` (whether the linked Os mutex sets
# PTHREAD_PRIO_INHERIT) and a per-handler `blocking_calls` facet (blocking I/O in
# the closure); destructors are walked so their allocation sites are captured.
# v11 attributes each tlmWrite_/log_ emit to the DECLARING component (the callee's
# semantic_parent, its <Component>ComponentBase) as well as the lexical class, so
# the whole-component `tlm_writes`/`events_emitted` aggregate credits an emit made
# through a delegate's component back-pointer (m_cfdpManager->log_...) to the
# declaring component - fixing the dead-telemetry/event misattribution.
FLOW_FORMAT_VERSION = 11
# Bumped to 7: MethodInfo gained tlm_writes_owner / events_emitted_owner (the
# declaring-component emit attribution), so a cached unit must be re-extracted to
# populate them.
UNIT_CACHE_VERSION = 7

# Generated naming conventions used to recognize port invocations
OUTPUT_PORT_MEMBER_RE = re.compile(r"^m_(?P<port>\w+)_OutputPort$")
OUTPUT_INVOKER_RE = re.compile(r"^(?P<port>\w+)_out$")
# Guard a handler uses before invoking an optional output port. Calling an
# unconnected output port asserts, so a guarded call is not a defect - UNLESS the
# isConnected test is itself a FW_ASSERT condition, where it is the reboot trigger.
IS_CONNECTED_RE = re.compile(r"^isConnected_(?P<port>\w+)_OutputPort$")
# Same call matched anywhere inside a FW_ASSERT condition (not anchored), so an
# asserted-connected port can be told apart from an if/?:-gating one.
IS_CONNECTED_CALL_RE = re.compile(r"\bisConnected_(?P<port>\w+)_OutputPort\b")
# Generated event helpers name both the severity they log at and the event.
# Match the severity against the known set (not a greedy [A-Z_]+): otherwise a
# WARNING_HI event is split as severity "WARNING", event "HI_<name>", so the
# event name - which the dead-event check compares against the FPP declaration -
# would be wrong. Order does not matter here: no severity is a prefix of another.
EVENT_SEVERITIES = (
    "ACTIVITY_HI",
    "ACTIVITY_LO",
    "WARNING_HI",
    "WARNING_LO",
    "COMMAND",
    "DIAGNOSTIC",
    "FATAL",
)
EVENT_HELPER_RE = re.compile(
    r"^log_(?P<severity>" + "|".join(EVENT_SEVERITIES) + r")_(?P<event>\w+)$"
)
# Generated telemetry helper: tlmWrite_<Channel>. A declared channel no handler
# ever writes is dead telemetry (ground sees a value that never updates).
TLM_WRITE_RE = re.compile(r"^tlmWrite_(?P<channel>\w+)$")
# A handler that trampolines onto its own thread: it hands work to one of the
# component's internal (queued) ports via <port>_internalInterfaceInvoke. The
# sync handler and the internal handler then run the same body on different
# threads by mode, never both - so their thread attribution must be collapsed.
INTERNAL_INVOKER_RE = re.compile(r"^(?P<port>\w+)_internalInterfaceInvoke$")

# Handler naming conventions used to recognize entry points. An internal port's
# handler is generated as <port>_internalInterfaceHandler, not <port>_handler.
PORT_HANDLER_RE = re.compile(r"^(?P<port>\w+)_handler$")
INTERNAL_HANDLER_RE = re.compile(r"^(?P<port>\w+)_internalInterfaceHandler$")
# Parameter framework hooks. Not typed input ports, but reached from the
# auto-generated SET_<PARAM>/SAVE_<PARAM> command path (parameterUpdated) and at
# load (parametersLoaded), so their member accesses run on a real thread just
# like a handler's. Recorded as handlers under these entry keys so the data-race
# check can attribute them to the parameter-set command thread.
PARAM_HOOK_ENTRIES = {
    "parameterUpdated": "param:updated",
    "parametersLoaded": "param:loaded",
}
CMD_HANDLER_RE = re.compile(r"^(?P<cmd>\w+)_cmdHandler$")

# Generated base classes are named <Component>ComponentBase
COMPONENT_BASE_SUFFIX = "ComponentBase"

# Compilers used to probe for default system include paths, in order
SYSTEM_INCLUDE_PROBES = (("g++", "c++"), ("clang++", "c++"), ("cc", "c"))

# A compilation database describes the whole project, but a deployment build
# only autocodes the modules that deployment actually links. Sources for the
# rest are listed and never generated, and implementation files that include
# their missing generated header fail the same way. Neither is a defect in the
# extraction, so they are counted separately from real failures.
MISSING_AUTOCODE_RE = re.compile(r"'([\w/.-]*Ac\.hpp)' file not found")

# A mutex/lock-typed member is synchronization, not a race field - any scope.
LOCK_TYPE_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (r"(?i)mutex", r"(?i)scope_?lock", r"(?i)lock_?guard")
)
# An RAII lock LOCAL (Os::ScopeLock / std::lock_guard / std::unique_lock) holds
# its mutex for the extent of the enclosing block. Distinct from LOCK_TYPE_PATTERNS
# (which also flags a bare Mutex member): this matches only the scoped guard type.
SCOPELOCK_TYPE_RE = re.compile(r"(?i)scope_?lock|lock_?guard|unique_lock")
# Atomic, lock-free, condvar and semaphore members are self-synchronized - any
# scope. The "<" on atomic keeps it off same-prefixed non-atomics (AtomicQueue).
ATOMIC_TYPE_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"(?i)atomic<",
        r"(?i)lock.?free",
        r"(?i)cached.?latest",
        r"(?i)condition_?variable",
        r"(?i)semaphore",
        r"pthread_cond_t",
    )
)

# Held-lock model. Every lock a handler can hold is recorded with a real held
# SPAN and a resolved IDENTITY, so both the data-race and deadlock checks query
# one model instead of re-deriving lock context per case. The identity is a
# component-relative string the consumers compare:
#   "<guarded>"          the component's guarded-port mutex (m_guardedPortMutex),
#                        held by this->lock()..this->unLock() and, at the topology
#                        level, across a guarded input-port handler's whole body.
#   "mutex:<Owner::m>"   an explicit Os::Mutex member (Os::ScopeLock, m.lock()..
#                        m.unLock()), held over its real lexical extent.
#   "atomic:<Owner::m>"  a mutex-backed Utils::Atomic handle, held for the
#                        full-expression / bound-local scope.
# The parameter lock is deliberately NOT a held span here: F' releases it before
# calling parameterUpdated (paramSet_X does lock; store; unLock; parameterUpdated),
# so it is only ever a leaf acquisition (reads_param), never held across an out-call.
GUARDED_LOCK_ID = "<guarded>"
# The generated Component::lock()/unLock() take the guarded-port mutex, so a
# this->lock() (an implicit-this or explicit-this call) resolves to GUARDED_LOCK_ID.
LOCK_CALL_NAMES = ("lock", "unLock")

# Assignment forms that make the left hand side a write
ASSIGN_TOKEN = "="
INCREMENT_TOKENS = {"++", "--"}

# Overloaded assignment / compound-assignment operators. An operator= (or
# operator+=, etc.) always mutates its left operand regardless of the RHS. When
# the RHS is a temporary (a by-value return, a ctor/braced-init, or an Eigen
# expression template), clang wraps the full-expression in ExprWithCleanups
# (surfaced as UNEXPOSED_EXPR), so the assignment's parent is not a statement and
# the reference-return heuristic misreads the write as a read. Decide these by
# the operator itself, not the parent.
ASSIGNMENT_OPERATORS = frozenset(
    {
        "operator=",
        "operator+=",
        "operator-=",
        "operator*=",
        "operator/=",
        "operator%=",
        "operator&=",
        "operator|=",
        "operator^=",
        "operator<<=",
        "operator>>=",
    }
)

# FW_ASSERT and its FW_ASSERT_* variants. In F' a tripped assert aborts, which
# on flight hardware means FATAL and a reboot, so an assert whose condition an
# external input can falsify is an availability (DoS) hazard. FW_ASSERT is a
# macro that expands into a ternary ``(cond) ? (void)0 : Fw::SwAssert(...)``; the
# ``cond`` sub-expression IS a real AST node, so taint is decided on resolved
# declarations and types, not identifier text. This regex only locates the macro
# instantiation sites (to read the condition text for display and to correlate
# with the expanded ternary); the trailing '(' anchors the argument list. When
# the condition AST cannot be recovered (asserts compiled out / an unexpanded
# form), the site falls back to source-text param matching so coverage does not
# regress.
ASSERT_MACRO_RE = re.compile(r"\bFW_ASSERT\w*\s*\(")
# Leading handler parameters the framework supplies, not external input: opCode
# and cmdSeq frame every command (validated by the dispatcher), portNum is the
# topology port index (bounded by wiring, not attacker-controlled). An assert on
# one of these is not an external-input DoS, so they do not count as taint.
FRAMEWORK_PARAMS = frozenset({"opCode", "cmdSeq", "portNum"})

# A call to one of these buffer accessors returns FSW-set *metadata* - the
# buffer's own pointer, byte length, context tag, capacity, ownership - not the
# attacker-controlled payload. An assert on such a value is not input-tainted
# (the BufferManager/LinuxUartDriver/SpacePacketFramer false positives): a
# crafted frame controls the bytes, never the buffer's own pointer/size/context.
BUFFER_METADATA_ACCESSORS = frozenset(
    {
        "getData",
        "getSize",
        "getContext",
        "getCapacity",
        "isValid",
        "getBuffAddr",
        "getBuffLength",
        "getBuffCapacity",
        "getBuffLeft",
        # peek returns a Fw::SerializeStatus (FSW-set: OK unless the code reads
        # past the bounds it already guards); the payload byte goes to its
        # out-param, which is not read into an assert. So the peek *result* is
        # metadata, not attacker payload - an assert on it is FSW-consistency.
        "peek",
    }
)
# Reading serialized bytes back out of a buffer - the payload an attacker
# controls. A value obtained this way (or by indexing getData()) is byte-stream
# tainted, unlike the metadata accessors above.
BUFFER_PAYLOAD_ACCESSORS = frozenset(
    {"deserialize", "deserializeTo", "deserializeSkip", "deserializeSize"}
)
# A resolved parameter read: the generated paramGet_<NAME>(valid). The asserted
# value comes from a (ground-set, authenticated) FSW parameter, so classify it
# SOURCE_PARAM rather than treating it as untracked.
PARAM_GET_PREFIX = "paramGet_"

# Type-name substrings marking an argument that carries an *external* byte stream:
# a Fw::Buffer (the raw received buffer) or a Types::CircularBuffer (the accumu-
# lation ring). Passing one into a callee means the callee parses attacker bytes,
# so its own asserts (on the size/state it derives from that buffer) are byte-
# stream reachable and roll up to the handler. Deliberately NOT a bare "Buffer":
# that would also match the serialization machinery (Fw::SerializeBufferBase,
# Fw::ComBuffer, ...), which every packet/string serialize routine takes - rolling
# their FSW-consistency status/bounds asserts (Serializable, StringBase, TlmPacket,
# LogPacket, PduHeader) up into hundreds of handlers, burying the real finding. A
# scalar argument (an FSW-set msgId, an index) never matches either, which keeps
# an FSW-set message-id assert from rolling up as a byte-stream false positive.
BYTE_STREAM_ARG_TYPES = ("Fw::Buffer", "CircularBuffer")

# The `source` recorded on a tainted assert, keyed by the taint kind the
# condition walk resolves. Consumed by assert_analyzer.classify_source.
ASSERT_SOURCE_BYTESTREAM = "bytestream"
ASSERT_SOURCE_PARAM = "param"
ASSERT_SOURCE_INPUT = "input"
ASSERT_SOURCE_BY_KIND = {
    "payload": ASSERT_SOURCE_BYTESTREAM,
    "param": ASSERT_SOURCE_PARAM,
    "value": ASSERT_SOURCE_INPUT,
}

# Dynamic-allocation audit: FSW generally forbids heap allocation off the init
# path. These are the C allocator / deallocator free functions; the bare spelling
# is matched, so the std:: variants (std::malloc, std::free) match the same name.
# A member method that merely shares one of these names (a pool's free(), a
# buffer's malloc()) is NOT the C allocator - only a free function is - so the
# call scan requires the callee to be a non-method (see _scan_alloc_call).
ALLOC_FREE_FUNCS = frozenset(
    {"malloc", "calloc", "realloc", "free", "aligned_alloc", "posix_memalign", "strdup"}
)
# std::make_unique / std::make_shared heap-allocate their controlled object, so
# they are allocation sites even though the raw new is hidden inside the factory.
MAKE_SMART_FUNCS = frozenset({"make_unique", "make_shared"})

# Blocking / long-running calls that make a critical section expensive: file-READ
# / open operations that parse a data file from disk. A rate-group member whose
# guarded handler makes one of these holds its mutex across real I/O, so the rate
# group stalls past its budget even when priority inheritance bounds the wait -
# which is why such a case stays a WARNING while a trivial getter under priority
# inheritance is INFO. Deliberately EXCLUDES the write family (fwrite/fprintf/
# write/...): those are pervasive via logging/console and carried by almost every
# handler's closure, so they are not a per-handler cost signal. Matched on the
# callee's plain spelling (a free C function, not a same-named member method).
BLOCKING_CALL_RE = re.compile(
    r"^(?:"
    r"furnsh_c|unload_c|"  # CSPICE kernel (un)load - disk I/O
    r"spk[a-z]*_c|bodvrd_c|bodvcd_c|ck[a-z]*_c|dsk[a-z]*_c|"  # CSPICE file lookups
    r"fopen|freopen|fread|fscanf|fgets|"  # C stdio file open/read/parse
    r"pread|readv|"  # POSIX fd reads
    r"getline|opendir|readdir"  # misc file read
    r")$"
)

# Os mutex implementation sources (F' Os/<Layer>/Mutex.cpp). The linked layer's
# ctor sets the pthread mutex protocol; PTHREAD_PRIO_INHERIT there means the
# mutex boosts a low-priority holder to a waiter's priority, bounding priority
# inversion to one critical section. The Stub layer is a no-op placeholder, never
# the real protocol, so it is excluded.
OS_MUTEX_IMPL_RE = re.compile(r"/Os/.*Mutex\.(?:cpp|cc|cxx)$", re.IGNORECASE)
PRIO_INHERIT_TOKEN = "PTHREAD_PRIO_INHERIT"


def _read_text_or_empty(path: str) -> str:
    """File contents, or "" when it cannot be read (missing / permission)."""
    try:
        return Path(path).read_text(errors="ignore")
    except OSError:
        return ""


def _dedup_allocations(sites: List[dict]) -> List[dict]:
    """Union allocation-site dicts, deduped by (file, line, kind) and sorted.

    The dicts are unhashable, so - like _merge_input_asserts - this cannot go
    through the set union the list-of-string facets use. One physical site can be
    reached through several call paths in a closure; collapse it to one entry."""
    unique: Dict[Tuple[str, int, str], dict] = {
        (site["file"], site["line"], site["kind"]): site for site in sites
    }
    return [unique[key] for key in sorted(unique)]


def _collapse_whitespace(text: str) -> str:
    """Condition text as one readable line (a multi-line macro arg is common)."""
    return " ".join(text.split())


def _lock_id_owned(lock_id: str, owned: Set[str]) -> bool:
    """Whether a held-lock id names one of this component's own locks.

    The guarded-port mutex (``<guarded>``) is always the component's own; a
    ``mutex:<Owner::m>`` / ``atomic:<Owner::m>`` id belongs to it only when that
    member's owning class is one of the component's classes.
    """
    if lock_id == GUARDED_LOCK_ID:
        return True
    _, _, member = lock_id.partition(":")
    return bool(member) and member.rsplit("::", 1)[0] in owned


def _merge_input_asserts(existing: List[dict], extra: List[dict]) -> List[dict]:
    """Union two input-assert lists, deduped by (line, cond) and sorted.

    Used when a handler is defined in both the base and the implementation; the
    dicts are unhashable, so this cannot go through the set union the other
    (list-of-string) facets use.
    """
    merged: Dict[Tuple[int, str], dict] = {
        (item["line"], item["cond"]): item for item in [*existing, *extra]
    }
    return [merged[key] for key in sorted(merged)]


def _skip_string_literal(text: str, index: int) -> int:
    """Index just past a string/char literal opening at ``index``.

    Skips escaped quotes so a ``,`` or ``)`` inside a literal does not end the
    macro argument early. Best-effort: raw strings/UDLs are rare in an assert
    condition, so plain quoting is enough.
    """
    quote = text[index]
    index += 1
    length = len(text)
    while index < length:
        if text[index] == "\\":
            index += 2
            continue
        if text[index] == quote:
            return index + 1
        index += 1
    return index


def _first_macro_arg(text: str, open_index: int) -> Optional[str]:
    """The first macro argument - the asserted condition - as source text.

    ``open_index`` is the offset of the ``(`` after the macro name. The argument
    ends at the first top-level ``,`` (FW_ASSERT takes optional extra values) or
    at the matching ``)``. Tracks (), [] and {} nesting so a comma inside a
    nested call or list does not split it, and skips string/char literals.
    Returns None when the parentheses do not balance (a truncated extent).
    """
    depth = 0
    index = open_index
    length = len(text)
    start = open_index + 1
    while index < length:
        char = text[index]
        if char in "\"'":
            index = _skip_string_literal(text, index)
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                return text[start:index]
        elif char == "," and depth == 1:
            return text[start:index]
        index += 1
    return None

# A GCC compile database carries warning flags libclang does not recognize
# (e.g. -Wno-stringop-overflow, -Wno-maybe-uninitialized), and -Werror turns the
# resulting "unknown warning option" into a hard parse error. Analysis ignores
# warnings, so drop -Werror* and tell clang to shrug off the flags it can't parse.
CLANG_UNKNOWN_WARNING_TOLERANCE = "-Wno-unknown-warning-option"


def detect_host_libclang() -> Optional[Path]:
    """Find the libclang supplied by the selected macOS developer toolchain."""
    if sys.platform != "darwin":
        return None
    try:
        result = subprocess.run(
            ("xcrun", "--find", "clang"),
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    compiler = Path(result.stdout.strip())
    library = compiler.parent.parent / "lib" / "libclang.dylib"
    return library if library.is_file() else None


def _clang_resource_include() -> Optional[str]:
    """Clang's own builtin-header dir (stddef.h and the SSE/AVX intrinsics).

    A GCC compilation database points -isystem at GCC's private compiler headers,
    whose intrinsics (xmmintrin.h, ...) use __builtin_ia32_* builtins that clang
    does not implement, so a GCC database can yield thousands of parse errors.
    Searching clang's resource headers first uses its own compatible ones.
    """
    for binary in ("clang", "clang++"):
        try:
            result = subprocess.run(
                [binary, "-print-resource-dir"], capture_output=True, text=True
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode == 0 and result.stdout.strip():
            include = Path(result.stdout.strip()) / "include"
            if (include / "stddef.h").is_file():
                return str(include)
    # No clang driver on PATH: take the newest resource dir a system LLVM ships.
    candidates = [
        path
        for pattern in (
            "/usr/lib/clang/*/include",
            "/usr/lib/llvm-*/lib/clang/*/include",
        )
        for path in glob.glob(pattern)
        if (Path(path) / "stddef.h").is_file()
    ]
    return max(candidates, default=None)


def detect_system_includes() -> List[str]:
    """Find the host compiler's default include paths as -isystem flags.

    A compilation database records only the flags the build passes explicitly.
    The compiler's own default include paths are implicit, and libclang - which
    is not the build's compiler - does not know them. Without this, every
    translation unit fails on <stddef.h> and resolution silently degrades.
    """
    # Clang's resource headers go first so its intrinsics/stddef win over a GCC
    # database's private compiler include dir, which clang cannot compile.
    resource = _clang_resource_include()
    prefix = ["-isystem", resource] if resource else []
    for compiler, language in SYSTEM_INCLUDE_PROBES:
        try:
            result = subprocess.run(
                [compiler, "-E", "-v", "-x", language, "/dev/null"],
                capture_output=True,
                text=True,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode != 0:
            continue

        paths: List[str] = []
        collecting = False
        for line in result.stderr.splitlines():
            if line.startswith("#include <...>"):
                collecting = True
                continue
            if line.startswith("End of search list"):
                break
            if collecting:
                candidate = Path(line.strip())
                if candidate.is_dir():
                    paths.append(str(candidate))
        if paths:
            logger.debug(f"System includes from {compiler}: {paths}")
            return prefix + [flag for path in paths for flag in ("-isystem", path)]

    logger.warning(
        "Could not detect system include paths; parses may fail on standard headers"
    )
    return prefix


@dataclass
class MethodInfo:
    """One member function definition and what it reaches directly"""

    cls: str
    name: str
    # (class, method) pairs called directly from this body
    calls: Set[Tuple[str, str]] = field(default_factory=set)
    # Output port names invoked directly from this body
    ports: Set[str] = field(default_factory=set)
    # Ports invoked unconditionally in this body (not inside an if/loop/switch/
    # ternary/short-circuit/catch) - so they run on every call of this method.
    unconditional_ports: Set[str] = field(default_factory=set)
    # Output ports invoked inside a loop (for/while/do/range-for) in this body.
    # An output *array* port driven in a loop fans out to every wired index; one
    # invoked with a single computed index (not looped) routes to just one. The
    # queue-fanout check uses this to size an array's fan-out correctly.
    looped_ports: Set[str] = field(default_factory=set)
    # Output ports this body tests with isConnected_<port>_OutputPort to *gate* a
    # call (an if/?: whose branch calls the port). A genuine guard: the call is
    # skipped when unconnected, so an unconnected port here is not a defect.
    guarded_ports: Set[str] = field(default_factory=set)
    # Output ports this body asserts are connected - isConnected_<port> inside a
    # FW_ASSERT condition. That is NOT a guard: it is the reboot trigger, so an
    # unconnected port asserted this way is a defect (the assert FATALs).
    asserted_connected_ports: Set[str] = field(default_factory=set)
    # Non-port member fields this body reads and writes. Recorded as
    # Owner::field so fields belonging to other classes - a Fw::Buffer's
    # members, a std container's internals - can be filtered out later.
    fields_read: Set[str] = field(default_factory=set)
    fields_written: Set[str] = field(default_factory=set)
    # Event severities emitted directly, e.g. WARNING_HI
    event_severities: Set[str] = field(default_factory=set)
    # Telemetry channel names written directly via tlmWrite_<Channel>, and event
    # names emitted via log_<severity>_<Event>. The model gives the *declared*
    # set; a declared name absent from the union across the whole component is
    # dead - never populated, so ground never sees it.
    tlm_writes: Set[str] = field(default_factory=set)
    events_emitted: Set[str] = field(default_factory=set)
    # The same emits, but keyed by the component that DECLARES the tlmWrite_/log_
    # helper (its generated <Component>ComponentBase, from the call's
    # semantic_parent) rather than by the lexical class this body belongs to. A
    # helper/delegate that emits through a component back-pointer
    # (m_cfdpManager->log_...) is thus credited to the declaring component, not the
    # unowned helper class - so the declaring component's channel/event is not
    # mistaken for dead. component (C++ ::-name) -> channel / event names.
    tlm_writes_owner: Dict[str, Set[str]] = field(default_factory=dict)
    events_emitted_owner: Dict[str, Set[str]] = field(default_factory=dict)
    # Explicit Os::Mutex members this body ACQUIRES (Os::ScopeLock, m.lock(), or a
    # bare touch). Recorded as "mutex:<Owner::m>" lock ids. Distinct from the held
    # SPAN below: this is where a mutex is taken (for a holder->this edge), while
    # scoped_ports is where it is held across an out-call (a this->that edge).
    locks_touched: Set[str] = field(default_factory=set)
    # True when this body calls paramGet_<NAME>, which takes m_paramLock to read
    # the parameter. Both checks treat it as a leaf acquisition of the parameter
    # lock while the body's other locks are held - never held across an out-call.
    reads_param: bool = False
    # Lock id -> output ports invoked while that lock is HELD (its lexical span
    # covers the call). Unified over every lock kind: "<guarded>" (a this->lock()
    # span), "mutex:<Owner::m>" (an Os::ScopeLock / m.lock() span) and
    # "atomic:<Owner::m>" (a Utils::Atomic handle scope). Each such port is invoked
    # with that lock held, so it is a lock-order edge from the lock.
    scoped_ports: Dict[str, Set[str]] = field(default_factory=dict)
    # Lock id -> (class, method) callees invoked while that lock is held, so the
    # closure can carry the held lock into the callee's ports (a lock held across a
    # helper call still covers the ports that helper reaches).
    scoped_calls: Dict[str, Set[Tuple[str, str]]] = field(default_factory=dict)
    # The lock ids this body acquires anywhere (a this->lock() span -> "<guarded>",
    # an Os::ScopeLock / m.lock() -> "mutex:<Owner::m>", a Utils::Atomic handle ->
    # "atomic:<Owner::m>"). The data-race check treats a handler as holding these
    # while it touches the component's state (interprocedurally, a callee runs with
    # the union of the caller's held locks - so a lock taken anywhere in the closure
    # coordinates that state), and adds the guarded-port mutex for a guarded
    # input-port handler (a topology fact). Two handlers are synchronized on a
    # member iff a common held lock covers both.
    held_locks: Set[str] = field(default_factory=set)
    # (holder lock id, acquired lock id) pairs where the acquired lock is taken
    # while the holder's span still covers the acquisition point (nested locks in
    # one body), e.g. ScopeLock(a){ ScopeLock(b){} } -> (mutex:a, mutex:b).
    nested_locks: Set[Tuple[str, str]] = field(default_factory=set)
    # Qualified Utils::Atomic members double-locked in one full-expression (two
    # handles on the same atomic, or a re-entry while a bound handle is alive).
    # A non-recursive Os::Mutex re-locked this way self-deadlocks immediately.
    atomic_reentrant: Set[str] = field(default_factory=set)
    # (class, method) routines this body hands to Os::Task - each is a thread
    # the component spawns itself, invisible to the FPP model.
    tasks_started: Set[Tuple[str, str]] = field(default_factory=set)
    # Internal (queued) ports this body dispatches to via
    # <port>_internalInterfaceInvoke - a self thread-hop onto the own thread.
    internal_dispatches: Set[str] = field(default_factory=set)
    # (class, method) callees this body invokes with at least one byte-stream
    # buffer argument (Fw::Buffer / Types::CircularBuffer). Such a callee parses
    # attacker bytes, so its own input_asserts are byte-stream reachable and roll
    # up to the handler; a callee reached only through scalar args does not.
    buffer_arg_callees: Set[Tuple[str, str]] = field(default_factory=set)
    # True when this body drains the message queue (doDispatch /
    # dispatchCurrentMessages) - it is the pump for a queued component, so the
    # thread that reaches it runs that component's async handlers.
    pumps_queue: bool = False
    # FW_ASSERT sites in this body whose condition an external input can falsify,
    # decided on resolved clang declarations/types (not identifier text): a
    # DECL_REF to a tainted handler-parameter decl, a value derived from one
    # through a local, a buffer payload read, or a paramGet_<NAME> result. A
    # buffer *metadata* accessor (getData()/getSize()/getContext()) is FSW-set,
    # not payload, so it does not taint. Each entry is
    # {"file", "line", "cond", "params", "source"}, source one of
    # bytestream/param/input.
    input_asserts: List[dict] = field(default_factory=list)
    # Dynamic (heap) allocation sites directly in this body - the FSW audit
    # forbids heap allocation off the init path. Each entry is
    # {"kind", "file", "line", "method"}: kind one of new / new[] / delete /
    # delete[] / malloc / calloc / realloc / free / aligned_alloc /
    # posix_memalign / strdup / make_unique / make_shared. Placement-new
    # (`new (buf) T`) is in-place construction, not a heap allocation, so it is
    # excluded. `method` is this body's own (simple) method name, carried so the
    # report can name <ComponentType>.<method> and distinguish a constructor /
    # init* / configure* site from a runtime handler one.
    allocations: List[dict] = field(default_factory=list)
    # Blocking / expensive calls this body makes by name (file I/O
    # - see BLOCKING_CALL_RE). A guarded handler that makes one holds its
    # mutex across a long critical section, so a rate-group member scheduled
    # through it can blow its budget even when the Os mutex inherits priority.
    blocking_calls: Set[str] = field(default_factory=set)
    # True when this body contains a call libclang could not resolve
    opaque: bool = False

    @property
    def key(self) -> Tuple[str, str]:
        return (self.cls, self.name)


@dataclass
class _UnitResult:
    methods: Dict[Tuple[str, str], MethodInfo]
    class_component: Dict[str, str]
    class_bases: Dict[str, Set[str]]
    parsed_files: int
    failed_files: List[str]
    files_with_errors: Set[str]
    diagnostic_count: int
    not_generated: List[str]
    missing_autocode: Set[str]
    dependencies: Set[str]


_WORKER_CINDEX = None
_WORKER_INDEX = None


def _initialize_parse_worker(libclang_path: Optional[str]) -> None:
    """Give each process its own libclang index."""
    global _WORKER_CINDEX, _WORKER_INDEX
    extractor = CallGraphExtractor(
        Path("compile_commands.json"),
        libclang_path=libclang_path,
        system_includes=[],
        jobs=1,
    )
    _WORKER_CINDEX, _WORKER_INDEX = extractor.create_parser()
    logger.disabled = True


def _parse_unit_worker(unit: Tuple[Path, List[str]]) -> _UnitResult:
    """Parse one unit without sharing mutable extractor state."""
    source, args = unit
    extractor = CallGraphExtractor(
        Path("compile_commands.json"), system_includes=[], jobs=1
    )
    extractor.parse_unit_with(source, args, _WORKER_CINDEX, _WORKER_INDEX)
    return _extract_unit_result(extractor)


def _extract_unit_result(extractor: "CallGraphExtractor") -> _UnitResult:
    """Detach the serializable state produced by one translation unit."""
    return _UnitResult(
        methods=extractor.methods,
        class_component=extractor.class_component,
        class_bases=extractor.class_bases,
        parsed_files=extractor.parsed_files,
        failed_files=extractor.failed_files,
        files_with_errors=extractor.files_with_errors,
        diagnostic_count=extractor.diagnostic_count,
        not_generated=extractor.not_generated,
        missing_autocode=extractor.missing_autocode,
        dependencies=extractor.dependencies,
    )


class CallGraphExtractor:
    """Builds a member-function call graph and resolves handler port usage"""

    def __init__(
        self,
        compile_commands: Path,
        include_pattern: Optional[str] = None,
        exclude_pattern: Optional[str] = None,
        libclang_path: Optional[str] = None,
        system_includes: Optional[List[str]] = None,
        jobs: Optional[int] = None,
        unit_cache_dir: Optional[Path] = None,
    ):
        self.compile_commands = compile_commands
        self.system_includes = (
            system_includes if system_includes is not None else detect_system_includes()
        )
        self.include_re = re.compile(include_pattern) if include_pattern else None
        self.exclude_re = re.compile(exclude_pattern) if exclude_pattern else None
        self.libclang_path = libclang_path
        self.jobs = max(1, jobs if jobs is not None else (os.cpu_count() or 1))
        self.unit_cache_dir = unit_cache_dir
        self.cache_version = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()

        self.methods: Dict[Tuple[str, str], MethodInfo] = {}
        # Implementation class -> FPP component it implements, by inheritance
        self.class_component: Dict[str, str] = {}
        # Class -> its direct base classes, so a task started in a shared mixin
        # base (e.g. Drv::SocketComponentHelper) attributes to each driver.
        self.class_bases: Dict[str, Set[str]] = {}
        # Base virtual -> concrete overrides, for interface-dispatch following.
        # Populated by build_flow_map; empty until then.
        self._overrides: Dict[Tuple[str, str], Set[Tuple[str, str]]] = {}
        self.parsed_files = 0
        self.failed_files: List[str] = []
        self.files_with_errors: Set[str] = set()
        self.diagnostic_count = 0
        # Sources listed in the database but never generated, and sources that
        # include a generated header that was never produced
        self.not_generated: List[str] = []
        self.missing_autocode: Set[str] = set()
        self.dependencies: Set[str] = set()
        self._source_cache: Dict[str, str] = {}

    def _merge_unit_result(self, result: _UnitResult) -> None:
        """Merge one worker result in compilation-database order."""
        self.methods.update(result.methods)
        self.class_component.update(result.class_component)
        for cls, bases in result.class_bases.items():
            self.class_bases.setdefault(cls, set()).update(bases)
        self.parsed_files += result.parsed_files
        self.failed_files.extend(result.failed_files)
        self.files_with_errors.update(result.files_with_errors)
        self.diagnostic_count += result.diagnostic_count
        self.not_generated.extend(result.not_generated)
        self.missing_autocode.update(result.missing_autocode)
        self.dependencies.update(result.dependencies)

    def create_parser(self):
        """Create the libclang objects owned by one parsing process."""
        cindex = self._load_clang()
        return cindex, cindex.Index.create()

    def parse_unit_with(self, source: Path, args: List[str], cindex, index) -> None:
        """Parse one unit using parser objects owned by the current process."""
        self._cindex = cindex
        self._index = index
        # Needed by _skip_wrappers_up, which the body scan now uses (not only the
        # assert scan), so set it here rather than lazily inside _scan_asserts.
        self._wrapper_kinds = self._wrapper_kind_set()
        self.parse_unit(source, args)

    def _unit_cache_file(self, source: Path) -> Optional[Path]:
        if self.unit_cache_dir is None:
            return None
        name = hashlib.sha256(str(source.resolve()).encode()).hexdigest()
        return self.unit_cache_dir / f"{name}.json"

    @staticmethod
    def _method_to_data(method: MethodInfo) -> dict:
        return {
            "cls": method.cls,
            "name": method.name,
            "calls": [list(call) for call in sorted(method.calls)],
            "ports": sorted(method.ports),
            "unconditional_ports": sorted(method.unconditional_ports),
            "looped_ports": sorted(method.looped_ports),
            "guarded_ports": sorted(method.guarded_ports),
            "asserted_connected_ports": sorted(method.asserted_connected_ports),
            "fields_read": sorted(method.fields_read),
            "fields_written": sorted(method.fields_written),
            "event_severities": sorted(method.event_severities),
            "tlm_writes": sorted(method.tlm_writes),
            "events_emitted": sorted(method.events_emitted),
            "tlm_writes_owner": {
                comp: sorted(names)
                for comp, names in sorted(method.tlm_writes_owner.items())
            },
            "events_emitted_owner": {
                comp: sorted(names)
                for comp, names in sorted(method.events_emitted_owner.items())
            },
            "locks_touched": sorted(method.locks_touched),
            "reads_param": method.reads_param,
            "scoped_ports": {
                lock: sorted(ports)
                for lock, ports in sorted(method.scoped_ports.items())
            },
            "scoped_calls": {
                lock: [list(call) for call in sorted(calls)]
                for lock, calls in sorted(method.scoped_calls.items())
            },
            "held_locks": sorted(method.held_locks),
            "nested_locks": [list(pair) for pair in sorted(method.nested_locks)],
            "atomic_reentrant": sorted(method.atomic_reentrant),
            "tasks_started": [list(t) for t in sorted(method.tasks_started)],
            "internal_dispatches": sorted(method.internal_dispatches),
            "pumps_queue": method.pumps_queue,
            "buffer_arg_callees": [
                list(call) for call in sorted(method.buffer_arg_callees)
            ],
            "input_asserts": sorted(
                method.input_asserts, key=lambda a: (a["line"], a["cond"])
            ),
            "allocations": _dedup_allocations(method.allocations),
            "blocking_calls": sorted(method.blocking_calls),
            "opaque": method.opaque,
        }

    @staticmethod
    def _method_from_data(data: dict) -> MethodInfo:
        return MethodInfo(
            cls=data["cls"],
            name=data["name"],
            calls={tuple(call) for call in data["calls"]},
            ports=set(data["ports"]),
            unconditional_ports=set(data.get("unconditional_ports", [])),
            looped_ports=set(data.get("looped_ports", [])),
            guarded_ports=set(data["guarded_ports"]),
            asserted_connected_ports=set(data.get("asserted_connected_ports", [])),
            fields_read=set(data["fields_read"]),
            fields_written=set(data["fields_written"]),
            event_severities=set(data["event_severities"]),
            tlm_writes=set(data.get("tlm_writes", [])),
            events_emitted=set(data.get("events_emitted", [])),
            tlm_writes_owner={
                comp: set(names)
                for comp, names in data.get("tlm_writes_owner", {}).items()
            },
            events_emitted_owner={
                comp: set(names)
                for comp, names in data.get("events_emitted_owner", {}).items()
            },
            locks_touched=set(data["locks_touched"]),
            reads_param=data.get("reads_param", False),
            scoped_ports={
                lock: set(ports)
                for lock, ports in data.get("scoped_ports", {}).items()
            },
            scoped_calls={
                lock: {tuple(call) for call in calls}
                for lock, calls in data.get("scoped_calls", {}).items()
            },
            held_locks=set(data.get("held_locks", [])),
            nested_locks={tuple(pair) for pair in data.get("nested_locks", [])},
            atomic_reentrant=set(data.get("atomic_reentrant", [])),
            tasks_started={tuple(t) for t in data.get("tasks_started", [])},
            internal_dispatches=set(data.get("internal_dispatches", [])),
            pumps_queue=data.get("pumps_queue", False),
            buffer_arg_callees={
                tuple(call) for call in data.get("buffer_arg_callees", [])
            },
            input_asserts=list(data.get("input_asserts", [])),
            allocations=list(data.get("allocations", [])),
            blocking_calls=set(data.get("blocking_calls", [])),
            opaque=data["opaque"],
        )

    def _result_to_data(self, result: _UnitResult) -> dict:
        return {
            "methods": [
                self._method_to_data(method)
                for _, method in sorted(result.methods.items())
            ],
            "class_component": result.class_component,
            "class_bases": {k: sorted(v) for k, v in result.class_bases.items()},
            "parsed_files": result.parsed_files,
            "failed_files": result.failed_files,
            "files_with_errors": sorted(result.files_with_errors),
            "diagnostic_count": result.diagnostic_count,
            "not_generated": result.not_generated,
            "missing_autocode": sorted(result.missing_autocode),
            "dependencies": sorted(result.dependencies),
        }

    def _result_from_data(self, data: dict) -> _UnitResult:
        methods = [self._method_from_data(method) for method in data["methods"]]
        return _UnitResult(
            methods={method.key: method for method in methods},
            class_component=dict(data["class_component"]),
            class_bases={k: set(v) for k, v in data.get("class_bases", {}).items()},
            parsed_files=data["parsed_files"],
            failed_files=list(data["failed_files"]),
            files_with_errors=set(data["files_with_errors"]),
            diagnostic_count=data["diagnostic_count"],
            not_generated=list(data["not_generated"]),
            missing_autocode=set(data["missing_autocode"]),
            dependencies=set(data["dependencies"]),
        )

    @staticmethod
    def _dependency_stamps(paths: Set[str]) -> Optional[dict]:
        stamps = {}
        for path_text in sorted(paths):
            try:
                stat = Path(path_text).stat()
            except OSError:
                return None
            stamps[path_text] = [stat.st_mtime_ns, stat.st_size]
        return stamps

    def _missing_header_available(self, args: List[str], headers: Set[str]) -> bool:
        include_dirs: List[Path] = []
        index = 0
        while index < len(args):
            arg = args[index]
            if arg in {"-I", "-isystem", "-iquote"} and index + 1 < len(args):
                include_dirs.append(Path(args[index + 1]))
                index += 2
                continue
            for prefix in ("-I", "-isystem", "-iquote"):
                if arg.startswith(prefix) and len(arg) > len(prefix):
                    include_dirs.append(Path(arg[len(prefix) :]))
                    break
            index += 1
        return any(
            (directory / header).is_file()
            for directory in include_dirs
            for header in headers
        )

    def _read_cached_unit(
        self, source: Path, args: List[str]
    ) -> Optional[_UnitResult]:
        cache_file = self._unit_cache_file(source)
        if cache_file is None:
            return None
        try:
            payload = json.loads(cache_file.read_text())
            if (
                payload["version"] != UNIT_CACHE_VERSION
                or payload["extractor"] != self.cache_version
                or payload["args"] != args
            ):
                return None
            dependencies = payload["dependencies"]
            for path_text, expected in dependencies.items():
                stat = Path(path_text).stat()
                if [stat.st_mtime_ns, stat.st_size] != expected:
                    return None
            result = self._result_from_data(payload["result"])
            if result.missing_autocode and self._missing_header_available(
                args, result.missing_autocode
            ):
                return None
            return result
        except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError):
            return None

    def _write_cached_unit(
        self, source: Path, args: List[str], result: _UnitResult
    ) -> None:
        cache_file = self._unit_cache_file(source)
        if (
            cache_file is None
            or (result.parsed_files != 1 and not result.not_generated)
            or result.failed_files
            or result.diagnostic_count
        ):
            return
        dependencies = self._dependency_stamps(result.dependencies)
        if not dependencies:
            return
        temporary: Optional[Path] = None
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "version": UNIT_CACHE_VERSION,
                "extractor": self.cache_version,
                "args": args,
                "dependencies": dependencies,
                "result": self._result_to_data(result),
            }
            with tempfile.NamedTemporaryFile(
                "w", dir=cache_file.parent, prefix="unit-", delete=False
            ) as stream:
                json.dump(payload, stream)
                temporary = Path(stream.name)
            temporary.replace(cache_file)
        except OSError:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def _flow_cache_file(self) -> Optional[Path]:
        if self.unit_cache_dir is None:
            return None
        return self.unit_cache_dir.parent / "flow.json"

    def _read_cached_flow(self) -> Optional[dict]:
        cache_file = self._flow_cache_file()
        if cache_file is None:
            return None
        try:
            payload = json.loads(cache_file.read_text())
            if (
                payload["version"] != UNIT_CACHE_VERSION
                or payload["extractor"] != self.cache_version
                or payload["compile_commands"]
                != hashlib.sha256(self.compile_commands.read_bytes()).hexdigest()
            ):
                return None
            for path_text, expected in payload["dependencies"].items():
                stat = Path(path_text).stat()
                if [stat.st_mtime_ns, stat.st_size] != expected:
                    return None
            data = payload["data"]
            return data if isinstance(data, dict) else None
        except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError):
            return None

    def _write_cached_flow(self, data: dict) -> None:
        cache_file = self._flow_cache_file()
        dependencies = self._dependency_stamps(self.dependencies)
        if cache_file is None or not dependencies or self.diagnostic_count:
            return
        temporary: Optional[Path] = None
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "version": UNIT_CACHE_VERSION,
                "extractor": self.cache_version,
                "compile_commands": hashlib.sha256(
                    self.compile_commands.read_bytes()
                ).hexdigest(),
                "dependencies": dependencies,
                "data": data,
            }
            with tempfile.NamedTemporaryFile(
                "w", dir=cache_file.parent, prefix="flow-", delete=False
            ) as stream:
                json.dump(payload, stream)
                temporary = Path(stream.name)
            temporary.replace(cache_file)
        except OSError:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def _parallel_results(self, units: List[Tuple[Path, List[str]]], workers: int):
        """Yield unit results in source order while parsing across processes."""
        methods = multiprocessing.get_all_start_methods()
        context = multiprocessing.get_context("fork" if "fork" in methods else "spawn")
        selected_libclang = self.libclang_path
        if selected_libclang is None:
            detected = detect_host_libclang()
            selected_libclang = str(detected) if detected is not None else None
        with ProcessPoolExecutor(
            max_workers=workers,
            mp_context=context,
            initializer=_initialize_parse_worker,
            initargs=(selected_libclang,),
        ) as executor:
            yield from executor.map(_parse_unit_worker, units, chunksize=1)

    # ------------------------------------------------------------------
    # libclang setup
    # ------------------------------------------------------------------

    def _load_clang(self):
        """Import clang.cindex, configuring the library path if given

        Raises:
            RuntimeError: If the clang Python bindings are unavailable
        """
        try:
            import clang.cindex as cindex
        except ImportError as e:
            raise RuntimeError(
                "The clang Python bindings are required. Install libclang in "
                "the active environment."
            ) from e

        libclang_path = Path(self.libclang_path) if self.libclang_path else detect_host_libclang()
        if libclang_path is not None and not cindex.Config.loaded:
            path = libclang_path
            if path.is_dir():
                cindex.Config.set_library_path(str(path))
            else:
                cindex.Config.set_library_file(str(path))

        # Darwin headers expose the standard Objective-C attribute cursor range.
        # Some Python libclang packages omit these IDs, causing Cursor.kind to
        # raise before the walker can ignore the attributes.
        missing_attribute_kinds = {
            420: "NS_RETURNS_RETAINED",
            421: "NS_RETURNS_NOT_RETAINED",
            422: "NS_RETURNS_AUTORELEASED",
            423: "NS_CONSUMES_SELF",
            424: "NS_CONSUMED",
            425: "OBJC_EXCEPTION",
            426: "OBJC_NSOBJECT",
            427: "OBJC_INDEPENDENT_CLASS",
            428: "OBJC_PRECISE_LIFETIME",
            429: "OBJC_RETURNS_INNER_POINTER",
            430: "OBJC_REQUIRES_SUPER",
            431: "OBJC_ROOT_CLASS",
            432: "OBJC_SUBCLASSING_RESTRICTED",
            433: "OBJC_EXPLICIT_PROTOCOL_IMPL",
            434: "OBJC_DESIGNATED_INITIALIZER",
            435: "OBJC_RUNTIME_VISIBLE",
            436: "OBJC_BOXABLE",
            437: "FLAG_ENUM",
        }
        registered_values = {
            cursor_kind.value for cursor_kind in cindex.CursorKind.get_all_kinds()
        }
        for value, name in missing_attribute_kinds.items():
            if value not in registered_values:
                setattr(cindex.CursorKind, name, cindex.CursorKind(value))
        return cindex

    # ------------------------------------------------------------------
    # Compilation database
    # ------------------------------------------------------------------

    def load_translation_units(self) -> List[Tuple[Path, List[str]]]:
        """Read compile_commands.json into (file, args) tuples

        Raises:
            FileNotFoundError: If the compilation database is missing
            ValueError: If the compilation database is malformed
        """
        if not self.compile_commands.exists():
            raise FileNotFoundError(
                f"Compilation database not found: {self.compile_commands}"
            )

        try:
            entries = json.loads(self.compile_commands.read_text())
        except json.JSONDecodeError as e:
            raise ValueError(f"Malformed compilation database: {e}") from e

        units = []
        for entry in entries:
            source = entry.get("file")
            if not source:
                continue
            if self.include_re and not self.include_re.search(source):
                continue
            if self.exclude_re and self.exclude_re.search(source):
                continue

            if not Path(source).exists():
                # Generated for a module this build did not need
                self.not_generated.append(source)
                continue

            args = self._extract_args(entry) + self.system_includes
            units.append((Path(source), args))

        return units

    def _extract_args(self, entry: dict) -> List[str]:
        """Get compiler arguments for one entry, dropping output/compile flags"""
        if "arguments" in entry:
            raw = list(entry["arguments"])
        else:
            import shlex

            raw = shlex.split(entry.get("command", ""))

        args: List[str] = []
        skip_next = False
        for i, arg in enumerate(raw):
            if skip_next:
                skip_next = False
                continue
            # Drop the compiler binary itself
            if i == 0:
                continue
            if arg in ("-c", "-o"):
                skip_next = arg == "-o"
                continue
            if arg == entry.get("file"):
                continue
            # Warnings-as-errors would fail the parse on flags clang lacks.
            if arg == "-Werror" or arg.startswith("-Werror="):
                continue
            args.append(arg)
        args.append(CLANG_UNKNOWN_WARNING_TOLERANCE)
        return args

    # ------------------------------------------------------------------
    # AST walking
    # ------------------------------------------------------------------

    def _qualified_class_name(self, cursor) -> Optional[str]:
        """Fully qualified name of a class/struct cursor, e.g. Svc::BufferManager"""
        cindex = self._cindex
        parts: List[str] = []
        node = cursor
        while node is not None and node.kind != cindex.CursorKind.TRANSLATION_UNIT:
            if node.spelling and node.kind in (
                cindex.CursorKind.CLASS_DECL,
                cindex.CursorKind.STRUCT_DECL,
                cindex.CursorKind.CLASS_TEMPLATE,
                cindex.CursorKind.NAMESPACE,
            ):
                parts.append(node.spelling)
            node = node.semantic_parent
        if not parts:
            return None
        return "::".join(reversed(parts))

    def _method_key(self, decl) -> Optional[Tuple[str, str]]:
        """Map a method declaration to a (class, method) key"""
        parent = decl.semantic_parent
        if parent is None:
            return None
        cls = self._qualified_class_name(parent)
        if cls is None:
            return None
        return (cls, decl.spelling)

    def parse_unit(self, source: Path, args: List[str]) -> None:
        """Parse one translation unit and fold its methods into the graph"""
        cindex = self._cindex
        index = self._index
        self.dependencies.add(str(source.resolve()))

        try:
            tu = index.parse(
                str(source),
                args=args,
                options=cindex.TranslationUnit.PARSE_DETAILED_PROCESSING_RECORD,
            )
        except cindex.TranslationUnitLoadError as e:
            logger.debug(f"  Failed to parse {source}: {e}")
            self.failed_files.append(str(source))
            return

        with suppress(Exception):
            self.dependencies.update(
                inclusion.include.name
                for inclusion in tu.get_includes()
                if inclusion.include is not None and inclusion.include.name
            )

        errors = [
            d for d in tu.diagnostics if d.severity >= cindex.Diagnostic.Error
        ]
        if errors:
            missing = {
                match.group(1)
                for match in (
                    MISSING_AUTOCODE_RE.search(d.spelling or "") for d in errors
                )
                if match
            }
            if missing:
                # The module was not built, so its generated header does not
                # exist. Not an extraction failure.
                self.missing_autocode |= missing
                self.not_generated.append(str(source))
                logger.debug(
                    f"  {source}: skipped, generated header not built "
                    f"({min(missing)})"
                )
                return
            self.diagnostic_count += len(errors)
            self.files_with_errors.add(str(source))
            logger.debug(
                f"  {source}: {len(errors)} parse error(s); "
                f"first: {errors[0].spelling}"
            )

        self.parsed_files += 1
        self._walk_methods(tu.cursor)

    def _record_component_bases(self, node) -> None:
        """Map a class to the FPP component it implements, via its base class.

        An F' implementation class may be named anything: FPP
        ``Svc.PassiveTextLogger`` is implemented by ``Svc::ConsoleTextLoggerImpl``.
        What is reliable is that it derives from the generated
        ``<Component>ComponentBase``, so the base class names the component even
        when the derived class does not.
        """
        cindex = self._cindex
        cls = self._qualified_class_name(node)
        if cls is None:
            return
        for child in node.get_children():
            if child.kind != cindex.CursorKind.CXX_BASE_SPECIFIER:
                continue
            base = child.referenced or child
            base_name = self._qualified_class_name(base) or base.spelling
            if not base_name:
                continue
            # Record every base, not just the ComponentBase: a thread started in
            # a shared mixin (Drv::SocketComponentHelper) must reach each driver.
            self.class_bases.setdefault(cls, set()).add(base_name)
            if base_name.endswith(COMPONENT_BASE_SUFFIX):
                self.class_component[cls] = base_name[: -len(COMPONENT_BASE_SUFFIX)]

    def _walk_methods(self, cursor) -> None:
        """Find every method definition in the TU and record what it reaches"""
        cindex = self._cindex
        for node in cursor.walk_preorder():
            if node.kind == cindex.CursorKind.CLASS_DECL and node.is_definition():
                self._record_component_bases(node)
            if node.kind not in (
                cindex.CursorKind.CXX_METHOD,
                cindex.CursorKind.CONSTRUCTOR,
                # Destructors run heap frees (delete m_x) and can call helpers that
                # allocate; walking them lets the dynamic-allocation audit see
                # those sites (teardown-only sites stay INFO, but one reachable
                # from a runtime handler/task is flagged like any other).
                cindex.CursorKind.DESTRUCTOR,
                cindex.CursorKind.FUNCTION_TEMPLATE,
            ):
                continue
            if not node.is_definition():
                continue
            key = self._method_key(node)
            if key is None:
                continue

            info = self.methods.get(key)
            if info is None:
                info = MethodInfo(cls=key[0], name=key[1])
                self.methods[key] = info

            self._scan_body(node, info)

    # Comparison operators that also contain '=' but assign nothing
    NON_ASSIGN_OPERATORS = ("==", "!=", "<=", ">=")

    def _source_text(self, path: str) -> str:
        """File contents, cached per translation unit.

        Slicing the source between two cursor extents is far cheaper than
        libclang tokenization, and the operator of a binary expression is
        exactly the text between its two operands.
        """
        if path not in self._source_cache:
            try:
                self._source_cache[path] = Path(path).read_text(errors="ignore")
            except OSError:
                self._source_cache[path] = ""
        return self._source_cache[path]

    def _is_assignment(self, cursor, children) -> bool:
        """Whether a binary expression assigns to its left operand"""
        if len(children) < 2:
            return False
        location = cursor.location
        if location is None or location.file is None:
            return False
        source = self._source_text(location.file.name)
        if not source:
            return False
        between = source[
            children[0].extent.end.offset : children[1].extent.start.offset
        ]
        if any(op in between for op in self.NON_ASSIGN_OPERATORS):
            return False
        return ASSIGN_TOKEN in between

    def _is_increment(self, cursor) -> bool:
        """Whether a unary expression increments or decrements its operand"""
        location = cursor.location
        if location is None or location.file is None:
            return False
        source = self._source_text(location.file.name)
        if not source:
            return False
        text = source[cursor.extent.start.offset : cursor.extent.end.offset]
        return any(token in text for token in INCREMENT_TOKENS)

    def _writes_first_operand(self, node, children, parents) -> bool:
        """Whether this expression mutates whatever its first child names"""
        cindex = self._cindex
        if node.kind == cindex.CursorKind.COMPOUND_ASSIGNMENT_OPERATOR:
            return True
        if node.kind == cindex.CursorKind.BINARY_OPERATOR:
            return self._is_assignment(node, children)
        if node.kind == cindex.CursorKind.UNARY_OPERATOR:
            return self._is_increment(node)
        if node.kind == cindex.CursorKind.CALL_EXPR:
            return self._call_mutates_object(node, parents)
        return False

    def _call_mutates_object(self, node, parents) -> bool:
        """Whether a method call mutates the member it is invoked on.

        Decided from clang's facts, never a name. A const method cannot mutate.
        For a non-const call, only the outermost link of an accessor chain counts
        (clang parents an inner link under the MEMBER_REF_EXPR that consumes it),
        because F' getters use the const/non-const overload idiom: ``T&
        get_x()`` is non-const yet ``m.get_x().read()`` or ``y = m.get_x()`` only
        reads. A non-const call writes when its result is discarded (a mutation
        statement) or returned by value (a mutator that also yields a status);
        a reference-returning accessor whose result is read does not.
        """
        cindex = self._cindex
        referenced = node.referenced
        if (
            referenced is None
            or referenced.kind != cindex.CursorKind.CXX_METHOD
            or referenced.is_const_method()
        ):
            return False
        # An assignment/compound-assignment operator always mutates its left
        # operand, whatever the RHS - decide it here, before the parent test.
        # A temporary RHS (m_x = getTime(), = Type(args), = {..}, or an Eigen
        # m_x += v) makes clang wrap the statement in ExprWithCleanups, so the
        # parent is UNEXPOSED_EXPR (not a statement) and the return-a-reference
        # branch below would mistake the write for a read - the phantom-read bug.
        if (referenced.spelling or "") in ASSIGNMENT_OPERATORS:
            return True
        # Skip paren/cast/cleanup wrappers so a call whose result is discarded in
        # a cleanup-wrapped statement still reaches its enclosing statement.
        parent = self._skip_wrappers_up(node, parents)
        if parent is not None and parent.kind == cindex.CursorKind.MEMBER_REF_EXPR:
            return False  # inner link; the outermost call decides
        if parent is None or parent.kind.is_statement():
            return True  # discarded result - a mutation statement
        return not self._returns_reference(referenced)

    def _returns_reference(self, method_cursor) -> bool:
        """Whether a method returns a reference (an accessor into the object),
        per clang's result type - the F' ``T& get_x()`` overload."""
        with suppress(AttributeError, ValueError):
            return method_cursor.result_type.kind in (
                self._cindex.TypeKind.LVALUEREFERENCE,
                self._cindex.TypeKind.RVALUEREFERENCE,
            )
        return False

    def _decl_packages_sync(self, decl) -> bool:
        """Whether a struct/class/union declaration has a field that is itself a
        synchronization primitive - an Os::Mutex (etc.) or a std::atomic / atomic
        wrapper. Either way the type carries its own guard for that field, so a
        member of it self-synchronizes on access (the guard travels with the data)
        just like a bare atomic, and is not a data-race field.

        This is the same one-field heuristic as the mutex case: it does not prove
        the packaged guard covers every sibling field, but a type built around a
        mutex or atomic exists precisely to localize that guard (the common F'
        idiom - LockFreeLatest, an atomic config index, a mutex-packaging struct)."""
        cindex = self._cindex
        with suppress(AttributeError, ValueError):
            if decl is None or decl.kind not in (
                cindex.CursorKind.STRUCT_DECL,
                cindex.CursorKind.CLASS_DECL,
                cindex.CursorKind.UNION_DECL,
            ):
                return False
            for field in decl.get_children():
                if field.kind != cindex.CursorKind.FIELD_DECL:
                    continue
                field_type = field.type.spelling or ""
                if any(pattern.search(field_type) for pattern in LOCK_TYPE_PATTERNS):
                    return True
                if any(pattern.search(field_type) for pattern in ATOMIC_TYPE_PATTERNS):
                    return True
        return False

    def _type_packages_sync(self, member_type) -> bool:
        """Whether a member's type packages its own synchronization (a struct with
        a mutex or atomic field). Such a member self-synchronizes on every access,
        so, like a bare atomic, it is not a data-race field."""
        with suppress(AttributeError, ValueError):
            return self._decl_packages_sync(member_type.get_canonical().get_declaration())
        return False

    def _classify_field_ref(self, node) -> Tuple[Optional[str], bool, bool]:
        """Resolve a MEMBER_REF_EXPR to the component field it names.

        Returns ``(qualified, is_lock, is_selfsync)``. ``qualified`` is the
        ``Owner::field`` name, or None when the reference is not a plain field of
        a named class (a field of an anonymous struct, or not a field at all).
        ``is_lock`` marks a mutex/lock member (explicit synchronization);
        ``is_selfsync`` marks a member that carries its own guard - a bare atomic,
        or a type packaging a mutex/atomic - so concurrent access cannot tear.
        Callers decide whether such a member counts as a race field.
        """
        referenced = node.referenced
        if referenced is None or referenced.kind != self._cindex.CursorKind.FIELD_DECL:
            return None, False, False
        owner = self._qualified_class_name(referenced.semantic_parent)
        if not owner:
            # A field of an anonymous struct has no owner name. The common self-
            # synchronizing pattern is exactly this - an anonymous mutex-guarded
            # struct - so its inner fields drop out here.
            return None, False, False

        qualified = f"{owner}::{node.spelling or ''}"
        type_name = ""
        with suppress(AttributeError, ValueError):
            type_name = referenced.type.spelling or ""
        if any(pattern.search(type_name) for pattern in LOCK_TYPE_PATTERNS):
            return qualified, True, False
        if any(pattern.search(type_name) for pattern in ATOMIC_TYPE_PATTERNS):
            return qualified, False, True
        if self._type_packages_sync(referenced.type):
            return qualified, False, True
        return qualified, False, False

    def _scan_member_ref(
        self, node, info: MethodInfo, port_refs: List[Tuple[int, str]]
    ) -> Optional[str]:
        """Record an output port or a lock touched here; name any other member

        :returns: the qualified member name when this is an ordinary field,
            which the caller classifies as a read or a write by its offset.
        """
        spelling = node.spelling or ""
        port = OUTPUT_PORT_MEMBER_RE.match(spelling)
        if port:
            info.ports.add(port.group("port"))
            port_refs.append((node.extent.start.offset, port.group("port")))
            return None

        # A non-port member. Two threads touching the same field with no mutex,
        # at least one writing, is a data race, so record what each handler
        # reads and writes.
        qualified, is_lock, is_selfsync = self._classify_field_ref(node)
        if qualified is None:
            return None
        if is_lock:
            info.locks_touched.add(qualified)
            return None
        if is_selfsync:
            # An atomic (or a struct packaging its own mutex/atomic): concurrent
            # access cannot tear or lose an update, so it is not a data-race field.
            return None
        return qualified

    def _is_nonconst_alias_type(self, var_decl) -> bool:
        """Whether a local is a non-const reference or pointer - a handle that can
        write through whatever it is bound to. A const reference/pointer can only
        read, so a write through it is impossible and it need not be tracked (the
        bind itself already records the member read)."""
        cindex = self._cindex
        with suppress(AttributeError, ValueError):
            var_type = var_decl.type
            if var_type.kind in (
                cindex.TypeKind.LVALUEREFERENCE,
                cindex.TypeKind.RVALUEREFERENCE,
                cindex.TypeKind.POINTER,
            ):
                return not var_type.get_pointee().is_const_qualified()
        return False

    def _aliased_member(self, var_decl) -> Optional[str]:
        """The component member a non-const reference/pointer local binds to.

        Recognizes ``T& r = m_field;``, ``T& r = m_arr[i];``, ``T* p = &m_field;``
        and the like by finding the member the initializer is rooted at. A write
        *through* the local (``++r``, ``r = ...``, ``r[i] = ...``) is then a write
        to that member - the reference-alias-to-a-member(-element) pattern the
        direct member scan misses (e.g. F' ``U32 &c = m_seq[id]; ++c``). Locks and
        self-synchronized members are excluded, exactly as for a direct access."""
        if not self._is_nonconst_alias_type(var_decl):
            return None
        for sub in var_decl.walk_preorder():
            if sub.kind == self._cindex.CursorKind.MEMBER_REF_EXPR:
                qualified, is_lock, is_selfsync = self._classify_field_ref(sub)
                if qualified and not is_lock and not is_selfsync:
                    return qualified
        return None

    def _atomic_handle_member(self, node, children) -> Optional[str]:
        """The Utils::Atomic member acquired by a locked-handle call, else None.

        ``m_atomic()`` / ``m_atomic->`` invoke the mutex-backed atomic's
        ``operator()`` / ``operator->``, which return a LockedAccess proxy that
        holds the atomic's Os::Mutex. clang models the call as a CALL_EXPR whose
        referenced spelling is that operator and whose first child is the member
        reference (the object). A lock-free ``std::atomic`` has no such operators,
        so seeing one on an ``atomic<..>``-typed member proves the mutex backend.
        """
        cindex = self._cindex
        referenced = node.referenced
        if referenced is None:
            return None
        if (referenced.spelling or "") not in ("operator->", "operator()"):
            return None
        if not children or children[0].kind != cindex.CursorKind.MEMBER_REF_EXPR:
            return None
        obj = children[0]
        type_name = ""
        with suppress(AttributeError, ValueError):
            type_name = obj.type.spelling or ""
        if not any(pattern.search(type_name) for pattern in ATOMIC_TYPE_PATTERNS):
            return None
        qualified, _is_lock, _is_selfsync = self._classify_field_ref(obj)
        return qualified

    def _enclosing_statement_range(self, node, parents) -> Tuple[int, int]:
        """Source range of the full-expression (top-level statement) around a node.

        Two locked handles on one atomic within the same statement double-lock a
        non-recursive mutex, so grouping acquisitions by this range detects the
        re-entrant self-deadlock.
        """
        cindex = self._cindex
        cur = node
        parent = parents.get(cur.hash)
        while parent is not None and parent.kind != cindex.CursorKind.COMPOUND_STMT:
            cur = parent
            parent = parents.get(cur.hash)
        return (cur.extent.start.offset, cur.extent.end.offset)

    def _enclosing_block_end(self, node, parents) -> Optional[int]:
        """End offset of the innermost enclosing ``{...}`` block, or None."""
        cindex = self._cindex
        parent = parents.get(node.hash)
        while parent is not None:
            if parent.kind == cindex.CursorKind.COMPOUND_STMT:
                return parent.extent.end.offset
            parent = parents.get(parent.hash)
        return None

    def _atomic_hold_info(self, node, member: str, parents) -> dict:
        """How long a locked-handle acquisition holds the atomic's mutex.

        A handle bound to a local (``auto h = m_atomic();``, a LockedAccess
        variable) holds the lock to the end of its block; a temporary
        (``m_atomic->foo()``) holds it only for the enclosing full-expression. The
        ``hold`` range bounds the calls made under the mutex; ``stmt`` groups
        acquisitions for re-entrancy.
        """
        stmt = self._enclosing_statement_range(node, parents)
        hold = stmt
        parent = parents.get(node.hash)
        if parent is not None and parent.kind == self._cindex.CursorKind.VAR_DECL:
            var_type = ""
            with suppress(AttributeError, ValueError):
                var_type = parent.type.spelling or ""
            if "LockedAccess" in var_type:
                block_end = self._enclosing_block_end(parent, parents)
                if block_end is not None:
                    hold = (parent.extent.start.offset, block_end)
        return {"member": member, "start": node.extent.start.offset, "stmt": stmt, "hold": hold}

    def _scan_lock_call(self, node, children) -> Optional[Tuple[str, bool, int]]:
        """A ``lock()`` / ``unLock()`` call, as ``(lock_id, is_lock, offset)``.

        ``m_x.lock()`` (an Os::Mutex member) is an explicit-mutex acquisition,
        keyed ``mutex:<Owner::m>``; ``this->lock()`` (implicit or explicit this)
        is the generated ``Component::lock()``, which takes the guarded-port
        mutex, so it resolves to ``<guarded>``. Anything else named ``lock`` (a
        free function, a non-mutex object) is not a component lock.
        """
        cindex = self._cindex
        referenced = node.referenced
        name = (referenced.spelling if referenced is not None else node.spelling) or ""
        if name not in LOCK_CALL_NAMES:
            return None
        # A free function named lock() is not a mutex acquisition.
        if referenced is not None and referenced.kind != cindex.CursorKind.CXX_METHOD:
            return None
        is_lock = name == "lock"
        offset = node.extent.start.offset
        if not children or children[0].kind != cindex.CursorKind.MEMBER_REF_EXPR:
            return None
        obj_children = list(children[0].get_children())
        if not obj_children:
            # Implicit this: lock() with no receiver -> the component's own mutex.
            return (GUARDED_LOCK_ID, is_lock, offset)
        # clang wraps the receiver in an implicit UNEXPOSED_EXPR (even for an
        # explicit this->lock()), so descend past it to the real object.
        obj = self._strip_wrappers_down(obj_children[0])
        if obj is None or obj.kind == cindex.CursorKind.CXX_THIS_EXPR:
            return (GUARDED_LOCK_ID, is_lock, offset)
        if obj.kind == cindex.CursorKind.MEMBER_REF_EXPR:
            qualified, is_mutex, _ = self._classify_field_ref(obj)
            if qualified and is_mutex:
                return (f"mutex:{qualified}", is_lock, offset)
        return None

    def _scan_scopelock(self, node, parents) -> Optional[dict]:
        """An ``Os::ScopeLock`` / ``std::lock_guard`` local: the mutex it holds
        for the extent of its enclosing block, as an acquisition dict."""
        type_name = ""
        with suppress(AttributeError, ValueError):
            type_name = node.type.spelling or ""
        if not SCOPELOCK_TYPE_RE.search(type_name):
            return None
        for sub in node.walk_preorder():
            if sub.kind != self._cindex.CursorKind.MEMBER_REF_EXPR:
                continue
            qualified, is_mutex, _ = self._classify_field_ref(sub)
            if qualified and is_mutex:
                block_end = self._enclosing_block_end(node, parents)
                if block_end is None:
                    return None
                start = node.extent.start.offset
                return {"lock_id": f"mutex:{qualified}", "acquire": start,
                        "hold": (start, block_end)}
        return None

    @staticmethod
    def _pair_lock_calls(
        events: List[Tuple[str, bool, int]], method_end: int
    ) -> List[dict]:
        """Pair ``lock()``/``unLock()`` calls into held spans, per lock id.

        A lock region runs from a lock() to the LAST unLock() before the next
        lock() of the same id (or the method end). This groups the early-return
        unlocks (``lock(); if(x){unLock(); return;} ...; unLock();``) into one
        span - never claiming a lock is held past where it is actually released,
        because each early unLock() is immediately followed by a return.
        """
        by_id: Dict[str, List[Tuple[int, bool]]] = {}
        for lock_id, is_lock, offset in events:
            by_id.setdefault(lock_id, []).append((offset, is_lock))
        acquisitions: List[dict] = []
        for lock_id, evs in by_id.items():
            evs.sort()
            i = 0
            while i < len(evs):
                offset, is_lock = evs[i]
                if not is_lock:
                    i += 1
                    continue
                j = i + 1
                last_unlock: Optional[int] = None
                while j < len(evs) and not evs[j][1]:
                    last_unlock = evs[j][0]
                    j += 1
                hold_end = last_unlock if last_unlock is not None else method_end
                acquisitions.append(
                    {"lock_id": lock_id, "acquire": offset, "hold": (offset, hold_end)}
                )
                i = j
        return acquisitions

    def _record_lock_scopes(
        self,
        info: MethodInfo,
        acquisitions: List[dict],
        port_refs: List[Tuple[int, str]],
        call_refs: List[Tuple[int, Tuple[str, str]]],
    ) -> None:
        """Fold one body's lock acquisitions into the held-lock model.

        For each lock's span: the output ports and callees invoked while it is
        held (``scoped_ports`` / ``scoped_calls``, the deadlock lock-order edges);
        the set of lock ids the body acquires (``held_locks``, the data-race
        coordination set); the locks it nests over (``nested_locks``); and atomic
        re-entrancy.
        """
        for acq in acquisitions:
            lo, hi = acq["hold"]
            lid = acq["lock_id"]
            info.held_locks.add(lid)
            for offset, port in port_refs:
                if lo <= offset < hi:
                    info.scoped_ports.setdefault(lid, set()).add(port)
            for offset, callee in call_refs:
                if lo <= offset < hi:
                    info.scoped_calls.setdefault(lid, set()).add(callee)

        for holder in acquisitions:
            lo, hi = holder["hold"]
            for acquired in acquisitions:
                if acquired is holder or acquired["lock_id"] == holder["lock_id"]:
                    continue
                if lo <= acquired["acquire"] < hi:
                    info.nested_locks.add((holder["lock_id"], acquired["lock_id"]))

        atomic_acqs = [a for a in acquisitions if a.get("member") is not None]
        by_member: Dict[str, List[dict]] = {}
        for acq in atomic_acqs:
            by_member.setdefault(acq["member"], []).append(acq)
        for member, acqs in by_member.items():
            for i, first in enumerate(acqs):
                for j, second in enumerate(acqs):
                    if i == j:
                        continue
                    same_expr = first["stmt"] == second["stmt"]
                    lo, hi = first["hold"]
                    within = (
                        lo <= second["acquire"] < hi and first["hold"] != first["stmt"]
                    )
                    if same_expr or within:
                        info.atomic_reentrant.add(member)

    def _scan_task_start(self, node, info: MethodInfo) -> None:
        """Record a routine handed to ``Os::Task::Arguments``.

        A component that builds ``Os::Task::Arguments(name, routine, this, ...)``
        spawns a thread running ``routine``. F' socket drivers do this for their
        read and reconnect loops; those threads are invisible to the FPP model.
        """
        cindex = self._cindex
        type_name = ""
        with suppress(AttributeError, ValueError):
            type_name = node.type.spelling or ""
        if "Task::Arguments" not in type_name:
            return
        for arg in node.get_arguments():
            for sub in arg.walk_preorder():
                if sub.kind != cindex.CursorKind.DECL_REF_EXPR:
                    continue
                ref = sub.referenced
                if ref is None or ref.kind not in (
                    cindex.CursorKind.CXX_METHOD,
                    cindex.CursorKind.FUNCTION_DECL,
                ):
                    continue
                key = self._method_key(ref)
                if key is not None:
                    info.tasks_started.add(key)
                    return

    def _handler_param_names(self, method_cursor) -> List[str]:
        """The enclosing handler's own parameter names, framework args dropped.

        These are the external-input surface: a command arg, a Fw::Buffer, an
        index/size. An assert whose condition names one of them is trippable by
        that input. opCode/cmdSeq/portNum are supplied by the framework, not the
        external source, so they are excluded (see FRAMEWORK_PARAMS).
        """
        cindex = self._cindex
        return [
            arg.spelling
            for arg in method_cursor.get_arguments()
            if arg.kind == cindex.CursorKind.PARM_DECL
            and arg.spelling
            and arg.spelling not in FRAMEWORK_PARAMS
        ]

    def _wrapper_kind_set(self) -> Tuple:
        """Cursor kinds that wrap an expression without changing what it names -
        parentheses, implicit conversions and C++ casts. Walking past them lets a
        ``reinterpret_cast<U8*>(buf.getData())`` be seen as the accessor call it
        wraps. Built defensively: some kinds are absent in older libclang."""
        ck = self._cindex.CursorKind
        names = (
            "UNEXPOSED_EXPR",
            "PAREN_EXPR",
            "CSTYLE_CAST_EXPR",
            "CXX_STATIC_CAST_EXPR",
            "CXX_REINTERPRET_CAST_EXPR",
            "CXX_CONST_CAST_EXPR",
            "CXX_FUNCTIONAL_CAST_EXPR",
        )
        return tuple(getattr(ck, name) for name in names if hasattr(ck, name))

    @staticmethod
    def _build_parents(root) -> Dict[int, Any]:
        """Child-hash -> parent map over one expression subtree."""
        parents: Dict[int, Any] = {}
        stack = [root]
        while stack:
            current = stack.pop()
            for child in current.get_children():
                parents[child.hash] = current
                stack.append(child)
        return parents

    def _skip_wrappers_up(self, node, parents: Dict[int, Any]):
        """The first enclosing node that is not a paren/cast wrapper."""
        parent = parents.get(node.hash)
        while parent is not None and parent.kind in self._wrapper_kinds:
            parent = parents.get(parent.hash)
        return parent

    def _strip_wrappers_down(self, node):
        """Descend through paren/cast wrappers to the value they wrap."""
        while node is not None and node.kind in self._wrapper_kinds:
            children = list(node.get_children())
            node = children[0] if children else None
        return node

    @staticmethod
    def _extent_contains(outer, inner) -> bool:
        return (
            outer.extent.start.offset <= inner.extent.start.offset
            and inner.extent.end.offset <= outer.extent.end.offset
        )

    def _tainted_param_decls(self, method_cursor) -> Dict[int, str]:
        """External-input parameter decls of this handler, by cursor hash.

        The seed of taint: a DECL_REF_EXPR whose ``.referenced`` hashes to one of
        these is a use of that parameter. Framework params (opCode/cmdSeq/portNum)
        are dropped - the framework, not the external source, supplies them. Keyed
        by hash so a struct field that merely shares a parameter's *name* (a
        ``.index`` field colliding with an ``index`` param) is a different cursor and cannot match."""
        ck = self._cindex.CursorKind
        return {
            arg.hash: arg.spelling
            for arg in method_cursor.get_arguments()
            if arg.kind == ck.PARM_DECL
            and arg.spelling
            and arg.spelling not in FRAMEWORK_PARAMS
        }

    def _classify_taint_ref(self, decl_ref, parents: Dict[int, Any]) -> Optional[str]:
        """One reference to a tainted decl: ``payload`` | ``value`` | None.

        ``None`` means the reference is consumed by a buffer *metadata* accessor
        (getSize()/getData()/getContext() whose result is only compared, not read
        into) - FSW-set, not attacker payload, so it does not taint. ``payload``
        is a byte read (getData()[i], or getData()/deserialize whose result is
        indexed / further deserialized). ``value`` is any other use (a scalar
        command arg, an index)."""
        ck = self._cindex.CursorKind
        parent = self._skip_wrappers_up(decl_ref, parents)
        if parent is None or parent.kind != ck.MEMBER_REF_EXPR:
            return "value"
        call = self._skip_wrappers_up(parent, parents)
        if call is None or call.kind != ck.CALL_EXPR:
            return "value"
        name = parent.spelling or ""
        if name in BUFFER_PAYLOAD_ACCESSORS:
            return "payload"
        if name not in BUFFER_METADATA_ACCESSORS:
            # An unknown accessor on the parameter: keep it as taint rather than
            # silently dropping a possible payload read (the safe direction).
            return "value"
        # A metadata accessor: payload only if its result is read into.
        consumer = self._skip_wrappers_up(call, parents)
        if consumer is not None and consumer.kind == ck.ARRAY_SUBSCRIPT_EXPR:
            children = list(consumer.get_children())
            if children and self._extent_contains(children[0], call):
                return "payload"  # getData()[i] dereferences the bytes
        if consumer is not None and consumer.kind == ck.MEMBER_REF_EXPR:
            outer_call = self._skip_wrappers_up(consumer, parents)
            if (
                outer_call is not None
                and outer_call.kind == ck.CALL_EXPR
                and (consumer.spelling or "") in BUFFER_PAYLOAD_ACCESSORS
            ):
                return "payload"  # getData()/getSerializeRepr().deserialize(...)
        return None

    def _classify_condition(
        self, node, tainted: Dict[int, str], tainted_locals: Dict[int, Tuple[str, str]]
    ) -> Tuple[Optional[str], List[str]]:
        """Resolve how an expression depends on external input.

        Returns ``(kind, params)`` with kind in payload/param/value/None. Walks
        the subtree: a paramGet_<NAME> call is a parameter read; a DECL_REF to a
        tainted param (or a tainted local) contributes taint of its own kind,
        minus the metadata-accessor suppression above. Ranks payload over param
        over value so the strongest exposure wins; ``params`` names the
        contributing tokens for the report."""
        ck = self._cindex.CursorKind
        parents = self._build_parents(node)
        by_kind: Dict[str, set] = {"payload": set(), "param": set(), "value": set()}
        for sub in node.walk_preorder():
            if sub.kind == ck.CALL_EXPR:
                referenced = sub.referenced
                name = (referenced.spelling if referenced is not None else "") or ""
                if name.startswith(PARAM_GET_PREFIX):
                    by_kind["param"].add(name[len(PARAM_GET_PREFIX) :])
            elif sub.kind == ck.DECL_REF_EXPR and sub.referenced is not None:
                key = sub.referenced.hash
                if key in tainted:
                    kind = self._classify_taint_ref(sub, parents)
                    if kind is not None:
                        by_kind[kind].add(tainted[key])
                elif key in tainted_locals:
                    local_kind, disp = tainted_locals[key]
                    by_kind[local_kind].add(disp or sub.spelling or "")
        for kind in ("payload", "param", "value"):
            if by_kind[kind]:
                return kind, sorted(by_kind[kind])
        return None, []

    @staticmethod
    def _var_initializer(var_decl):
        """The initializer expression of a VAR_DECL, or None for a bare decl.

        libclang lists a local's type references first, then the initializer, so
        the initializer is the last child unless the decl has no initializer (its
        last child is then a type/template/namespace reference)."""
        children = list(var_decl.get_children())
        if not children:
            return None
        last = children[-1]
        ref_kinds = last.kind.name in (
            "TYPE_REF",
            "TEMPLATE_REF",
            "NAMESPACE_REF",
            "OVERLOADED_DECL_REF",
        )
        return None if ref_kinds else last

    def _deserialize_targets(self, method_cursor):
        """Yield ``(call, object_hash)`` for buf.deserialize(...)-style calls, so
        the local the bytes are read *into* can be marked payload-tainted."""
        ck = self._cindex.CursorKind
        for node in method_cursor.walk_preorder():
            if node.kind != ck.CALL_EXPR:
                continue
            referenced = node.referenced
            if referenced is None or (referenced.spelling or "") not in BUFFER_PAYLOAD_ACCESSORS:
                continue
            object_hash = None
            for child in node.get_children():
                if child.kind != ck.MEMBER_REF_EXPR:
                    continue
                for base in child.get_children():
                    stripped = self._strip_wrappers_down(base)
                    if (
                        stripped is not None
                        and stripped.kind == ck.DECL_REF_EXPR
                        and stripped.referenced is not None
                    ):
                        object_hash = stripped.referenced.hash
                break
            yield node, object_hash

    def _compute_local_taint(
        self, method_cursor, tainted: Dict[int, str]
    ) -> Dict[int, Tuple[str, str]]:
        """Locals provably derived from external input: hash -> (kind, name).

        A fixpoint over the body. A local initialized from a tainted value (a
        scalar param, a buffer payload read, or a paramGet call) inherits that
        taint; a local initialized only from buffer *metadata* (id = getContext())
        does not - which is why the BufferManager id/context locals stay untainted.
        Also handles the ``buf.deserialize(local)`` out-parameter idiom, where the
        bytes are read into ``local``."""
        ck = self._cindex.CursorKind
        var_decls = [
            n for n in method_cursor.walk_preorder() if n.kind == ck.VAR_DECL
        ]
        if not var_decls:
            return {}
        var_hashes = {v.hash for v in var_decls}
        tainted_locals: Dict[int, Tuple[str, str]] = {}
        changed = True
        while changed:
            changed = False
            for var in var_decls:
                if var.hash in tainted_locals:
                    continue
                init = self._var_initializer(var)
                if init is None:
                    continue
                kind, params = self._classify_condition(init, tainted, tainted_locals)
                if kind is not None:
                    tainted_locals[var.hash] = (kind, params[0] if params else "")
                    changed = True
            for call, object_hash in self._deserialize_targets(method_cursor):
                if object_hash is None:
                    continue
                if object_hash not in tainted and object_hash not in tainted_locals:
                    continue
                disp = tainted.get(object_hash) or tainted_locals.get(
                    object_hash, ("", "")
                )[1]
                for arg in call.get_arguments():
                    for sub in arg.walk_preorder():
                        if (
                            sub.kind == ck.DECL_REF_EXPR
                            and sub.referenced is not None
                            and sub.referenced.hash in var_hashes
                            and sub.referenced.hash not in tainted_locals
                        ):
                            tainted_locals[sub.referenced.hash] = ("payload", disp)
                            changed = True
        return tainted_locals

    def _scan_asserts(self, method_cursor, info: MethodInfo) -> None:
        """Record FW_ASSERT sites whose condition an external input can falsify.

        FW_ASSERT expands to a ternary, so each site's condition is a real AST
        node. Taint is decided on resolved declarations/types (see
        ``_classify_condition``), not on identifier text, which is what removes
        the name-collision and buffer-metadata false positives. Only this body's
        own asserts are scanned (not one nested in a helper). For any site whose
        condition AST cannot be recovered - asserts compiled out, or an
        unexpanded macro form - the site falls back to the source-text param
        match so coverage does not regress."""
        location = method_cursor.extent.start
        if location is None or location.file is None:
            return
        source = self._source_text(location.file.name)
        if not source:
            return
        start = method_cursor.extent.start.offset
        end = method_cursor.extent.end.offset
        body = source[start:end]
        macro_matches = list(ASSERT_MACRO_RE.finditer(body))
        if not macro_matches:
            return

        self._wrapper_kinds = self._wrapper_kind_set()
        ck = self._cindex.CursorKind
        tainted = self._tainted_param_decls(method_cursor)
        tainted_locals = self._compute_local_taint(method_cursor, tainted)

        # Each FW_ASSERT expands to a ternary; the assert's condition is that
        # ternary's first child. Index the ternaries by their start offset, which
        # (for a macro expansion) is the offset of the FW_ASSERT token itself.
        cond_ops: Dict[int, Any] = {}
        for node in method_cursor.walk_preorder():
            if node.kind == ck.CONDITIONAL_OPERATOR:
                cond_ops.setdefault(node.extent.start.offset, node)

        params = self._handler_param_names(method_cursor)
        param_matchers = [
            (name, re.compile(rf"\b{re.escape(name)}\b")) for name in params
        ]

        for match in macro_matches:
            condition_text = _first_macro_arg(body, match.end() - 1)
            if condition_text is None:
                continue
            # isConnected_<port>_OutputPort inside a FW_ASSERT is the reboot
            # trigger, not a guard: the port MUST be connected or the assert
            # FATALs. Record it as asserted-connected (the unconnected-port check
            # flags it when the topology leaves it unconnected).
            for isconn in IS_CONNECTED_CALL_RE.finditer(condition_text):
                info.asserted_connected_ports.add(isconn.group("port"))
            abs_off = start + match.start()
            line = source.count("\n", 0, abs_off) + 1
            cond_op = cond_ops.get(abs_off)
            if cond_op is None:
                # Tolerate a small offset drift between the macro token and the
                # expanded ternary's recorded start.
                candidates = [
                    node
                    for off, node in cond_ops.items()
                    if abs_off <= off <= start + match.end()
                ]
                cond_op = min(
                    candidates,
                    key=lambda n: n.extent.end.offset - n.extent.start.offset,
                    default=None,
                )

            source_kind: Optional[str] = None
            referenced: List[str] = []
            if cond_op is not None:
                children = list(cond_op.get_children())
                if children:
                    kind, taint_params = self._classify_condition(
                        children[0], tainted, tainted_locals
                    )
                    if kind is not None:
                        source_kind = ASSERT_SOURCE_BY_KIND[kind]
                        referenced = taint_params
            else:
                # AST condition unavailable: fall back to source-text matching.
                referenced = sorted(
                    name for name, matcher in param_matchers if matcher.search(condition_text)
                )
                if referenced:
                    source_kind = ASSERT_SOURCE_INPUT
                    logger.debug(
                        f"    assert AST unavailable at {location.file.name}:{line}; "
                        f"text fallback matched {referenced}"
                    )

            if source_kind is None:
                continue
            info.input_asserts.append(
                {
                    "file": location.file.name,
                    "line": line,
                    "cond": _collapse_whitespace(condition_text),
                    "params": referenced,
                    "source": source_kind,
                }
            )

        # A port asserted-connected is not guarded: _scan_call added it to
        # guarded_ports on seeing the isConnected call, but inside a FW_ASSERT it
        # is the reboot trigger. Drop it so the unconnected-port check is not
        # suppressed (an if/?: guard on the same port, if any, cannot save the
        # separate assert - it still FATALs when unconnected).
        info.guarded_ports -= info.asserted_connected_ports

    def _passes_byte_stream_arg(self, node) -> bool:
        """Whether a call passes at least one Fw::Buffer / CircularBuffer argument.

        Decided on the argument's resolved type (not its name), so a scalar arg -
        an FSW-set message id, an index - never matches. The object a method is
        invoked on is not among get_arguments(), so ``buf.method(scalar)`` does
        not count buf itself; only an explicit buffer *argument* does."""
        with suppress(AttributeError, ValueError):
            for arg in node.get_arguments():
                type_name = arg.type.spelling or ""
                if any(sub in type_name for sub in BYTE_STREAM_ARG_TYPES):
                    return True
        return False

    def _record_allocation(self, node, info: MethodInfo, kind: str) -> None:
        """Record one heap-allocation site in this body."""
        location = node.location
        if location is None or location.file is None:
            return
        info.allocations.append(
            {
                "kind": kind,
                "file": location.file.name,
                "line": location.line,
                "method": info.name,
            }
        )

    def _new_expr_kind(self, node) -> Optional[str]:
        """``new`` / ``new[]`` for a heap new-expression; None for placement-new.

        Placement-new (``new (buf) T``) constructs in caller-supplied storage - not
        a heap allocation - and clang emits the placement-argument parenthesis
        immediately after the ``new`` keyword, so a ``(`` as the first token after
        ``new`` marks any placement form (including ``new (std::nothrow) T``). Array
        vs scalar is decided by a ``[`` that precedes any initializer ``(`` - so a
        ctor argument that itself indexes (``new T(a[0])``) is not misread as an
        array new. When tokens are unavailable (a macro expansion) the site is kept
        as a plain ``new`` rather than dropped."""
        spellings = [tok.spelling for tok in node.get_tokens()]
        if len(spellings) >= 2 and spellings[0] == "new" and spellings[1] == "(":
            return None  # placement argument -> in-place construction, not a heap alloc
        lparen = spellings.index("(") if "(" in spellings else len(spellings)
        lbracket = spellings.index("[") if "[" in spellings else len(spellings)
        return "new[]" if lbracket < lparen else "new"

    @staticmethod
    def _delete_expr_kind(node) -> str:
        """``delete`` or ``delete[]`` for a delete-expression."""
        return "delete[]" if "[" in [tok.spelling for tok in node.get_tokens()] else "delete"

    def _scan_alloc_call(self, node, info: MethodInfo) -> None:
        """Record a call to a C allocator/deallocator or a smart-pointer factory.

        Matched on the callee's bare spelling, so ``std::malloc`` and ``malloc``
        (and ``std::make_unique`` / ``make_unique``) match the same name. A member
        method that merely shares one of these names - a memory pool's ``free()``,
        a ring buffer's ``malloc()`` - is not the C allocator, so only a free
        function (not a CXX_METHOD) counts."""
        cindex = self._cindex
        referenced = node.referenced
        name = (referenced.spelling if referenced is not None else node.spelling) or ""
        if name not in ALLOC_FREE_FUNCS and name not in MAKE_SMART_FUNCS:
            return
        if referenced is not None and referenced.kind == cindex.CursorKind.CXX_METHOD:
            return
        self._record_allocation(node, info, name)

    def _scan_call(
        self, node, info: MethodInfo, port_refs: List[Tuple[int, str]]
    ) -> None:
        """Record the callee, and anything its generated name reveals"""
        cindex = self._cindex
        referenced = node.referenced
        if referenced is None:
            # libclang emits CALL_EXPR nodes for implicit work too: constructor
            # calls, conversions and operators. Those carry no spelling and no
            # referenced declaration, and they cannot invoke a port, so they are
            # not a loss of information. Only a *named* call we failed to
            # resolve means the handler is no longer fully enumerated.
            if node.spelling:
                info.opaque = True
                logger.debug(
                    f"    opaque: unresolved call {node.spelling!r} in "
                    f"{info.cls}::{info.name}"
                )
            return
        # A blocking / expensive free-function call (C stdio, POSIX fd I/O)
        # - the rate-group critical-section cost signal.
        # Recorded before the method-kind filter below, since these are free
        # functions (FUNCTION_DECL), and gated off CXX_METHOD so a component's own
        # read()/open() helper is not mistaken for POSIX I/O.
        blocking_name = referenced.spelling or ""
        if (
            referenced.kind != cindex.CursorKind.CXX_METHOD
            and BLOCKING_CALL_RE.match(blocking_name)
        ):
            info.blocking_calls.add(blocking_name)
        if referenced.kind not in (
            cindex.CursorKind.CXX_METHOD,
            cindex.CursorKind.FUNCTION_TEMPLATE,
            cindex.CursorKind.CONSTRUCTOR,
        ):
            return
        callee = self._method_key(referenced)
        if callee is None:
            return
        info.calls.add(callee)
        if self._passes_byte_stream_arg(node):
            info.buffer_arg_callees.add(callee)

        # Generated helpers name what they act on. A <port>_out invoker keeps
        # resolution working even when the generated *ComponentAc.cpp is not
        # part of the compilation database.
        name = referenced.spelling or ""
        # Draining the queue marks this body as the component's pump: whatever
        # thread invokes it runs the queued component's async handlers.
        if name in ("doDispatch", "dispatchCurrentMessages"):
            info.pumps_queue = True
        # paramGet_<NAME>(valid) locks m_paramLock to read the parameter, so a
        # handler that calls it takes the parameter lock (briefly) while holding
        # whatever lock it already holds - a lock-order edge to m_paramLock.
        if name.startswith(PARAM_GET_PREFIX):
            info.reads_param = True
        for pattern, group, target in (
            (OUTPUT_INVOKER_RE, "port", info.ports),
            (IS_CONNECTED_RE, "port", info.guarded_ports),
            (INTERNAL_INVOKER_RE, "port", info.internal_dispatches),
            (TLM_WRITE_RE, "channel", info.tlm_writes),
        ):
            match = pattern.match(name)
            if match:
                target.add(match.group(group))
                if pattern is OUTPUT_INVOKER_RE:
                    port_refs.append((node.extent.start.offset, match.group(group)))
                if pattern is TLM_WRITE_RE:
                    # Credit the channel to the component that DECLARES tlmWrite_,
                    # not the lexical class - so an emit through a delegate's
                    # back-pointer counts for the declaring component.
                    owner = self._emit_owner(referenced)
                    if owner is not None:
                        info.tlm_writes_owner.setdefault(owner, set()).add(
                            match.group("channel")
                        )
        # An event helper names both the severity and the event: record both, so
        # the severity feeds the FATAL-path check and the name the dead-event one.
        event_match = EVENT_HELPER_RE.match(name)
        if event_match:
            info.event_severities.add(event_match.group("severity"))
            info.events_emitted.add(event_match.group("event"))
            owner = self._emit_owner(referenced)
            if owner is not None:
                info.events_emitted_owner.setdefault(owner, set()).add(
                    event_match.group("event")
                )

    def _emit_owner(self, referenced) -> Optional[str]:
        """The component that declares a tlmWrite_/log_ helper, from the callee's
        semantic_parent (its generated <Component>ComponentBase).

        This is the provenance fix: a helper/delegate class emits through a
        component back-pointer (m_cfdpManager->log_...), so the lexical class it
        appears in is not the component. The declaring component is where the
        channel/event actually belongs, and it is exactly the base class the
        generated helper is a member of. Returns None when the callee is not a
        generated component-base helper (so the caller keeps only the lexical
        attribution, which the whole-component aggregate already covers)."""
        parent = getattr(referenced, "semantic_parent", None)
        if parent is None:
            return None
        cls = self._qualified_class_name(parent)
        if cls and cls.endswith(COMPONENT_BASE_SUFFIX):
            return cls[: -len(COMPONENT_BASE_SUFFIX)]
        return None

    def _conditional_extent(self, node, children) -> Optional[Tuple[int, int]]:
        """Extent of a construct whose body runs conditionally, or None.

        Conservative: the whole construct's extent (condition included) is
        treated as conditional, so a port call anywhere under an if/switch/loop/
        ternary/short-circuit/catch is never reported unconditional. A call in a
        controlling condition is thus also treated as conditional - under-
        reporting, which is the safe direction (never a false "asserts always").
        """
        cindex = self._cindex
        conditional_kinds = (
            cindex.CursorKind.IF_STMT,
            cindex.CursorKind.SWITCH_STMT,
            cindex.CursorKind.FOR_STMT,
            cindex.CursorKind.WHILE_STMT,
            cindex.CursorKind.DO_STMT,
            cindex.CursorKind.CXX_FOR_RANGE_STMT,
            cindex.CursorKind.CONDITIONAL_OPERATOR,
            cindex.CursorKind.CXX_TRY_STMT,
        )
        if node.kind in conditional_kinds:
            return (node.extent.start.offset, node.extent.end.offset)
        if node.kind == cindex.CursorKind.BINARY_OPERATOR and self._is_short_circuit(
            node, children
        ):
            return (node.extent.start.offset, node.extent.end.offset)
        return None

    def _loop_extent(self, node) -> Optional[Tuple[int, int]]:
        """Extent of a loop construct, or None.

        Only actual loops (for/while/do/range-for), not every conditional: a port
        call inside a loop can run many times per handler call, which is what
        makes an output *array* invoked here fan out to every wired index rather
        than to a single computed one.
        """
        cindex = self._cindex
        loop_kinds = (
            cindex.CursorKind.FOR_STMT,
            cindex.CursorKind.WHILE_STMT,
            cindex.CursorKind.DO_STMT,
            cindex.CursorKind.CXX_FOR_RANGE_STMT,
        )
        if node.kind in loop_kinds:
            return (node.extent.start.offset, node.extent.end.offset)
        return None

    def _is_short_circuit(self, cursor, children) -> bool:
        """Whether a binary expression is && or || (its right operand runs
        conditionally on the left)."""
        if len(children) < 2:
            return False
        location = cursor.location
        if location is None or location.file is None:
            return False
        source = self._source_text(location.file.name)
        if not source:
            return False
        between = source[
            children[0].extent.end.offset : children[1].extent.start.offset
        ]
        return "&&" in between or "||" in between

    def _scan_body(self, method_cursor, info: MethodInfo) -> None:
        """Record calls, port references and member accesses in one body.

        A single pass. Assignment left-hand sides and conditional constructs are
        recorded as source ranges; a member reference is a write when it falls
        inside a write range, and a port invocation is unconditional when it
        falls outside every conditional range.
        """
        cindex = self._cindex
        write_ranges: List[Tuple[int, int]] = []
        conditional_ranges: List[Tuple[int, int]] = []
        loop_ranges: List[Tuple[int, int]] = []
        member_refs: List[Tuple[int, str]] = []
        port_refs: List[Tuple[int, str]] = []
        # Local (VAR_DECL hash) -> the member a non-const reference/pointer binds
        # to, so a write through the alias attributes to that member. Uses of the
        # alias (DECL_REF_EXPR) are collected like member refs and classified as a
        # read or write by the same write-range test.
        alias_members: Dict[int, str] = {}
        alias_refs: List[Tuple[int, str]] = []
        # Held-lock model raw material, resolved to spans at the end.
        atomic_acquisitions: List[dict] = []
        lock_events: List[Tuple[str, bool, int]] = []  # (lock_id, is_lock, offset)
        scopelock_acqs: List[dict] = []
        call_refs: List[Tuple[int, Tuple[str, str]]] = []  # (offset, callee) for spans

        # Parent links from clang's own AST. Reading a method-call chain the way
        # clang parses it - the outermost call, and whether clang made this call
        # the object of a further access - is what tells a mutation from an
        # accessor navigated for a read.
        parents: Dict[int, Any] = {}
        stack = [method_cursor]
        while stack:
            current = stack.pop()
            for child in current.get_children():
                parents[child.hash] = current
                stack.append(child)

        for node in method_cursor.walk_preorder():
            children = list(node.get_children())
            if children and self._writes_first_operand(node, children, parents):
                target = children[0].extent
                write_ranges.append((target.start.offset, target.end.offset))

            conditional = self._conditional_extent(node, children)
            if conditional is not None:
                conditional_ranges.append(conditional)

            loop = self._loop_extent(node)
            if loop is not None:
                loop_ranges.append(loop)

            if node.kind == cindex.CursorKind.MEMBER_REF_EXPR:
                member = self._scan_member_ref(node, info, port_refs)
                if member:
                    member_refs.append((node.extent.start.offset, member))
            elif node.kind == cindex.CursorKind.CALL_EXPR:
                self._scan_call(node, info, port_refs)
                self._scan_task_start(node, info)
                self._scan_alloc_call(node, info)
                lock_event = self._scan_lock_call(node, children)
                if lock_event is not None:
                    lock_events.append(lock_event)
                else:
                    atomic_member = self._atomic_handle_member(node, children)
                    if atomic_member is not None:
                        hold = self._atomic_hold_info(node, atomic_member, parents)
                        hold["lock_id"] = f"atomic:{atomic_member}"
                        hold["acquire"] = hold.pop("start")
                        atomic_acquisitions.append(hold)
                # Record the resolved callee's offset for lock-span propagation.
                referenced = node.referenced
                if referenced is not None and referenced.kind in (
                    cindex.CursorKind.CXX_METHOD,
                    cindex.CursorKind.FUNCTION_TEMPLATE,
                    cindex.CursorKind.CONSTRUCTOR,
                ):
                    callee = self._method_key(referenced)
                    if callee is not None:
                        call_refs.append((node.extent.start.offset, callee))
            elif node.kind == cindex.CursorKind.CXX_NEW_EXPR:
                new_kind = self._new_expr_kind(node)
                if new_kind is not None:  # None => placement-new, not a heap alloc
                    self._record_allocation(node, info, new_kind)
            elif node.kind == cindex.CursorKind.CXX_DELETE_EXPR:
                self._record_allocation(node, info, self._delete_expr_kind(node))
            elif node.kind == cindex.CursorKind.VAR_DECL:
                # A reference/pointer bound to a member (or member-array element):
                # remember the binding so later writes through the local count.
                aliased = self._aliased_member(node)
                if aliased is not None:
                    alias_members[node.hash] = aliased
                scopelock = self._scan_scopelock(node, parents)
                if scopelock is not None:
                    scopelock_acqs.append(scopelock)
            elif node.kind == cindex.CursorKind.DECL_REF_EXPR:
                referenced = node.referenced
                if referenced is not None:
                    aliased = alias_members.get(referenced.hash)
                    if aliased is not None:
                        alias_refs.append((node.extent.start.offset, aliased))
                    # Taking the address of a tlmWrite_<Channel> member (a
                    # function-pointer table, as Svc::SystemResources does for its
                    # per-core channels) populates that channel just as a direct
                    # call does - the invocation is only indirect. A call is a
                    # CALL_EXPR; this bare reference is the address-of form.
                    elif referenced.kind == cindex.CursorKind.CXX_METHOD:
                        tlm = TLM_WRITE_RE.match(referenced.spelling or "")
                        if tlm:
                            info.tlm_writes.add(tlm.group("channel"))

        # An alias use in a write range writes the aliased member; the direct
        # member-array-element store (m_arr[i] = ...) is already covered because
        # the member ref sits inside the subscript's write range.
        for offset, member in member_refs + alias_refs:
            if any(start <= offset < end for start, end in write_ranges):
                info.fields_written.add(member)
            else:
                info.fields_read.add(member)

        for offset, port in port_refs:
            if not any(start <= offset < end for start, end in conditional_ranges):
                info.unconditional_ports.add(port)
            if any(start <= offset < end for start, end in loop_ranges):
                info.looped_ports.add(port)

        method_end = method_cursor.extent.end.offset
        acquisitions = (
            self._pair_lock_calls(lock_events, method_end)
            + scopelock_acqs
            + atomic_acquisitions
        )
        self._record_lock_scopes(info, acquisitions, port_refs, call_refs)
        self._scan_asserts(method_cursor, info)

    def _resolve(self, key: Tuple[str, str], owned: Optional[Set[str]] = None):
        """Transitively resolve one handler to what it reaches.

        When ``owned`` is given (the classes making up one concrete component), a
        call through a base virtual also follows the override defined in those
        classes - e.g. a driver read loop in the base reaches recv_out only
        through the concrete component's sendBuffer/getBuffer override.

        Returns:
            (output port names, opaque, functions visited, extra recorded facts)
        """
        ports: Set[str] = set()
        guarded: Set[str] = set()
        asserted_connected: Set[str] = set()
        looped: Set[str] = set()
        reads: Set[str] = set()
        writes: Set[str] = set()
        locks: Set[str] = set()
        severities: Set[str] = set()
        tlm: Set[str] = set()
        events: Set[str] = set()
        dispatches: Set[str] = set()
        scoped_ports: Dict[str, Set[str]] = {}
        scoped_calls: Dict[str, Set[Tuple[str, str]]] = {}
        # Lock ids held anywhere in the closure (a callee runs with the caller's
        # held locks, so a lock taken anywhere coordinates the component's state).
        held_locks: Set[str] = set()
        nested_locks: Set[Tuple[str, str]] = set()
        atomic_reentrant: Set[str] = set()
        reads_param = False
        pumps = False
        opaque = False
        blocking: Set[str] = set()
        # Heap-allocation sites reachable anywhere in this handler's call closure -
        # every one is on a runtime path, so the check flags them WARNING (vs the
        # construction/init-only sites, which surface only in the whole-component
        # aggregate and are INFO).
        allocations: List[dict] = []
        seen: Set[Tuple[str, str]] = set()
        # Methods reached through a byte-stream buffer argument somewhere in the
        # closure. Their own input_asserts parse attacker bytes, so they roll up;
        # a callee reached only through scalar args (an FSW-set message id) does
        # not, which is what keeps its bound-check assert from being a byte-stream
        # false positive.
        buffer_reached: Set[Tuple[str, str]] = set()
        stack = [key]

        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)

            info = self.methods.get(current)
            if info is None:
                # Not defined in any parsed TU. Its name may still identify a
                # port invoker, which _scan_body already recorded at the call
                # site, so treat it as a leaf rather than as opaque.
                continue

            ports |= info.ports
            guarded |= info.guarded_ports
            asserted_connected |= info.asserted_connected_ports
            looped |= info.looped_ports
            reads |= info.fields_read
            writes |= info.fields_written
            locks |= info.locks_touched
            severities |= info.event_severities
            tlm |= info.tlm_writes
            events |= info.events_emitted
            dispatches |= info.internal_dispatches
            reads_param = reads_param or info.reads_param
            atomic_reentrant |= info.atomic_reentrant
            nested_locks |= info.nested_locks
            held_locks |= info.held_locks
            for lock_id, sp in info.scoped_ports.items():
                scoped_ports.setdefault(lock_id, set()).update(sp)
            for lock_id, sc in info.scoped_calls.items():
                scoped_calls.setdefault(lock_id, set()).update(sc)
            pumps = pumps or info.pumps_queue
            opaque = opaque or info.opaque
            blocking |= info.blocking_calls
            allocations.extend(info.allocations)
            stack.extend(info.calls - seen)
            # A byte-stream buffer handed to a callee activates that callee (and,
            # for an interface call, every override of it) as a byte-stream parser.
            for callee in info.buffer_arg_callees:
                buffer_reached.add(callee)
                for override in self._overrides.get(callee, ()):
                    buffer_reached.add(override)
                    if override not in seen:
                        stack.append(override)
            # Interface dispatch: a call resolved to an abstract base method (no
            # parsed body) reaches every concrete override - the virtual call
            # libclang sees only as the base's static type (m_detector->detect).
            for call in info.calls:
                if call in self.methods:
                    continue  # base has a body; it was followed directly
                stack.extend(
                    override
                    for override in self._overrides.get(call, ())
                    if override not in seen
                )
            # Virtual dispatch: a call resolved to a base (SocketComponentHelper::
            # sendBuffer) also reaches the same-named override in the concrete
            # component's own classes - libclang only sees the base's static type,
            # so follow the override by name within `owned`.
            if owned is not None:
                for _call_cls, call_name in info.calls:
                    for cls in owned:
                        override = (cls, call_name)
                        if override in self.methods and override not in seen:
                            stack.append(override)

        # A field is a write wherever it is written, so reads are the rest.
        # Unconditional ports are the handler's OWN body only: a port invoked
        # unconditionally inside a helper is only unconditional for the handler
        # if the helper is called unconditionally, which this closure does not
        # track - so restrict to the root body and under-report (never over-claim
        # a guaranteed assert).
        root = self.methods.get(key)
        extra = {
            "guarded_ports": sorted(guarded),
            "asserted_connected_ports": sorted(asserted_connected),
            "unconditional_ports": sorted(root.unconditional_ports) if root else [],
            # Aggregated across the closure (like ports): an output array driven
            # in a loop anywhere the handler reaches fans out to every index.
            "looped_ports": sorted(looped),
            "fields_written": sorted(writes),
            "fields_read": sorted(reads - writes),
            "locks_taken": sorted(locks),
            "reads_param": reads_param,
            # Lock id -> ports held across it, unioned over the closure (a lock's
            # scoped ports live in whichever method takes the lock, e.g. a helper
            # that takes a lock and then calls out, and roll up to its handler).
            "scoped_ports": {
                lock_id: sorted(p) for lock_id, p in sorted(scoped_ports.items())
            },
            # The lock ids held anywhere in the closure - the data-race
            # coordination set (this->lock() -> <guarded>, plus explicit mutex /
            # atomic ids). The guarded-port mutex a guarded input-port handler
            # holds over its whole body is a topology fact the check adds.
            "held_locks": sorted(held_locks),
            "nested_locks": sorted([list(pair) for pair in nested_locks]),
            "atomic_reentrant": sorted(atomic_reentrant),
            "event_severities": sorted(severities),
            # Aggregated across the whole call closure (like ports), so a channel
            # written only in a helper counts as written for the handler.
            "tlm_writes": sorted(tlm),
            "events_emitted": sorted(events),
            "internal_dispatches": sorted(dispatches),
            "pumps_queue": pumps,
            # Input-tainted asserts: the handler's own body (its parameters seed
            # taint directly) plus any callee reached through a byte-stream buffer
            # argument (it parses attacker bytes, so its size/state asserts are
            # byte-stream reachable). A callee reached only through scalar args is
            # excluded - the interprocedural arg->param gate that keeps a value
            # like an FSW-set message id from rolling up.
            "input_asserts": self._closure_input_asserts(
                key, root, buffer_reached
            ),
            # Every allocation site reachable from this handler, deduped by
            # (file, line, kind). Reached on a runtime path => a runtime hazard.
            "allocations": _dedup_allocations(allocations),
            # Blocking/expensive calls anywhere in the closure (file I/O)
            # - a rate-group critical-section cost signal.
            "blocking_calls": sorted(blocking),
        }
        return ports, opaque, len(seen), extra

    def _closure_input_asserts(
        self,
        key: Tuple[str, str],
        root: Optional[MethodInfo],
        buffer_reached: Set[Tuple[str, str]],
    ) -> List[dict]:
        """Roll up input-tainted asserts over the closure: the root handler's own,
        plus those of every byte-stream-activated callee, deduped by file:line."""
        collected: List[dict] = list(root.input_asserts) if root else []
        for member in buffer_reached:
            if member == key:
                continue
            info = self.methods.get(member)
            if info is not None:
                collected.extend(info.input_asserts)
        seen_sites: Set[Tuple[str, int, str]] = set()
        unique: List[dict] = []
        for assert_site in collected:
            site_key = (
                assert_site.get("file", ""),
                assert_site.get("line", 0),
                assert_site.get("cond", ""),
            )
            if site_key in seen_sites:
                continue
            seen_sites.add(site_key)
            unique.append(assert_site)
        return sorted(unique, key=lambda a: (a["line"], a["cond"]))

    def _build_override_map(self) -> Dict[Tuple[str, str], Set[Tuple[str, str]]]:
        """Base virtual (class, method) -> the concrete overrides parsed for it.

        A call through an interface pointer (``m_detector->detect(...)``) resolves
        to the abstract base's method, which has no body, so the closure dead-ends
        there. This map lets ``_resolve`` follow every parsed override defined in a
        subclass - modeling the dynamic dispatch libclang cannot see statically.
        Keyed by the overridden base method so ``Svc::FrameDetector::detect`` maps
        to a concrete subclass's ``detect`` override and any sibling detector."""
        base_cache: Dict[str, Set[str]] = {}
        overrides: Dict[Tuple[str, str], Set[Tuple[str, str]]] = {}
        for cls, name in self.methods:
            bases = base_cache.get(cls)
            if bases is None:
                bases = self._transitive_bases(cls)
                base_cache[cls] = bases
            for base in bases:
                overrides.setdefault((base, name), set()).add((cls, name))
        return overrides

    def build_flow_map(self) -> dict:
        """Resolve every handler in the graph into the output ports it reaches"""
        components: Dict[str, dict] = {}
        # Precompute interface-dispatch overrides once for all handler resolves.
        self._overrides = self._build_override_map()

        for cls, name in sorted(self.methods):

            internal_match = INTERNAL_HANDLER_RE.match(name)
            # Check the internal form first: it also matches PORT_HANDLER_RE,
            # which would otherwise name the port "<port>_internalInterface".
            port_match = None if internal_match else PORT_HANDLER_RE.match(name)
            cmd_match = CMD_HANDLER_RE.match(name)
            param_entry = PARAM_HOOK_ENTRIES.get(name)
            if (
                not port_match
                and not cmd_match
                and not internal_match
                and param_entry is None
            ):
                continue

            # Attribute the handler to the component it implements. Inheritance
            # is authoritative; the class name is only a fallback for a class
            # whose base was not in any parsed translation unit.
            if cls.endswith(COMPONENT_BASE_SUFFIX):
                component = cls[: -len(COMPONENT_BASE_SUFFIX)]
            else:
                component = self.class_component.get(cls, cls)

            if internal_match:
                entry = internal_match.group("port")
            elif port_match:
                entry = port_match.group("port")
            elif cmd_match:
                entry = f"cmd:{cmd_match.group('cmd')}"
            else:
                entry = param_entry

            ports, opaque, visited, extra = self._resolve((cls, name))

            # Keep only fields belonging to this component's own classes. A
            # handler that touches a Fw::Buffer's members, or a std container's
            # internals, is not sharing this component's state.
            base_cls = f"{component}{COMPONENT_BASE_SUFFIX}"
            owned = {cls, base_cls}
            for facet in ("fields_read", "fields_written", "atomic_reentrant"):
                extra[facet] = [
                    member
                    for member in extra[facet]
                    if member.rsplit("::", 1)[0] in owned
                ]
            # Held-lock ids that belong to this component: its guarded-port mutex
            # (a this->lock() span) and its own mutex/atomic members. A lock id
            # naming another class's member is not this component's synchronization.
            # Locks declared in the generated *ComponentBase (m_paramLock,
            # m_eventLock, m_guardedPortMutex) are framework LEAF locks the
            # param/event/guarded machinery takes and releases internally around a
            # single read/store - never held across a handler's own member access
            # or out-call. So a lock-id naming an impl-class member counts; a base
            # framework mutex does not (that over-approximation is exactly what
            # made a handler's paramGet look like it serialized a plain
            # member). The guarded-port mutex the user DOES hold is the explicit
            # this->lock() span, modeled as <guarded>, which is always kept.
            impl_owned = owned - {base_cls}
            extra["scoped_ports"] = {
                lock_id: ports
                for lock_id, ports in extra["scoped_ports"].items()
                if _lock_id_owned(lock_id, impl_owned)
            }
            extra["held_locks"] = [
                lid for lid in extra["held_locks"] if _lock_id_owned(lid, impl_owned)
            ]
            extra["nested_locks"] = [
                pair
                for pair in extra["nested_locks"]
                if _lock_id_owned(pair[0], impl_owned)
                and _lock_id_owned(pair[1], impl_owned)
            ]
            extra["locks_taken"] = [
                member
                for member in extra["locks_taken"]
                if member.rsplit("::", 1)[0] in impl_owned
            ]

            comp_entry = components.setdefault(
                component, {"class": cls, "handlers": {}}
            )
            existing = comp_entry["handlers"].get(entry)
            if existing is None:
                comp_entry["handlers"][entry] = {
                    "ports": sorted(ports),
                    "opaque": opaque,
                    "functions_visited": visited,
                    **extra,
                }
            else:
                # A handler defined in both the base and the implementation:
                # union the results and stay conservative about opacity.
                existing["ports"] = sorted(set(existing["ports"]) | ports)
                existing["opaque"] = existing["opaque"] or opaque
                existing["functions_visited"] += visited
                for facet, values in extra.items():
                    if isinstance(values, bool):
                        # pumps_queue / reads_param: any body that does it counts.
                        existing[facet] = bool(existing.get(facet, False)) or values
                    elif facet == "input_asserts":
                        # A list of dicts is unhashable; dedup by (line, cond).
                        existing[facet] = _merge_input_asserts(
                            existing.get(facet, []), values
                        )
                    elif facet == "allocations":
                        # A list of dicts too; dedup by (file, line, kind).
                        existing[facet] = _dedup_allocations(
                            existing.get(facet, []) + values
                        )
                    elif facet == "scoped_ports":
                        # lock_id -> ports: union the port set per lock (the
                        # base+impl split is rare; union keeps every span).
                        merged = {k: set(v) for k, v in existing.get(facet, {}).items()}
                        for k, vals in values.items():
                            merged.setdefault(k, set()).update(vals)
                        existing[facet] = {k: sorted(v) for k, v in sorted(merged.items())}
                    elif facet == "nested_locks":
                        # list of [holder, acquired] pairs; dedup as tuples.
                        merged_pairs = {tuple(p) for p in existing.get(facet, [])}
                        merged_pairs |= {tuple(p) for p in values}
                        existing[facet] = sorted([list(p) for p in merged_pairs])
                    else:
                        existing[facet] = sorted(
                            set(existing.get(facet, [])) | set(values)
                        )

            logger.debug(
                f"  {component}.{entry} -> {sorted(ports)}"
                f"{' (opaque)' if opaque else ''}"
            )

        self._attach_tasks(components)
        self._attach_emitted_telemetry(components)
        self._attach_allocations(components)

        return {
            "version": FLOW_FORMAT_VERSION,
            "implemented_by": dict(sorted(self.class_component.items())),
            "compile_commands": str(self.compile_commands),
            "parsed_files": self.parsed_files,
            "failed_files": self.failed_files,
            "not_generated": sorted(self.not_generated),
            "priority_inheritance": self._detect_priority_inheritance(),
            "components": components,
        }

    def _detect_priority_inheritance(self) -> Optional[bool]:
        """Whether the build's linked Os mutex inherits priority.

        Scans the Os mutex implementation sources in the compilation database
        (excluding the no-op Stub layer) for PTHREAD_PRIO_INHERIT. ``True`` when
        one sets it (F' Os/Posix/Mutex.cpp does), ``False`` when a non-stub Os
        mutex impl is present but none sets it, ``None`` when none was found so
        the protocol is undetermined - the priority-inversion / rate-group checks
        then keep their WARNING rather than suppressing on an unproven bound.

        Limitation: a build that compiles Posix but links a different layer would
        still read as True; distinguishing linked from merely-compiled is not
        possible from compile_commands alone."""
        try:
            entries = json.loads(Path(self.compile_commands).read_text())
        except (OSError, ValueError):
            return None
        impls = sorted(
            {
                entry["file"]
                for entry in entries
                if isinstance(entry, dict)
                and OS_MUTEX_IMPL_RE.search(entry.get("file", ""))
                and "/Stub/" not in entry.get("file", "")
            }
        )
        if not impls:
            return None
        return any(PRIO_INHERIT_TOKEN in _read_text_or_empty(p) for p in impls)

    def _attach_emitted_telemetry(self, components: Dict[str, dict]) -> None:
        """Per component, the telemetry channels written and events emitted
        anywhere in its C++ - every method of its own classes, not only the
        input-port handlers.

        Telemetry and events are commonly emitted from lifecycle hooks the FPP
        model generates - parametersLoaded, parameterUpdated - and the helpers
        they call, none of which is a port handler. The dead-telemetry check asks
        whether a channel is written *anywhere* in the component, so the union
        spans every attributed method. tlmWrite_<Channel> and log_<sev>_<Event>
        are always direct named calls, so this is complete even where a handler
        is opaque (an unresolved call cannot hide a write in the same body).
        A method in a shared mixin base attaches to every component that inherits
        it, the same rule _attach_tasks uses."""
        class_tlm: Dict[str, Set[str]] = {}
        class_events: Dict[str, Set[str]] = {}
        # Emits credited to the DECLARING component (semantic_parent of the
        # tlmWrite_/log_ helper), independent of the lexical class - this reclaims
        # an emit made through a delegate's back-pointer, which the class-ownership
        # union below cannot see (the helper class is owned by no component).
        owner_tlm: Dict[str, Set[str]] = {}
        owner_events: Dict[str, Set[str]] = {}
        for (cls, _name), method in self.methods.items():
            if method.tlm_writes:
                class_tlm.setdefault(cls, set()).update(method.tlm_writes)
            if method.events_emitted:
                class_events.setdefault(cls, set()).update(method.events_emitted)
            for comp, names in method.tlm_writes_owner.items():
                owner_tlm.setdefault(comp, set()).update(names)
            for comp, names in method.events_emitted_owner.items():
                owner_events.setdefault(comp, set()).update(names)
        if not (class_tlm or class_events or owner_tlm or owner_events):
            return

        owned_by_component: Dict[str, Set[str]] = {}
        for impl_cls, component in self.class_component.items():
            owned_by_component.setdefault(component, set()).update(
                {impl_cls} | self._transitive_bases(impl_cls)
            )
        # A handler attributed directly to a ComponentBase (the impl class was
        # not parsed) still names its component; include that base's own class.
        for component, entry in components.items():
            owned_by_component.setdefault(component, set()).add(entry["class"])

        # A component may surface only through the declaring-component (owner)
        # attribution - every one of its emits comes via a delegate - so union the
        # owner-keyed components in too.
        for component in (
            set(owned_by_component) | set(owner_tlm) | set(owner_events)
        ):
            owned = owned_by_component.get(component, {component})
            tlm = set().union(
                *(class_tlm.get(c, set()) for c in owned), owner_tlm.get(component, set())
            )
            events = set().union(
                *(class_events.get(c, set()) for c in owned),
                owner_events.get(component, set()),
            )
            if not tlm and not events:
                continue
            comp_entry = components.setdefault(
                component, {"class": next(iter(owned)), "handlers": {}}
            )
            comp_entry["tlm_writes"] = sorted(tlm)
            comp_entry["events_emitted"] = sorted(events)

    def _attach_allocations(self, components: Dict[str, dict]) -> None:
        """Per component, every heap-allocation site anywhere in its own C++ - not
        only the input-port handlers.

        Constructors, init*/configure* setup and the private helpers they call are
        not port handlers, yet they are exactly where FSW legitimately allocates at
        init. So the whole-component universe of allocation sites is the union over
        every attributed method (like the telemetry aggregate). The check compares
        this universe against the per-handler closures (runtime-reachable sites) to
        split runtime hazards from construction/init-only allocation. A method in a
        shared mixin base attaches to every component that inherits it, the same
        rule _attach_tasks / _attach_emitted_telemetry use.

        Allocation calls (new/delete/malloc/make_unique/...) are always resolved at
        the site, so this is complete even where a handler is opaque - an
        unresolved call cannot hide a new/delete in the same body."""
        class_allocs: Dict[str, List[dict]] = {}
        for (cls, _name), method in self.methods.items():
            if method.allocations:
                class_allocs.setdefault(cls, []).extend(method.allocations)
        if not class_allocs:
            return

        owned_by_component: Dict[str, Set[str]] = {}
        for impl_cls, component in self.class_component.items():
            owned_by_component.setdefault(component, set()).update(
                {impl_cls} | self._transitive_bases(impl_cls)
            )
        # A handler attributed directly to a ComponentBase (the impl class was not
        # parsed) still names its component; include that base's own class.
        for component, entry in components.items():
            owned_by_component.setdefault(component, set()).add(entry["class"])

        for component, owned in owned_by_component.items():
            sites: List[dict] = []
            for cls in owned:
                sites.extend(class_allocs.get(cls, []))
            if not sites:
                continue
            comp_entry = components.setdefault(
                component, {"class": next(iter(owned)), "handlers": {}}
            )
            comp_entry["allocations"] = _dedup_allocations(sites)

    def _transitive_bases(self, root: str) -> Set[str]:
        """Every class ``root`` derives from, directly or indirectly."""
        seen: Set[str] = set()
        stack = [root]
        while stack:
            for base in self.class_bases.get(stack.pop(), ()):
                if base not in seen:
                    seen.add(base)
                    stack.append(base)
        return seen

    def _attach_tasks(self, components: Dict[str, dict]) -> None:
        """Record, per component, the Os::Task threads it spawns and the output
        ports each drives. A task started in a shared mixin base attaches to
        every component that inherits it (TcpClient, Udp, LinuxUartDriver, ...)."""
        class_tasks: Dict[str, Set[Tuple[str, str]]] = {}
        for (cls, _name), method in self.methods.items():
            if method.tasks_started:
                class_tasks.setdefault(cls, set()).update(method.tasks_started)
        if not class_tasks:
            return

        for impl_cls, component in self.class_component.items():
            owned = {impl_cls} | self._transitive_bases(impl_cls)
            routines: Set[Tuple[str, str]] = set()
            for owned_cls in owned:
                routines |= class_tasks.get(owned_cls, set())
            if not routines:
                continue
            comp_entry = components.setdefault(
                component, {"class": impl_cls, "handlers": {}}
            )
            tasks = comp_entry.setdefault("tasks", [])
            for routine in sorted(routines):
                ports, opaque, _visited, _extra = self._resolve(routine, owned=owned)
                tasks.append(
                    {
                        "name": routine[1],
                        "ports": sorted(ports),
                        "opaque": opaque,
                        # A task routine (a socket read/reconnect loop) runs for the
                        # life of the deployment, so any allocation it reaches is a
                        # runtime hazard just like a handler's.
                        "allocations": _extra["allocations"],
                    }
                )
                logger.debug(f"  {component} task {routine[1]} -> {sorted(ports)}")

    # ------------------------------------------------------------------
    # Entry point
    # ------------------------------------------------------------------

    def run(self) -> dict:
        """Parse every selected translation unit and produce the flow map"""
        units = self.load_translation_units()
        cached_flow = self._read_cached_flow()
        if cached_flow is not None:
            logger.info(
                f"Using cached C++ flow map ({len(units)} translation unit(s) unchanged)"
            )
            return cached_flow

        unit_results: List[Optional[_UnitResult]] = [None] * len(units)
        pending: List[Tuple[int, Tuple[Path, List[str]]]] = []
        for index, (source, args) in enumerate(units):
            cached_unit = self._read_cached_unit(source, args)
            if cached_unit is None:
                pending.append((index, (source, args)))
            else:
                unit_results[index] = cached_unit

        workers = min(self.jobs, len(pending)) if pending else 1
        logger.info(
            f"Parsing {len(pending)} changed translation unit(s) with "
            f"{workers} worker(s) ({len(units) - len(pending)} cached)"
        )

        with tqdm(
            total=len(pending),
            desc="Parsing C++",
            unit="unit",
            # Only on a real terminal, and never while --verbose logging is
            # sharing stderr (tqdm would shred the log).
            disable=not pending
            or not sys.stderr.isatty()
            or logger.isEnabledFor(logging.DEBUG),
            file=sys.stderr,
        ) as progress:
            if pending and workers == 1:
                cindex, clang_index = self.create_parser()
                for index, (source, args) in pending:
                    logger.debug(f"Parsing {source}")
                    unit_extractor = CallGraphExtractor(
                        self.compile_commands,
                        libclang_path=self.libclang_path,
                        system_includes=[],
                        jobs=1,
                    )
                    unit_extractor.parse_unit_with(
                        source, args, cindex, clang_index
                    )
                    result = _extract_unit_result(unit_extractor)
                    unit_results[index] = result
                    self._write_cached_unit(source, args, result)
                    progress.update(1)
            elif pending:
                pending_units = [unit for _, unit in pending]
                for (index, (source, args)), result in zip(
                    pending,
                    self._parallel_results(pending_units, workers),
                    strict=True,
                ):
                    unit_results[index] = result
                    self._write_cached_unit(source, args, result)
                    progress.update(1)

        for result in unit_results:
            if result is None:
                raise RuntimeError("C++ parsing did not produce a unit result")
            self._merge_unit_result(result)

        logger.info(
            f"Parsed {self.parsed_files} file(s), "
            f"{len(self.methods)} method definition(s)"
        )
        if self.not_generated:
            logger.info(
                f"Skipped {len(self.not_generated)} translation unit(s) not "
                f"produced by this deployment"
                + (
                    f" ({len(self.missing_autocode)} generated header(s) unavailable)"
                    if self.missing_autocode
                    else ""
                )
            )
        if self.failed_files:
            logger.warning(f"{len(self.failed_files)} file(s) failed to parse")
        if self.diagnostic_count:
            logger.warning(
                f"{self.diagnostic_count} parse error(s) across "
                f"{len(self.files_with_errors)} file(s); the flow map may be "
                f"incomplete. Check include paths in the compilation database."
            )
            for path in sorted(self.files_with_errors)[:5]:
                logger.warning(f"  {path}")

        data = self.build_flow_map()
        self._write_cached_flow(data)
        return data
