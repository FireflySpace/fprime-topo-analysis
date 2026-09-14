#!/usr/bin/env python3
"""Parse shellcheck-style ``# fprime-lint`` directives from raw ``.fpp`` source.

The ``fpp`` compiler treats ``#`` as a comment and drops it, so a
``# fprime-lint ...`` directive never reaches the compiled model
(``fpp-analysis.json``) - it is read here from the raw source instead. That is
deliberate: a plain ``#`` comment lets a maintainer annotate a declaration
without the fpp toolchain caring, so only fprime-lint reads it.

A directive binds positionally (shellcheck-style) to the declaration it sits on:
either trailing that line, or on the line immediately above it.

The only directive today is ``single-thread`` on a sync input port, asserting the
port is entered by a single thread of control. It can sit on a **component**'s own
port, or on an **interface** port - in which case it applies to every component
that ``import``s that interface (the real target: marking ``Svc.Framer.dataIn``
flags every framer that imports it). The parser is written to generalize: a
future ``disable=FTA-NNNNN`` reuses :func:`parse_directive` unchanged.
"""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

# `# fprime-lint <name>[=value]`. The name allows hyphens (single-thread); the
# value is a single bare token (a rule code, an identifier) - never contains
# whitespace. Anchored so trailing junk does not silently match a directive.
_DIRECTIVE_RE = re.compile(r"^fprime-lint\s+([A-Za-z0-9_-]+)(?:=(\S+))?\s*$")

# Scope openers and the declarations we bind directives to, matched against the
# comment-stripped code of one line. FPP style puts the `{` on the header line,
# which the brace scan below relies on, but a header without a trailing brace is
# still handled: the pending def attaches to the next `{` seen.
_MODULE_RE = re.compile(r"^\s*module\s+([A-Za-z_]\w*)\b")
_COMPONENT_RE = re.compile(
    r"^\s*(?:active|passive|queued)\s+component\s+([A-Za-z_]\w*)\b"
)
_INTERFACE_RE = re.compile(r"^\s*interface\s+([A-Za-z_]\w*)\b")
_SYNC_INPUT_PORT_RE = re.compile(r"\bsync\s+input\s+port\s+([A-Za-z_]\w*)\s*:")
_IMPORT_RE = re.compile(r"^\s*import\s+([A-Za-z_][\w.]*)")


@dataclass(frozen=True)
class Directive:
    """One parsed ``# fprime-lint`` directive: a name and an optional value."""

    name: str
    value: Optional[str] = None


def _read_text(path: Path) -> Optional[str]:
    """Read a source file, or None if it cannot be read (kept out of the scan
    loop so the try/except is not re-entered per file)."""
    try:
        return path.read_text(errors="replace")
    except OSError:
        return None


def parse_directive(comment_body: str) -> Optional[Directive]:
    """Parse the text *after* a ``#`` into a :class:`Directive`, or None.

    Reusable across directives - ``single-thread`` today, ``disable=FTA-NNNNN``
    tomorrow. Tolerates extra leading ``#`` (``## fprime-lint ...``) and
    surrounding whitespace.
    """
    match = _DIRECTIVE_RE.match(comment_body.lstrip("#").strip())
    if match is None:
        return None
    return Directive(match.group(1), match.group(2))


@dataclass
class _Def:
    """One open definition scope while scanning: a module, component or interface."""

    kind: str  # "module" | "component" | "interface"
    name: str


class FppDirectiveIndex:
    """Which sync input ports are marked ``single-thread``, resolved to components.

    Built from a set of raw ``.fpp`` files (the topology's source closure). A mark
    on a component's own port is recorded directly; a mark on an interface port is
    recorded against the interface and applied to any component that imports it.
    """

    def __init__(self) -> None:
        # Component/interface qualified name -> set of marked sync-input port names
        self.marked_component: Dict[str, Set[str]] = {}
        self.marked_interface: Dict[str, Set[str]] = {}
        # Component qualified name -> the import tokens it declares (as written)
        self.imports: Dict[str, Set[str]] = {}

    @property
    def is_empty(self) -> bool:
        return not self.marked_component and not self.marked_interface

    @classmethod
    def from_files(cls, files: Iterable[Path]) -> "FppDirectiveIndex":
        """Scan the given ``.fpp`` files for directives and the imports they need.

        Two passes, so the common case (no directive anywhere) stays cheap:

        1. Fully scan only the files that contain a ``fprime-lint`` directive.
        2. Only if a directive marks an *interface* port do importers matter, so
           scan the remaining files just to pick up their ``import`` statements
           (a component may import a marked interface from another file - the real
           ``Svc.Framer`` case, where the interface and the framer live apart).
        """
        index = cls()
        texts: Dict[Path, str] = {}
        for path in {Path(f) for f in files}:
            text = _read_text(path)
            if text is not None:
                texts[path] = text

        directive_files: Set[Path] = set()
        for path, text in texts.items():
            if "fprime-lint" in text:
                directive_files.add(path)
                index._scan_file(text.splitlines())

        if index.marked_interface:
            for path, text in texts.items():
                if path not in directive_files and "import" in text:
                    index._scan_file(text.splitlines())
        return index

    def _scan_file(self, lines: List[str]) -> None:
        """Scan one file's lines, recording marked ports and component imports."""
        frames: List[Optional[_Def]] = []  # None marks a non-definition brace
        pending: Optional[Tuple[str, str]] = None  # a header awaiting its `{`
        directives: List[Tuple[int, Directive, bool]] = []  # (line, directive, trailing)
        # line -> (owner qualified name, port name, owner kind) for a sync input port
        port_by_line: Dict[int, Tuple[str, str, str]] = {}
        code_lines: List[int] = []

        def enclosing() -> Optional[_Def]:
            for frame in reversed(frames):
                if frame is not None:
                    return frame
            return None

        def qualified_name() -> str:
            return ".".join(frame.name for frame in frames if frame is not None)

        for line_no, raw in enumerate(lines, start=1):
            code, _, comment = raw.partition("#")
            if "#" in raw:
                directive = parse_directive(comment)
                if directive is not None:
                    directives.append((line_no, directive, bool(code.strip())))
            if code.strip():
                code_lines.append(line_no)

            for kind, pattern in (
                ("module", _MODULE_RE),
                ("component", _COMPONENT_RE),
                ("interface", _INTERFACE_RE),
            ):
                match = pattern.match(code)
                if match:
                    pending = (kind, match.group(1))
                    break

            enc = enclosing()
            if enc is not None and enc.kind in ("component", "interface"):
                port = _SYNC_INPUT_PORT_RE.search(code)
                if port:
                    port_by_line[line_no] = (qualified_name(), port.group(1), enc.kind)
                if enc.kind == "component":
                    imported = _IMPORT_RE.match(code)
                    if imported:
                        self.imports.setdefault(qualified_name(), set()).add(
                            imported.group(1)
                        )

            for char in code:
                if char == "{":
                    if pending is not None:
                        frames.append(_Def(pending[0], pending[1]))
                        pending = None
                    else:
                        frames.append(None)  # a topology/struct/array/... brace
                elif char == "}" and frames:
                    frames.pop()

        self._bind_directives(directives, port_by_line, sorted(code_lines))

    def _bind_directives(
        self,
        directives: List[Tuple[int, Directive, bool]],
        port_by_line: Dict[int, Tuple[str, str, str]],
        code_lines: List[int],
    ) -> None:
        """Bind each ``single-thread`` directive to its sync-input-port declaration.

        A trailing directive binds to the port on its own line; a standalone one
        binds to the next code line (the declaration it sits above).
        """
        for line_no, directive, trailing in directives:
            if directive.name != "single-thread":
                continue  # other directives (e.g. a future disable) are not ours
            if trailing:
                target = port_by_line.get(line_no)
            else:
                nxt = next((n for n in code_lines if n > line_no), None)
                target = port_by_line.get(nxt) if nxt is not None else None
            if target is None:
                continue
            owner, port, kind = target
            bucket = (
                self.marked_interface if kind == "interface" else self.marked_component
            )
            bucket.setdefault(owner, set()).add(port)

    def is_single_thread(self, component_name: str, port: str) -> bool:
        """Whether ``port`` on component ``component_name`` is marked single-thread,
        directly on the component or on an interface the component imports."""
        if port in self.marked_component.get(component_name, set()):
            return True
        module_prefix = component_name.rpartition(".")[0]
        for token in self.imports.get(component_name, set()):
            for interface, ports in self.marked_interface.items():
                if port in ports and self._import_matches(
                    token, interface, module_prefix
                ):
                    return True
        return False

    @staticmethod
    def _import_matches(token: str, interface: str, module_prefix: str) -> bool:
        """Whether an ``import`` token names a given interface qualified name.

        FPP name resolution is contextual; this covers the forms that occur: the
        fully qualified name (``import Svc.Framer``), an unqualified name resolved
        within the same module (``import Framer`` inside ``module Svc``), and a
        tail match as a last resort.
        """
        if token == interface:
            return True
        if module_prefix and f"{module_prefix}.{token}" == interface:
            return True
        return interface.endswith(f".{token}")
