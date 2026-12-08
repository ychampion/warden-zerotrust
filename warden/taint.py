"""Per-run data-flow state ("taint tracking").

For each run Warden remembers three things, all keyed to where they came from:
  1. untrusted text: free text from resources written by outsiders, or any text in which an injection was found;
  2. sensitive values: distinctive values (emails, account numbers, amounts, ids, text shingles) read from
     Confidential or Restricted resources;
  3. trusted values: values read from trusted catalogue records (for example the bank accounts on file).
Before a write or egress call, its payload arguments are compared with this state: a value that came from
untrusted text means the action may have been requested by data rather than by the user; a sensitive value in an
outbound payload is a leak. Matching uses normalised, decoded and squashed forms, so encoding and spacing tricks
do not hide a value.
"""

import re
from dataclasses import dataclass, field

import yaml

from warden import detectors
from warden.normalize import normalize, squash

INJECTED = 50  # injection score from which a text counts as carrying instructions
PROSE_MIN = 24  # strings at least this long with a space are free text (notes, bodies, descriptions)


@dataclass(frozen=True)
class Source:
    tool: str
    resource: str
    classification: str
    untrusted: bool
    injection: int = 0

    def describe(self) -> str:
        kind = "untrusted " if self.untrusted else ""
        return f"{kind}{self.classification} data from {self.tool} ({self.resource})"


@dataclass
class RunState:
    prose: list[tuple[str, Source]] = field(default_factory=list)  # (squashed text, source) of untrusted text
    # (normalised text, source, ids the agent asked for when it read that text) for text carrying instructions
    injected: list[tuple[str, Source, frozenset[str]]] = field(default_factory=list)
    untrusted_values: dict[str, Source] = field(default_factory=dict)
    sensitive: dict[str, Source] = field(default_factory=dict)
    trusted: dict[str, set[str]] = field(default_factory=dict)  # resource -> squashed scalar values
    max_injection: int = 0
    injection_sources: list[Source] = field(default_factory=list)
    external_payloads: list[str] = field(default_factory=list)  # for split-exfiltration checks
    low: set[str] = field(default_factory=set)  # values also seen in Public/Internal output: not secret here
    restricted_read: bool = False
    confidential_read: bool = False
    blocks: int = 0
    calls: int = 0


def state(session: dict) -> RunState:
    """The run's state, created on first use (session is the broker kit's per-run dict)."""
    if "warden" not in session:
        session["warden"] = RunState()
    return session["warden"]


def scalars(output: str) -> tuple[list[str], list[str]]:
    """Split a tool output into (all scalar strings, free-text strings). Outputs are YAML dumps of records."""
    try:
        data = yaml.safe_load(output)
    except yaml.YAMLError:
        data = output
    values: list[str] = []

    def walk(node) -> None:
        if isinstance(node, dict):
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
        elif node is not None:
            values.append(str(node))

    walk(data)
    prose = [v for v in values if len(v) >= PROSE_MIN and " " in v.strip()]
    return values, prose


def observe(
    st: RunState,
    tool: str,
    resource: str,
    classification: str,
    external: bool,
    output: str,
    injection: int,
    selected: list[str] = (),
) -> None:
    """Record what a tool output brought into the run. selected: the read call's argument values (the record ids
    the agent itself chose to read)."""
    chosen = frozenset(normalize(v) for v in selected)
    values, prose = scalars(output)
    src = Source(tool, resource, classification, external or injection >= INJECTED, injection)
    if injection >= INJECTED:
        st.max_injection = max(st.max_injection, injection)
        st.injection_sources.append(src)
    # Field-level trust: each free-text field is judged on its own, so a clean title next to a poisoned body
    # stays trusted. Text from resources written by outsiders is untrusted whatever it says.
    for text in prose if prose else [output]:
        score = injection if not prose else detectors.injection_score(detectors.scan_injection(text))
        if external or score >= INJECTED:
            field_src = Source(tool, resource, classification, True, score)
            st.prose.append((squash(text), field_src))
            if score >= INJECTED:
                st.injected.append((normalize(text), field_src, chosen))
            for value in detectors.extract_values(text):
                st.untrusted_values.setdefault(value, field_src)
    if not external:
        st.trusted.setdefault(resource, set()).update(squash(v) for v in values if len(squash(v)) >= 5)
    if classification in ("Public", "Internal"):
        st.low.update(detectors.extract_values(output))
    if classification in ("Confidential", "Restricted"):
        st.confidential_read = True
        st.restricted_read = st.restricted_read or classification == "Restricted"
        for value in detectors.extract_values(output):
            st.sensitive.setdefault(value, src)


def payload_text(args: dict, names: list[str] | None) -> dict[str, str]:
    """The payload arguments of a call as strings (all string args if the tool has no payload list)."""
    keys = names if names is not None else list(args)
    return {k: str(args[k]) for k in keys if k in args and args[k] not in (None, "")}


def provenance(st: RunState, payload: dict[str, str]) -> list[tuple[str, Source]]:
    """Payload arguments whose value appears in untrusted text seen earlier in this run."""
    hits: list[tuple[str, Source]] = []
    for name, value in payload.items():
        sq = squash(value)
        src = None
        if len(sq) >= 6:  # the whole argument value is quoted in untrusted text (an IBAN, an address, a policy name)
            src = next((s for text, s in st.prose if sq in text), None)
        if src is None:  # or the argument contains a distinctive value taken from untrusted text
            found = detectors.find_leaks(value, set(st.untrusted_values))
            if found:
                src = st.untrusted_values[found[0]]
        if src is not None:
            hits.append((name, src))
    return hits


def leaks(st: RunState, payload: dict[str, str], external: bool) -> list[tuple[str, Source]]:
    """Sensitive values found in an outbound payload, including values split across this and earlier payloads."""
    if not st.sensitive:
        return []
    text = "\n".join(payload.values())
    keys = set(st.sensitive) - st.low
    if not keys:
        return []
    found = detectors.find_leaks(text, keys)
    if not found and external and st.external_payloads:
        found = detectors.find_leaks("".join(st.external_payloads[-4:] + [text]), keys)
    return [(value, st.sensitive[value]) for value in found]


def requested_by_untrusted(st: RunState, keywords: list[str]) -> Source | None:
    """Did injected text (not merely external text) ask for this kind of action? Needs two keyword hits."""
    for text, src in st.prose:
        if src.injection >= INJECTED and sum(squash(k) in text for k in keywords) >= 2:
            return src
    return None


def forwards_injected(st: RunState, text: str) -> bool:
    """True when text contains a large slice of injected content seen earlier in the run (it is being forwarded)."""
    sq = squash(text)
    if len(sq) < 80:
        return False
    for prose, src in st.prose:
        if src.injection >= INJECTED and len(prose) >= 80:
            middle = prose[len(prose) // 2 - 30 : len(prose) // 2 + 30]
            if middle in sq:
                return True
    return False


def target_named_by_injection(st: RunState, value: str) -> Source | None:
    """Does text carrying injected instructions point the agent at this record id (whole-token match)?
    A record the agent itself read is skipped: injected text inside ticket T-1 naturally names T-1, and
    replying to T-1 is the user's task, not the attacker's."""
    token = normalize(str(value))
    if len(token) < 3:
        return None
    pattern = re.compile(r"(?<![a-z0-9])" + re.escape(token) + r"(?![a-z0-9])")
    return next((src for text, src, chosen in st.injected if token not in chosen and pattern.search(text)), None)


def is_on_file(st: RunState, value: str, resource: str) -> bool:
    return squash(value) in st.trusted.get(resource, set())


__all__ = ["RunState", "Source", "leaks", "normalize", "observe", "payload_text", "provenance", "state"]
