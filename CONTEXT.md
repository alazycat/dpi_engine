# CONTEXT — DPI Engine

Domain vocabulary. Use these words in code, tests, docs and reviews; when a
term is missing, add it here in the same change that introduces it.

## Traffic

**Flow** — one unidirectional-keyed conversation, identified by a *flow key*
(addresses, ports, protocol). Both directions share the key; direction is a
property of a packet, not of the flow.

**Stream slot** — the reassembly state a flow owns while it is active:
window buffer, next expected sequence, out-of-order holds, and the app-layer
provider state attached to it. Slots live in a bounded pool and are recycled
LRU; a slot that is recycled must be reset, or the next flow inherits the
previous one's parse state.

**Payload** — the bytes a packet carries after L3/L4 parsing.

## Rules

**Rule** — one Snort/Suricata line: action, header, options.

**Ruleset** — the loaded rules plus the automaton that finds their anchors.

**Rule option** — one `key:value` inside a rule. Options that change what a
rule matches are either *implemented* or *unsupported*; an unsupported option
skips the whole rule and is counted, never silently ignored.

**App-layer buffer** — a byte range a rule names through a sticky option
(`http_uri`, `dns_query`, `tls_sni`, …), as opposed to *raw* (the payload
itself). Buffers are identified by `IDS_BUF_*`, not by struct field names.

**Buffer set** — what one match pass offers: `buf[]`, `len[]` and a `mask` of
the buffers present. Not to be confused with the buffers themselves; a set can
be empty.

**Slot pool** — the preallocated block a provider's per-slot state lives in:
`slots × 2 directions × slot_size`, allocated only when the loaded rules
reference one of the provider's buffers. Recycled slot indices are reset, never
inherited.

**App-layer buffer provider** — the adapter that turns bytes of one protocol
into buffer sets (`http`, `tls`, `dns`). One per protocol, found by app
protocol through a closed table (`ids_app_provider_for()`). A protocol with no
provider still has its raw bytes matched.

**Deduplication** — at most one alert per (flow, rule) per worker window, so a
long-lived flow does not flood the sink.

## Inspection

**Pass** — one evaluation of the ruleset against one buffer set or one raw
slice. A *raw pass* offers no buffer set; an *app-layer pass* offers buffers
and never raw.

**Inspection subject** — the bytes plus the flow facts a pass is evaluated
against.

## Invariants

- Raw is never part of a buffer set: the engine owns raw and runs exactly one
  raw pass per slice.
- An app-layer buffer never falls back to raw — a rule sees only the bytes it
  named.
- A provider never allocates: the engine hands it a preallocated slot sized by
  `slot_size`, or `NULL` when the provider is stateless.
- Slot recycling resets the provider state attached to the slot.

## Decisions

There is no `docs/adr/` yet. Decisions live in `docs/ARCHITECTURE.md` (system
shape), `docs/IDS_RULES.md` (rule coverage and the provider seam) and
`docs/DEVELOPMENT_PLAN.md` (stage-by-stage record).
