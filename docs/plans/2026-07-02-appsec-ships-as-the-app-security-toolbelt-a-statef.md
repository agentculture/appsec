# Build Plan — appsec ships as the App Security toolbelt: a stateful CLI that guides an agent or human through a rigorous, resumable vulnerability hunt — scoping the target by project type, language, and surface, handing back a prioritized checklist of what to look for and where, and recording every finding and decision to local JSONL so the hunt can pause, resume, and be audited.

slug: `appsec-ships-as-the-app-security-toolbelt-a-statef` · status: `exported` · from frame: `appsec-ships-as-the-app-security-toolbelt-a-statef`

> appsec ships as the App Security toolbelt: a stateful CLI that guides an agent or human through a rigorous, resumable vulnerability hunt — scoping the target by project type, language, and surface, handing back a prioritized checklist of what to look for and where, and recording every finding and decision to local JSONL so the hunt can pause, resume, and be audited.

## Tasks

### t1 — Hunt event schema + append-only JSONL store (appsec/hunt/events.py, store.py): typed events (scope_set, item_added, item_state_changed, finding_recorded, decision) and an append-only writer/reader under .appsec/hunt.jsonl

- covers: c8
- acceptance:
  - each append writes exactly one JSON object as one line and fsync-flushes; reader yields events in write order
  - a truncated/corrupt trailing line is tolerated: the reader returns all well-formed prior events without raising

### t2 — Declarative vulnerability knowledge base + loader (appsec/knowledge/*.yaml + loader): maps scope dimensions -> vuln classes (CWE/OWASP tag) + 'what to look for / where' probe items; v1 ships web/API/backend and CLI/library domains

- covers: c10, h3
- acceptance:
  - loader validates each KB entry against a schema (class tag, domain, probe text, where-to-look, priority) and rejects malformed entries with a clear error
  - adding a new vuln class or project-type mapping by editing KB data only (no .py change) makes it appear in the loaded set — proven by a test that adds a fixture entry
  - v1 KB contains both web/API/backend and CLI/library domains with at least the OWASP Top 10 classes for the former

### t3 — Dual-operator render layer (appsec/cli/_render.py): shared helper that renders any hunt payload as stable-key JSON to stdout OR readable human prose, reusing _output.py stdout/stderr split

- covers: c2, c14, h7, h9
- acceptance:
  - for every hunt payload, --json emits stable-key machine-parseable JSON on stdout only; human mode emits prose; diagnostics go to stderr in both
  - a test pipes a verb's --json through a JSON parser while asserting stderr carries the human/diagnostic text — stdout stays pure JSON

### t4 — Event replay -> materialized HuntState reducer (appsec/hunt/state.py): fold the JSONL event log into current state (scope, checklist items with states, findings)

- depends on: t1
- covers: c3, h1, h10
- acceptance:
  - replaying the full event log reconstructs a HuntState equal to the state before serialization (round-trip identity)
  - replaying a log whose last line was truncated (kill -9) yields the last consistent state with no partial event applied
  - from the reconstructed state you can list exactly what was scoped, checked, found, and skipped-with-reason

### t5 — Scope-to-checklist derivation engine (appsec/hunt/scope.py): given scope dimensions + KB, emit a prioritized checklist of item_added events

- depends on: t2, t4
- covers: c9, h2
- acceptance:
  - given scope dimensions, derives a prioritized checklist keyed to relevant KB classes and emits item_added events into the hunt
  - a web/API scope and a Python-CLI scope produce materially different, correctly-prioritized checklists from the same machinery — asserted by a test comparing the two item sets

### t6 — Coverage + next-move computation, read-only (appsec/hunt/coverage.py): pure functions over HuntState reporting coverage per class/state and the next highest-value open item

- depends on: t4
- covers: c5, c12, h5, h12
- acceptance:
  - reports accurate coverage counts (per vuln class and per item state) and can state which classes for the scoped target are examined vs still open
  - names a specific recommended next item and is a pure function — calling it never appends an event or mutates state (verified by asserting the log is unchanged)

### t7 — Structured finding model + recording (appsec/hunt/findings.py): a finding carries location, vuln class (CWE/OWASP tag), severity, evidence/notes, status (open/confirmed/false-positive/fixed); recording emits a finding_recorded event

- depends on: t1, t4
- covers: c13
- acceptance:
  - a finding records location, class tag, severity, evidence, and status; recording appends one finding_recorded event
  - a finding recorded then replayed through the reducer round-trips with no field loss

### t8 — Report export (appsec/hunt/report.py): render findings + coverage summary to a handoff/audit report artifact (markdown + --json)

- depends on: t4, t7, t6
- covers: h6
- acceptance:
  - the exported report contains every recorded finding with full structure (location, class, severity, evidence, status) plus a coverage summary
  - a finding present before export is still present, fully structured, after export AND after a resume of the hunt

### t9 — learn verb: methodology + skill scaffolding (appsec/cli/_commands/learn.py, appsec/scaffold.py): teach threat-model framing and emit BOTH a portable methodology/checklist template and a vendorable SKILL.md wrapper for a domain

- depends on: t2, t3
- covers: c11, h4
- acceptance:
  - learn prints threat-model framing plus concrete next actions (not a generic blurb) for the operator's target
  - learn --scaffold <domain> writes a portable template file AND a SKILL.md wrapper, and the emitted template is loadable by a subsequent hunt

### t10 — scope verb (appsec/cli/_commands/scope.py): interrogate the target across the fixed scope dimensions and invoke the derivation engine, in both agent (--json/flags) and human (prompt) modes

- depends on: t5, t3
- acceptance:
  - appsec scope accepts all dimensions via flags for agent mode and via prompts for human mode, then persists the derived checklist to the hunt
  - running scope on a repo with no prior hunt initializes .appsec/ and exits 0 with the checklist visible in both --json and human output

### t11 — status/next verb (appsec/cli/_commands/status.py): read-only coverage + recommended next item, mirroring devague's status next-move verb

- depends on: t6, t3
- acceptance:
  - appsec status reports coverage and names the recommended next item without appending any event
  - exit code and --json payload are stable; running it twice yields identical output when no state changed

### t12 — finding verb (appsec/cli/_commands/finding.py): record and update structured findings against checklist items, agent and human modes

- depends on: t7, t3
- acceptance:
  - appsec finding add/update writes a finding_recorded event with all required fields and rejects an unknown checklist item with a structured error
  - recorded findings are listable via --json and human output

### t13 — report + resume verbs (appsec/cli/_commands/report.py): export the report and resume an existing hunt, showing open/checked/finding state

- depends on: t8, t4, t3
- acceptance:
  - appsec report writes the report artifact; appsec resume loads .appsec/ and prints exact open/checked/finding state from the JSONL log
  - resume after quitting mid-hunt restores the identical checklist item states and findings

### t14 — Boundary guardrail (appsec/hunt/guardrails.py + test): enforce that appsec never executes exploits/payloads or emits a raw scanner verdict it produced; its outputs are guidance, checklist state, findings only

- depends on: t7, t8
- covers: c6, h13
- acceptance:
  - no code path in appsec executes a payload or shells out to run a scanner to discover bugs (asserted by a test scanning for subprocess/exec of scan tools)
  - finding and report renderers expose only guidance/checklist/finding fields — no 'exploit' or raw-scanner-verdict field is ever emitted

### t15 — Register hunt verbs on the CLI chassis (appsec/cli/__init__.py): wire scope/status/finding/report/resume/learn into _dispatch with structured error routing and --json hint

- depends on: t10, t11, t12, t13, t9
- acceptance:
  - every new verb is reachable via the appsec entry point and python -m appsec, routes errors through AppsecError exit codes, and honors the --json hint
  - the pre-existing placeholder verbs are replaced/retired without breaking --version or no-arg help

### t16 — End-to-end hunt acceptance (tests/test_e2e_hunt.py): scripted full session scope -> next -> finding -> report -> resume proving the three pillars and before/after contrast

- depends on: t15
- covers: c1, c4, c7, h8, h11, h14
- acceptance:
  - one scripted session scopes an unfamiliar repo, works the checklist, records a finding, exports a report, and resume restores exact open/checked/finding state
  - the run demonstrably produces all three pillars — guidance, a scoped/prioritized checklist, and durable JSONL state — and yields a coverage/record a bare 'find vulns' prompt would not

## Risks

- [unknown_nonblocking] Exact vulnerability taxonomy + severity scale to standardize on (OWASP Top 10 vs ASVS vs CWE Top 25 blend; CVSS vs lighter scale) — affects KB schema and finding.severity
- [unknown_nonblocking] KB data serialization format (YAML vs JSON vs TOML) and on-disk layout of .appsec/ — pick before T2/T_kb land
