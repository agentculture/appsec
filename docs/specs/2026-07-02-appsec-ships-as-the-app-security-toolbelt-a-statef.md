# appsec ships as the App Security toolbelt: a stateful CLI that guides an agent or human through a rigorous, resumable vulnerability hunt — scoping the target by project type, language, and surface, handing back a prioritized checklist of what to look for and where, and recording every finding and decision to local JSONL so the hunt can pause, resume, and be audited.

> appsec ships as the App Security toolbelt: a stateful CLI that guides an agent or human through a rigorous, resumable vulnerability hunt — scoping the target by project type, language, and surface, handing back a prioritized checklist of what to look for and where, and recording every finding and decision to local JSONL so the hunt can pause, resume, and be audited.

## Audience

- Two operators sharing one workflow: an AI coding agent running a security pass on a repo, and a human developer/security engineer doing the same — both need to be walked from 'I should check this for vulns' to a concrete, prioritized hunt.

## Before → After

- Before: Today an agent or dev 'looks for vulnerabilities' from memory or a generic prompt: no scoping, no coverage tracking, no record of what was checked or skipped, and nothing survives the session — so hunts are shallow, unrepeatable, and unauditable.
- After: Vulnerability hunting is a formalized, resumable procedure instead of an ad-hoc scan: the operator scopes the target (project type, language, surface, use case), receives a prioritized checklist of what to look for and where, and every finding and decision is recorded to local JSONL so the hunt can pause, resume, and be audited.

## Why it matters

- Coverage and memory are where security passes fail: without a scoped checklist you miss whole vulnerability classes, and without durable state you can't resume, prove what you checked, or hand off. Formalizing the hunt is what turns 'I glanced at it' into 'here is what was examined and why.'

## Requirements

- R1 Hunt session as append-only JSONL: a hunt is a first-class object persisted as an append-only event log (one JSON object per line) under a repo-local dir. Every scope answer, checklist state change, finding, and decision is an event, so the log is crash-safe, auditable, and replayable into current state.
  - honesty: A hunt survives a kill -9: replaying the JSONL event log reconstructs identical current state (coverage, findings, scope), and no state exists only in memory.
- R2 Scope-to-checklist derivation: a 'scope' step interrogates the target across fixed dimensions (project type e.g. frontend/backend/CLI/library/service, language(s), exposed surface, use case, deployment/targeted system) and derives a tailored, prioritized checklist of vulnerability classes and concrete 'what to look for / where to look' tasks — not a fixed global list.
  - honesty: Two materially different targets (e.g. a React frontend vs a Python CLI) produce materially different, correctly-prioritized checklists from the same scope machinery — the derivation is real, not a single hardcoded list.
- R3 Checklist backed by a knowledge base: the mapping from scope dimensions to vulnerability classes and probe locations lives in a declarative, extensible knowledge base (taxonomy grounded in OWASP/CWE-style classes), so coverage is data-driven and can grow without code changes.
  - honesty: A new vulnerability class or a new project-type mapping can be added by editing knowledge-base data only, with zero changes to CLI/handler code, and the new checklist items appear on the next scoped hunt.
- R4 learn teaches methodology and scaffolds skills: 'learn' moves the operator into the right frame of mind (how to think about the target, threat-modeling stance) and can scaffold a reusable skill/checklist template for a given target or domain — turning a one-off hunt into a repeatable asset.
  - honesty: 'learn' output demonstrably changes an operator's approach (threat-model framing + concrete next actions), and 'learn' can emit a reusable skill/checklist template file that a later hunt can load.
- R5 Coverage tracking and next-move: every checklist item carries an explicit state (open / in-progress / finding / cleared / skipped-with-reason); the tool reports coverage and recommends the next highest-value item, mirroring devague's read-only 'status' next-move verb.
  - honesty: At any point mid-hunt, a read-only status/next command reports accurate coverage numbers and names a specific recommended next item, without mutating state.
- R6 Structured findings: a finding records location, vulnerability class (CWE/OWASP tag), severity, evidence/notes, and status (open/confirmed/false-positive/fixed); findings export to a report artifact for handoff or audit.
  - honesty: A finding recorded in one session appears, fully structured, in the exported report and in a resumed session — round-tripping through the JSONL log without loss.
- R7 Dual-operator ergonomics on the existing chassis: every verb runs both agent-mode (deterministic, --json, non-interactive, scriptable) and human-mode (readable prose, prompts), built on appsec's current argparse chassis with its --json hint, structured error routing, and stdout/stderr split.
  - honesty: Every verb produces both a clean --json payload (stable keys, machine-parseable, stdout only) and a readable human rendering, and diagnostics never pollute stdout — verifiable by piping --json through a parser while stderr carries the prose.

## Honesty conditions

- The shipped CLI actually delivers all three pillars named in the announcement — guidance, a scoped/prioritized checklist, and durable resumable JSONL state — not just one or two.
- The same command surface serves both operators: an agent can drive every verb non-interactively via --json, and a human gets readable prompts/output — verified by running one full hunt in each mode.
- A completed hunt yields an auditable record: given the .appsec/ JSONL you can reconstruct exactly what was scoped, checked, found, and skipped-with-reason.
- The before-state is real and addressed: a generic 'find vulns' prompt leaves no coverage/record, whereas an appsec hunt does — demonstrable by comparing outputs on the same repo.
- Coverage is measurable: at any point the tool can state which vulnerability classes for the scoped target have been examined vs still open.
- appsec's own output never includes an executed exploit or a raw scanner verdict it produced itself; its artifacts are guidance, checklist state, and recorded findings only.
- A fresh operator reaches a working, scoped checklist within minutes of a first run, and 'resume' the next day restores the exact open/checked/finding state from the JSONL log.

## Success signals

- An operator runs 'appsec' on an unfamiliar repo, answers a few scoping questions, and within minutes is working a scoped, prioritized checklist; they can quit, come back tomorrow, and 'appsec resume' shows exactly what was checked, what's open, and what to do next — with a JSONL trail that survives the session.

## Scope / boundaries

- appsec is a guide and state-keeper, not a scanner or exploit engine: it does not itself parse code for bugs, run payloads, or replace semgrep/trivy/CodeQL. It formalizes and records the hunt — scoping, checklist, coverage, findings — and may point to or wrap external tools, but its own output is guidance and durable state, never an exploit or a raw scanner verdict.

## Non-goals

- Not a scanner or SAST/DAST replacement: appsec does not itself statically analyze code or run dynamic payloads to discover bugs; it orchestrates, guides, and records. Wrapping/dispatching to external tools is a possible later integration, not the v1 core.
- Not a CVE/dependency-vulnerability database or feed, and not a CI merge-gate in v1: the first release is an interactive/agent-driven hunt guide with durable state, not an automated pipeline check.

## Decisions

- State lives under a repo-local .appsec/ directory as append-only JSONL (hunt events), with derived current-state materialized on read — mirroring devague's .devague/ frame model and appsec's existing local-state convention.
- Build on the shipped argparse chassis: reuse _AppsecArgumentParser, AppsecError exit-code policy, --json hint detection, and the strict stdout/stderr split rather than introducing a new CLI framework.
- v1 knowledge base covers two target domains: (a) web app + API/backend (OWASP Top 10 class), and (b) CLI/library (arg/path handling, command injection, unsafe deserialization, supply-chain/dependency exposure, privilege boundaries). Cloud/IaC/container and LLM-app/agent surface are deferred to tracked follow-up issues, not v1.

## Open / follow-up

- Whether appsec later exposes a CI/non-interactive audit-gate mode (fail build on open high-severity findings) — deferred past v1 per c18 but a likely follow-up.
- Cloud / IaC / container coverage in the knowledge base (Terraform/K8s/Dockerfile misconfig, IAM, exposed storage) — deferred past v1; tracked in [#18](https://github.com/agentculture/appsec/issues/18).
- LLM-app / agent-surface coverage (prompt injection, tool-abuse, unsafe output handling, agent data exfiltration) — deferred past v1; tracked in [#19](https://github.com/agentculture/appsec/issues/19).
