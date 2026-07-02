# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Status

`appsec` is an AgentCulture sibling repo: **the App Security toolbelt** — a
stateful CLI that guides an agent or human through a resumable vulnerability
hunt (scope → prioritized checklist → coverage → findings → report → resume),
persisting an append-only JSONL event log under `.appsec/`. It is a guide and
state-keeper, **not** a scanner or exploit engine (enforced by
`appsec/hunt/guardrails.py`). The design trail is in `docs/specs/` and
`docs/plans/` (produced via the `/think` → `/spec-to-plan` skills). Deferred KB
domains are tracked in issues #18 (cloud/IaC) and #19 (LLM-app/agent surface).

## Build / Install

```bash
uv sync                       # install the package + dev dependencies
```

## Run

```bash
uv run appsec --version       # or: uv run python -m appsec
uv run appsec learn           # verbs: learn / scope / status (next) / finding / report / resume
```

## Test

```bash
uv run pytest -n auto         # full suite
uv run pytest tests/test_cli_chassis.py::test_no_args_prints_help_and_returns_zero -v   # single test (example node id)
```

## Lint / Format

```bash
uv run flake8 --config=.flake8 appsec/ tests/
uv run black appsec/ tests/
uv run isort appsec/ tests/
markdownlint-cli2 "**/*.md"
```

Bandit and pylint run in CI (`.github/workflows/security-checks.yml`).

## Architecture

- `appsec/cli/__init__.py` — the argparse CLI chassis: structured error
  routing (`_AppsecArgumentParser`), `--json` hint detection, and
  `_dispatch` (invokes the verb handler, translating `AppsecError` and bare
  exceptions to structured exit codes). `main()` is the entry point, exposed
  as the `appsec` console script and via `python -m appsec`.
- `appsec/cli/_errors.py` — `AppsecError` and the exit-code policy.
- `appsec/cli/_output.py` — strict stdout/stderr split helpers;
  `appsec/cli/_render.py` — the dual-operator (`--json` vs prose) render layer.
- `appsec/cli/_commands/` — one module per verb (learn, scope, status, finding,
  report+resume), each exposing `register()`.
- `appsec/hunt/` — the engine: `store.py`/`events.py` (append-only JSONL event
  log), `state.py` (event→`HuntState` reducer), `scope.py` (scope→checklist
  derivation), `coverage.py` (read-only coverage + next-move), `findings.py`
  (structured `Finding`), `report.py` (markdown/JSON export), `guardrails.py`
  (the no-scanner/no-exploit boundary).
- `appsec/knowledge/` — declarative YAML vulnerability KB + loader (OWASP Top 10
  + CWE), extensible by editing data only.

## Version Management

Every PR bumps the version in `pyproject.toml` (CI's `version-check` job
blocks merge if it matches `main`) and prepends a `CHANGELOG.md` entry
(convention — not CI-enforced). The vendored `version-bump` skill does both.

## Vendored Skills

`.claude/skills/` holds skills vendored from `guildmaster` (cite, don't
import) — the AgentCulture skill supplier, post the 2026-05-24 steward→guildmaster
cutover. Provenance and divergence (including devague-origin re-broadcasts) are
tracked in `docs/skill-sources.md`. Re-sync from
`../guildmaster/.claude/skills/<name>/`.

## Workspace Context

The GitHub remote is `agentculture/appsec`. When opening PRs or posting comments here as an AI assistant, sign them so it's clear they're AI-authored — e.g. `- appsec (Claude)`.
