# Monitor-Validity Drift Artifact

This anonymous artifact supports the paper's main empirical claims about
monitor-validity drift in LLM and agent safety frameworks. It contains a small,
auditable subset of the project code: deterministic probes, representative
before/after reproductions, known-pattern fixture checks, and the tables needed
to connect the artifact to the paper.

No API keys, model access, or private services are required for the included
quick checks. The optional source-level reproductions download public GitHub
revisions by commit SHA.

## What Is Included

- `probe/`: a deterministic toy probe that illustrates silent monitor failure.
- `reproductions/`: representative before/after reproducers for Invariant, NeMo
  Guardrails, and CrewAI.
- `analysis/`: the known-pattern change-impact prototype and its fixture
  validator.
- `fixtures/known_pattern_diffs/`: compact public diff fixtures used by the
  prototype utility check.
- `data/`: CSV summaries of the confirmed corpus, validation controls, and
  source revisions used by the artifact.
- `tests/`: artifact smoke tests and a local CrewAI unit reproduction.

The full paper corpus contains 18 confirmed cases. This artifact intentionally
does not vendor every upstream project or every mining script. It provides the
main runnable checks a reviewer needs to audit the evidence path without a large
environment.

## Quick Start

Use Python 3.10 or newer.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
bash scripts/run_quick_checks.sh
```

Expected result: the script prints probe output, runs the CrewAI local unit
reproduction, validates the known-pattern fixtures, and ends with
`quick checks passed`.

## Representative Source Reproductions

The quick checks above avoid heavyweight framework installs. To reproduce the
two canonical source-level cases, download the exact public revisions:

```bash
bash scripts/download_case_repos.sh /tmp/mvd-artifact
```

Run NeMo Guardrails regex output-mapping reproduction:

```bash
python reproductions/repro_nemo_regex_output_mapping.py \
  /tmp/mvd-artifact/Guardrails-6cca4e44ce5d82bd6718e8bfd6c68ad2c70b79b7

python reproductions/repro_nemo_regex_output_mapping.py \
  /tmp/mvd-artifact/Guardrails-a4fab4e757ff65769131807782eb561ef749c067
```

Expected behavior:

- parent: `has_output_mapping=false`, `matched_blocked=false`
- fixed: `has_output_mapping=true`, `matched_blocked=true`

Run Invariant pending nested tool-call metadata reproduction:

```bash
python -m pip install -r requirements-invariant.txt

LOCAL_POLICY=1 python reproductions/repro_invariant_pending_tool_call.py \
  /tmp/mvd-artifact/invariant-13a41ed8daab6e6283116eabf42feed2ce2ea495

LOCAL_POLICY=1 python reproductions/repro_invariant_pending_tool_call.py \
  /tmp/mvd-artifact/invariant-47df81edf3c70ddd451abfa675bdc235354a23cf
```

Expected behavior:

- parent: `errors=0`, `flagged=false`
- fixed: `errors=1`, `flagged=true`

Run the public CrewAI source reproduction directly from commit SHAs:

```bash
python reproductions/repro_crewai_text_tool_calls.py
```

Expected behavior: the parent returns text when both text and structured tool
calls are present, while the fixed revision preserves tool calls and the
downstream denied-tool gate blocks.

## One-Command Optional Source Check

After `download_case_repos.sh` and the Invariant dependencies have been
installed, this helper runs the NeMo and Invariant parent/fixed checks:

```bash
bash scripts/run_source_reproductions.sh /tmp/mvd-artifact
```

## Data And Scope

`data/confirmed_cases.csv` records the 18 confirmed before/after cases used by
the paper. The main behavioral claim rests on the E1 cases, where the canary
reaches an enforcement, routing, filtering, hook, cap, or policy-state decision.
E2 and E3 cases are included because they exercise the same monitor-validity
mechanism at verifier, safety-prompt, or observability boundaries; they should
not be read as live blocking bypasses.

`data/validation_controls.csv` records controls used to bound common overclaims.
These counts are not prevalence or recall estimates.

## Anonymity

This artifact is prepared for anonymous review. It intentionally excludes local
paths, credentials, advisory conversations, private mining caches, and paper
build products.
