# CLAUDE.md

Technical rules for anyone (human or AI agent) working in this repository.

## Structure

- `packages/hitl_engine/` is a **pure library**: standard library only, no
  I/O, no network, no wall clock (use `event.timestamp`), no unseeded
  randomness. `packages/hitl_engine/tests/test_import_boundary.py` and ruff's
  `banned-api` enforce this. A live run and a replay of the same inputs give
  the same verdicts.
- `app/` is the gateway (FastAPI, MCP, database, review channels). It calls
  the engine **only through the `Engine` facade** (`hitl_engine.Engine`:
  `open_conversation`, `evaluate`, `observe_result`, `observe_outcome`,
  `replay_result`, `close_conversation`).
- The conversation is the unit of accumulation; component state lives only in
  the `StateHandle`, as JSON-serialisable values.

## Adding features

- Every new feature follows [docs/ADDING_FEATURES.md](docs/ADDING_FEATURES.md):
  a new class in an existing category, registered in its registry, off unless
  the config names it, parameters from the config marked uncalibrated.
- The golden replay (`tests/test_golden_replay.py`) must stay green. If a
  change alters its decisions on purpose, regenerate
  `tests/golden/cusum_demo_expected.json` with `UPDATE_GOLDEN=1` in the same
  commit and give the reason in the commit message.
- Before committing:

  ```bash
  python -m pytest tests packages/hitl_engine/tests
  cd packages/hitl_engine && mypy && ruff check . && ruff format --check .
  ```

## Documentation upkeep

- `docs/WORKFLOW.md`, `docs/ADDING_FEATURES.md` and `docs/ARCHITECTURE.md` are
  corrected whenever the code they describe changes, in the same commit.
- At the end of every session, append an entry to `docs/SESSION_LOG.md`
  (append-only): date, commits, what changed per file and why, decisions, open
  issues, next step, suggested roadmap changes.

## Language

- English: `README.md`, `docs/ARCHITECTURE.md`, `docs/ADDING_FEATURES.md`,
  `CLAUDE.md`, code, comments, commit messages.
- Greek: `docs/WORKFLOW.md`, `HANDOFF.md`, `docs/SESSION_LOG.md` (neutral
  third person). `README.el.md` is the Greek translation of the README.

## Git

- Never `git add -A` or `git add .`; add explicit files only. Some untracked
  files are private and must never be committed.
- Commit messages contain no reference to Claude or any AI assistant (no
  `Co-Authored-By` lines).
- Push only when asked.
- Stop at the agreed checkpoints and report; do not continue to the next one
  without approval.

## Security

- No secret and no realistic-looking key in code, tests or fixtures. Build
  test keys from pieces (as `FAKE_KEY` in
  `packages/hitl_engine/tests/test_taint.py` and `TEST_TAINT_KEY` in
  `tests/test_golden_replay.py`), so that secret scanners do not flag them.
- Never commit `.env` or any file with credentials.
- The safety guarantees of the gateway do not change: any detector error →
  ask; the refusal sent to the agent carries no score, threshold or reason;
  tool results are kept only as digests (hashes, flags), never raw values.

## No unrequested behaviour changes

Never change behaviour that was not asked for. If a problem is found, record
it in `docs/SESSION_LOG.md` as an open issue (with a suggested fix) and leave
the code as it is.
