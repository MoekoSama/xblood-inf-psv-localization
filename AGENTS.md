# Project Instructions

Created: 2026-12-25. Project: pcsg00398-xblood-inf. Scope: this project only.

## Project startup

- Before changing project files or external state, read this file, `README.md`, `MEMORY.md`, and `ENGINEERING-GUIDELINES.md` when present. Treat lowercase equivalents as the same files.
- Project-specific rules here take precedence over global defaults. Keep project-specific commands, architecture, constraints, verification, and deployment guidance here.
- If `README.md` or `MEMORY.md` is missing, check `C:\Users\Dell\.codex\templates\` for a matching template. Create it with obvious project details filled in before implementation. Ask once for any required details that cannot be inferred.
- `MEMORY.md` records durable project context: decisions, tradeoffs, pitfalls, user corrections, useful references, and non-secret operational notes. Never store secret values. Do not duplicate facts obvious from the code.
- Record durable project learnings in `MEMORY.md` when relevant, and state in the completion report whether it changed.

## Project overview

- Purpose: Audit and localize PCSG00398 version 01.00. Preserve the read-only game source specified in README.md.
- Tech stack: Python 3.12, Pillow, NumPy
- Package manager: No lockfile. Use the existing Python environment from README.md.
- Main directories: scripts/, analysis/, outputs/

## Commands

- Setup: Use the Python interpreter and dependencies listed in README.md.
- Verify: python scripts/verify_all_pipelines.py (writes analysis results)
- Build/deploy: See README.md for local rebuild commands. No deployment configured.

## Engineering workflow

- For complex changes, define acceptance criteria, risks, constraints, tasks, and verification steps in the project's existing PRD, tech spec, API contract, or equivalent before implementation.
- Keep changes focused, follow existing patterns, preserve user changes, and prefer the simplest maintainable solution.
- Verify with relevant tests, type checks, lint, runtime checks, or artifact review when available. Report limitations clearly.

