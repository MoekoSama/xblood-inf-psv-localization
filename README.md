# PCSG00398 — Meikyuu Cross Blood Infinity ULTIMATE Localization Workspace

Clean, asset-free localization toolchain, audit evidence, and 500-entry chunked JP-ZH translation workspace for **Meikyuu Cross Blood Infinity ULTIMATE** (`PCSG00398`, PlayStation Vita, Version `01.00`).

> **Asset Isolation**: This repository contains **only** pure source scripts, documentation, verification metadata, and chunked text JSONs. No copyrighted game packages (`.pac`, `.bin`, `.trp`, `.sfo`), exported images (`.png`), binary fonts (`.exp`, `.tbl`, `.ttf`), or local secrets (`.env`) are committed.

## Repository Structure

```text
xblood-inf-psv-localization/
├── .env.example                          # Local path template (copy to .env; never commit .env)
├── .gitignore                            # Blocks game dumps, images, fonts, binaries, and secrets
├── README.md / MEMORY.md / AGENTS.md     # Documentation, project memory, and engineering rules
├── scripts/
│   ├── xblood_core.py                    # PSARC v1.4, YPAC v1/v2, Token-LZSS, GPD, page-container codecs
│   ├── extract_all_text.py               # Extracts all 41,600 player-facing strings (schema v1.1)
│   ├── rebuild_text.py                   # Immutable-baseline validated text rebuilder
│   ├── sync_translations.py              # 500-entry chunk split / validate / status / merge tool
│   ├── exg_codec.py                      # Bidirectional EXGr (BGRA32 / 8-bit BMP+Alpha) & EFC reader
│   ├── extract_all_images.py             # Extracts all 11,173 complete PNGs (8,180 regular + 2,993 EFC)
│   ├── rebuild_exg.py                    # Verify-before-write EXGr re-encoder (0 outside corruption)
│   ├── exf1_font_tool.py                 # EXF1 dual-layer GB2312 font & bijective TBL builder
│   └── verify_all_pipelines.py           # Full regression & 13-case negative-test suite
├── translations/
│   ├── charmap_spec.json                 # Custom Shift-JIS <-> Unicode charmap (6,804 chars, 0 collisions)
│   └── chunks/
│       ├── manifest.json                 # Index & SHA-256 of all 84 chunks (41,600 records)
│       ├── corpus_meta.json              # Corpus metadata for lossless merge
│       └── chunk_001.json .. chunk_084.json  # 500 entries per file (< 375 KB each)
└── analysis/
    ├── game_analysis_report.md           # Full reverse-engineering & localization technical report
    ├── text_summary.json                 # Per-source text breakdown
    ├── image_summary.json                # Image & EFC extraction summary
    ├── font_analysis_and_roundtrip.json  # EXF1 & TBL coverage report
    ├── roundtrip_verification.json       # Automated 8-suite regression & negative-test results
    └── audit_20261225/                   # Independent offline audit report & evidence
```

## Quick Start

1. **Configure local game source path** (never commit `.env`):
   ```powershell
   Copy-Item .env.example .env
   # Edit .env and set XBLOOD_GAME_ROOT to your local read-only PCSG00398 dump folder
   ```
2. **Collaborate on chunked translations**:
   - Edit `zh` fields in `translations/chunks/chunk_001.json`..`chunk_084.json`.
   - Do **not** alter `id`, `jp`, `jp_sha256`, or `locked: true` entries (`43` locked records: 11 quiz answer aliases, 24 debug strings, 8 `race.dat` English names).
   - Preserve all control tokens (`@3r`, `@0r`, `@y`, `@n`, `@r0`, `%3r`, `@%dr`, printf placeholders, and `\n`).
3. **Validate & check progress before committing**:
   ```powershell
   python scripts/sync_translations.py validate
   python scripts/sync_translations.py status
   ```
4. **Merge chunks back to full local JSON & rebuild assets**:
   ```powershell
   python scripts/sync_translations.py merge --out outputs/text_json/all_text_zh_jp.json --by-source-dir outputs/text_json/by_source
   python scripts/exf1_font_tool.py
   python scripts/rebuild_text.py --json outputs/text_json/all_text_zh_jp.json --charmap outputs/font_demo/custom_charmap.json --out-dir build/rebuilt_text
   python scripts/verify_all_pipelines.py
   ```

## Validation Status

- **Offline Static & Round-Trip Verification**: 100% PASS across PSARC v1.4, YPAC v1/v2, Token-LZSS, `race.dat` non-empty identity, 13 control/security negative tests, all 2,243 BGRA frames, 539 padded item icons, localized `fmt=7` zero outside corruption, and 0-asymmetry EXF1/TBL bijection (`2,051` original UTF-8 corpus chars + `6,804` target chars).
- **Runtime (Vita3K / PS Vita hardware)**: Not yet tested; on-device verification is required before releasing a public patch.
