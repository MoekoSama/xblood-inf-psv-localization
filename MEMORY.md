# Project Memory — PCSG00398 (Meikyuu Cross Blood Infinity ULTIMATE)

## 2026-12-25 — Initial Full Analysis, Text/Image/Font Pipelines

### Verified Target & Source Layout
- Read-only source: `e:\PSV游戏\迷宫X血 无限\PCSG00398\` and `e:\PSV游戏\迷宫X血 无限\decrypted_selfs\PCSG00398\`.
- Title ID: `PCSG00398`, Content ID: `JP0745-PCSG00398_00-XBLOODINFINITY01`, Version `01.00`.
- Reused architectural knowledge (read-only reference) from `e:\Codex\2026-10-29\noa2-psv-review\work\psarc_native.py` and `e:\Codex\2026-10-18\entaku-x360-sample\work\assets.py` / `event_pack.py`. All scripts here were authored fresh in `e:\Gemini\pcsg00398-xblood-inf\scripts\` for PCSG00398's specific PSV formats.

### Critical Format Findings & Pitfalls Avoided
1. **PSARC v1.4 (`image.pac`)**: `flags=1`, `block_size=65536`, `zlib`, 2,260 flat named entries. Path MD5 digests are computed over `name.upper().encode("utf-8")` (0/2260 failures).
2. **YPAC Containers (`.hed` + `.dat`)**: 74 pairs in `image.pac`. Both v1 (`0x410` header prefix; entries sector-padded to 2048 bytes with MSVC debug-heap `0xCD` bytes in `graphic_itemiconpack_itemicon`) and v2 (`0x10` header prefix) use 72-byte directory entries (`char[64] name + u32 size + u32 offset`).
3. **16-bit Token-LZSS + Byte Substitution**:
   - Plaintext substitution tables live inside `decrypted_selfs/PCSG00398/eboot.bin`:
     - Encryption table: `0x1C03B8..0x1C04B8` (`enc[0x00]=0x33`, `enc[0x83]=0x53`).
     - Decryption table: `0x1C04B8..0x1C05B8` (`dec[0x33]=0x00`, `dec[0x53]=0x83`).
   - Stream header: `u32 decompressed_len, u32 token_count`, followed by groups of `u16 flags` + up to 16 `u16` tokens (bit=1: back-ref `dist = word >> 7`, `len = word & 0x7F` in 16-bit words; bit=0: 2 substituted literal bytes).
   - `event_script.dat` stores 799 sequential blocks `(u32 tag, u32 comp_size, payload)` padded to 4-byte boundaries; decompressed scripts start directly at offset 0 with `(u32 opcode, u32 payload_size)` records (no fixed 8-byte file header).
4. **Text Table Subtle Struct Boundaries**:
   - `item.dat` (stride 244): `desc` is at offset `200`, max capacity `38` bytes (bytes `238..244` hold non-zero numeric IDs). `internal_id` (`0..12`) and `cat_code` (`86..96`) are internal identifiers and excluded from player text.
   - `enemytalk.dat` (stride 738): `u16 enemy_id` + 16 × `(u16 weight_or_type, char[44] text)`.
   - `race.dat` (stride 186): `desc` starts at offset `57` (capacity `129`), immediately following non-zero numeric attributes without a preceding NUL separator.
   - `table_strtbl.gpd`: `name_sz` (`0x10`) is the sum of raw UTF-8 column-name byte lengths (excluding length prefixes and NULs); `parm_sz` (`0x3e`) is the total GPD file size in bytes.
5. **EXGr Graphics (`6,261` EXG files total = `1,066` loose + `5,195` in YPAC -> `8,076` frames)**:
   - Only two pixel formats exist game-wide:
     - `fmt=0`: 32-bit **BGRA** (verified visually via KADOKAWA GAMES blue phoenix logo and cyan Generation XTH UI). Seven loose files have 4–8 trailing zero alignment bytes past `ch * pitch`.
     - `fmt=7`: 8-bit indexed top-down Windows BMP (`biHeight < 0`, `bfOffBits = 1078`). When frame field `f2 == 1`, `RGBQUAD` byte 3 stores true 8-bit alpha; when `f2 == 0`, the image is opaque (`alpha = 255`).
6. **EXF1 Fonts & Shift_JIS-2004 vs CP932 Collision Trap**:
   - Three fonts: `fontdata_font01.exp` (`20x20`, `half_w=10`), `font02` (`18x18`, `half_w=9`), `font06` (`26x26`, `half_w=13`). All share identical `max_code = 0xFBFC` and 7,809 original glyph records.
   - Dual-layer 8-bit pixel encoding: `bit 7 == 1` is foreground (`alpha = val & 0x7F` in `0..100`); `bit 7 == 0` is 1px outline halo (`alpha = val` in `0..100`).
   - **Critical trap caught by visual review**: Original `table_uni2sjis.tbl` / `table_sjis2uni.tbl` use Shift_JIS-2004, while original `EXF1` bitmaps use Windows CP932. This caused 229 GB2312 characters (including `阳`, `阴`, `证`, `节`, `跑`, `碰`) to map to wrong CP932 IBM-extension glyphs (`神`, `祥`, `璟`, `偆`, `鋿`, `昱`). Fixed by matching native slots strictly via standard CP932 and overwriting all conflicting entries in rebuilt `table_uni2sjis.tbl` / `table_sjis2uni.tbl`.
   - **Critical trap caught by preservation check**: Ideographic space `0x8140` (`\u3000`) has offset `0` in `EXF1` and must be explicitly excluded from free-slot allocation (otherwise `\u3000` gets assigned to `'啊'`). Fixed with an explicit `reserved_slots = {0x8140} | game_used_sjis` guard; `2,650/2,650` original game-used Shift-JIS codes are preserved untouched.
   - All 6,790 target characters (6,763 GB2312 Hanzi + 27 Chinese punctuation marks) fit cleanly inside `<= 0xFBFC` (`3,403` CP932-verified slots + `3,380` free 2-byte Shift-JIS slots + `7` unused IBM-extension slots never occurring in the corpus) and are uniformly rendered with Microsoft YaHei Regular (`msyh.ttc`).

### Pending / Not Yet Performed
- Actual Chinese translation of the 41,598 JSON entries (current `zh` fields are empty templates ready for translation).
- Live runtime verification on Vita3K or PS Vita hardware after repacking modified `image.pac` / `eboot.bin`.

## 2026-12-25 — Independent offline audit corrections

This entry supersedes the completeness and safety claims above for the 01.00 dump. See [the audit](analysis/audit_20261225/审计报告.md) and its sibling JSON/CSV evidence. No production scripts, exports or game files were changed during this review.

- The 41,598 records match the current extractor, but race.dat has two confirmed boundary errors. The opening CP932 bracket starts at row offset 56, not 57. Writing even the original English names clears byte 47 in all eight rows. Protect [47,56) and test nonempty identity writes before translating.
- The executable scan missed UTF-8 strings at file offsets 0x1BEA48 and 0x1BF6E8. Treat adjacent zero runs as unverified capacity. Six expanded slots contain plausible pointer targets. Protect quiz aliases and validate controls including @y and @n against immutable inputs.
- The image manifest matches all 8,076 regular EXGr frames and 104 native PNGs. It omits 104 EFC containers with 3,097 declared frames. Of these, 2,993 are complete. Each final frame is four bytes short within its source entry. Do not read past entry boundaries or claim inferred pixels as original.
- Round-trip risks include 14 BGRA canvas changes, 956 BGRA payload tails, 539 padded item icons and outside-region changes on indexed edits. The demo mapping retains stale Unicode aliases including 凍 and －. Check the original UTF-8 corpus as well as the 6,790 target characters.
- The original sample suite still passes. Preserve source layout and verify the full archive, code paths and on-device rendering separately. No runtime result is implied.

## 2026-12-25 — Audit Remediation & Hardened Baseline Re-export

All confirmed P0 and P1 findings from `analysis/audit_20261225/审计报告.md` were reviewed against source bytes, remediated in production scripts, re-exported where required, and verified via `scripts/verify_all_pipelines.py` (see `analysis/roundtrip_verification.json`). Historical files under `analysis/audit_20261225/` were preserved untouched.

### Remediations Completed
1. **`race.dat` bounds fixed & text JSON re-exported (`41,600` records, schema v1.1)**:
   - Fixed `race.dat` to `eng_name=(30, 17)` (locked by default) and `desc=(56, 130)`, preserving `[47, 56)` across all 8 rows. Non-empty identity writeback of all 16 fields is verified 100% byte-identical; overflow (>16B / >129B) is rejected.
   - Recovered both missed `eboot.bin` UTF-8 strings (`0x1BEA48` `迷宮クロスブラッド ∞ ULTIMATE`, `0x1BF6E8` `出入口`) -> `eboot_ui` now has `2,238` records.
   - Reduced `eboot.bin` `max_bytes` conservatively to exact original UTF-8 byte length (protecting all 6 pointer-hit padding targets such as `0x1AA680`), locked all 11 quiz answer alias groups (`0x1B226C..0x1B2928`) + 24 debug strings + 8 `race.eng_name` entries (`43` total locked).
   - Hardened `CONTROL_RE` and `rebuild_text.py` against immutable baseline: rejects `@y`, `@n`, `@r0`, `%3r`, `@%dr`, newline mismatches, duplicate/unknown IDs, embedded NUL, `jp` tampering, and locked writes; explicitly reports unhandled extract-only IDs (`trophy_sfm`, `param_sfo`); `extract_all_text.py` now refuses to overwrite existing non-empty `zh` without `--force`.
   - Kept the 304 unverified ASCII/symbol/fullwidth candidates in `analysis/audit_20261225/eboot_candidates.csv` separate rather than bulk-merging into main translation JSON to avoid breaking internal enum strings.
2. **Images: regular 8,180 PNG pixels retained, EFC 2,993 complete frames added (`11,173` total PNGs), `exg_codec.py` & `rebuild_exg.py` hardened**:
   - Regular 8,180 PNGs needed no pixel re-export (independently proven RGBA-identical by `pixels.py`). Added layered extraction of all 104 `EFC` effect containers (`outputs/images/efc_exg/`: `2,993` complete frames) and explicitly logged the `104` truncated final frames (4 bytes short due to original tooling computing `0x18 + exgr_size` instead of `0x1C + exgr_size`) without reading past entry bounds or fabricating pixels.
   - Refreshed `analysis/image_manifest.json` with accurate `supports_alpha` vs `has_transparent_pixels` flags and added path-traversal / case-collision validation.
   - Hardened `exg_codec.py` & `rebuild_exg.py`: all `2,243/2,243` BGRA frames no-op rebuild 100% byte-identical (0 canvas changes, 0 dropped tails); all `539/539` padded `itemicon` entries preserve 2048B alignment (`0xCD` padding); localized `fmt=7` edit locks outside palette slots with **0** outside RGBA pixel changes; opaque `fmt=7` (`f2=0`) rejects translucent pixels (`alpha < 255`); `rebuild_exg.py` verifies before atomic file write.
3. **Fonts & TBL rebuilt collision-free (`asymmetric_u2s_entries = 0`)**:
   - Eliminated all 2,687 stale Unicode aliases (including `凍 -> 0x9380` and `－ -> 0x817C`). All `2,051` non-control original UTF-8 corpus characters plus `6,804` target characters (`6,790` GB2312+punct + `14` extra UTF-8 corpus symbols) form a strict 1-to-1 bijection between `table_uni2sjis.tbl` and `table_sjis2uni.tbl` with verified EXF1 glyphs in `font01/02/06`.
   - Missing `all_text_zh_jp.json` now aborts font generation instead of silently dropping corpus protection.
4. **PSARC writer aligned to original conventions**:
   - `build_psarc` no longer appends a trailing LF to the manifest and defaults to raw (uncompressed) named entries matching all 2,260 original entries in `image.pac`, with optional entry alignment.

### Still Pending
- Human/pipeline translation of the frozen v1.1 baseline (`outputs/text_json/all_text_zh_jp.json`).
- Full 2,260-entry PSARC repack and live runtime verification on Vita3K / PS Vita hardware (rendering, line-wrap, quiz input, save/load, EFC playback).

## 2026-12-25 — Public GitHub Repository & Default Visibility

- Clean repository published as `PUBLIC` at `https://github.com/MoekoSama/xblood-inf-psv-localization` (`main`).
- User preference recorded in `e:\Gemini\GIT_DEPLOY_GUIDE.md`: future clean localization repos default to `--public` after passing the pre-commit security audit (0 copyrighted assets, 0 secrets).
