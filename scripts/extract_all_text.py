"""Full text extraction for PCSG00398 into structured JP-ZH bilingual JSON files.

Audit-hardened schema (2026-12-25):
1. event_script.dat (799 scripts: opcodes 33, 52, 53, 54, 55, 56, 57, 156, 159)
2. table_tablepack.dat (12 text-bearing binary tables; fixed race.dat eng_name=[30,47) & desc=[56,186))
3. event_information.dat (XTH-Pedia encyclopedia, 14 sections)
4. event_tutorial.dat (Tutorial manual, 60 pages)
5. table_strtbl.gpd (1,804 non-empty system/battle/UI strings, UTF-8)
6. decrypted eboot.bin (2,238 UTF-8 strings including 0x1BEA48 & 0x1BF6E8; conservative max_bytes =
   original UTF-8 byte length; 11 quiz alias groups marked locked=True)
7. TROPHY.TRP -> TROP.SFM (50 trophies + title/detail, UTF-8 XML; extract-only until TRP rebuilder added)
8. sce_sys/param.sfo (title, short title, savedata import notice; extract-only)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from xblood_core import (
    EBOOT_DECRYPTED_PATH,
    PAC_PATH,
    PARAM_SFO_PATH,
    TROPHY_TRP_PATH,
    PsarcArchive,
    decode_token,
    parse_gpd,
    parse_page_container,
    parse_ypac,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUT_JSON_DIR = PROJECT_ROOT / "outputs" / "text_json"
BY_SOURCE_DIR = OUT_JSON_DIR / "by_source"
ANALYSIS_DIR = PROJECT_ROOT / "analysis"

# Longest-first control token matcher covering all audited engine controls:
# - @%dr / @%d etc. (dynamic color/style prefix)
# - @3r / @0r / @1c etc. (fixed style/color tags)
# - @r0 / @r (reset/register tags)
# - @y / @n (party/name/number substitution tokens)
# - %3r (percent-prefixed style tags)
# - standard printf placeholders (%s, %d, %02d, %+d, %%, etc.)
# - literal \n / \r / \t and actual newline/tab characters
CONTROL_RE = re.compile(
    r"@%[0-9.\-+]*[sdxXfuc][a-z]?"
    r"|@[0-9]+[a-z]"
    r"|@r[0-9]?"
    r"|@[yn](?![A-Za-z0-9_])"
    r"|%[0-9]+r"
    r"|%(?:[0-9.\-+]*[sdxXfuc]|%)"
    r"|\\n|\n|\r|\t"
)

# Verified player-facing text schemas for table_tablepack.dat (stride, list of (field_name, offset, capacity))
# Note: race.dat bytes [47, 56) hold 9 numeric attributes and MUST NOT be touched:
#       eng_name = [30, 47) (17 bytes incl. NUL, locked by default), desc = [56, 186) (130 bytes incl. NUL).
TABLEPACK_SCHEMAS: Dict[str, Tuple[int, List[Tuple[str, int, int]]]] = {
    "item.dat": (244, [
        ("name", 38, 26),
        ("unid_name", 64, 22),
        ("effect_desc", 162, 38),
        ("desc", 200, 38),
    ]),
    "spell.dat": (200, [
        ("name", 16, 22),
        ("desc", 38, 162),
    ]),
    "enemy.dat": (1372, [
        ("name", 201, 27),
        ("race_name", 228, 21),
    ] + [(f"skill_{k:02d}", 249 + k * 33, 33) for k in range(34)]),
    "board.dat": (230, [
        ("title", 54, 26),
        ("desc", 80, 150),
    ]),
    "talkmes.dat": (400, [
        ("speaker1", 136, 18),
        ("speaker2", 154, 18),
        ("speaker3", 172, 18),
        ("msg1", 190, 66),
        ("msg2", 256, 66),
        ("msg3", 322, 66),
    ]),
    "enemytalk.dat": (738, [
        (f"line_{k:02d}", 4 + k * 46, 44) for k in range(16)
    ]),
    "job.dat": (452, [
        ("name", 0, 26),
        ("short", 26, 5),
        ("hero_name", 31, 26),
        ("desc", 200, 252),
    ]),
    "race.dat": (186, [
        ("name", 0, 26),
        ("short", 26, 4),
        ("eng_name", 30, 17),
        ("desc", 56, 130),
    ]),
    "floor.dat": (188, [
        ("floor_name", 84, 42),
        ("area_name", 126, 26),
        ("terrain1", 152, 18),
        ("terrain2", 170, 18),
    ]),
    "preset.dat": (54, [
        ("surname", 0, 18),
        ("givenname", 18, 18),
        ("nickname", 36, 18),
    ]),
    "presetalign.dat": (20, [
        ("align", 0, 20),
    ]),
    "spIcon.dat": (32, [
        ("name", 6, 26),
    ]),
}

SCRIPT_TEXT_OPCODES = {
    33: "choice_or_topic",
    52: "speaker",
    53: "speaker_alt",
    54: "speaker_sub",
    55: "dialogue",
    56: "tutorial_box",
    57: "narration_box",
    156: "location_name",
    159: "location_entry",  # u32 id + cp932 string
}

DEBUG_HINTS = (
    "fileSeek", "Debug", "DEBUG", "ASSERT", "Error:", "ERROR", "WARNING",
    "メモリ", "デバッグ", "読み込み", "初期化失敗", "ファイルが", "スタック",
    "テスト", "未実装", "不正な", "オーバーフロー", "テクスチャ", "バッファ",
)

# Verified quiz answer alias sets in eboot.bin (slash-delimited accepted player answers) — locked by default
EBOOT_QUIZ_ALIAS_OFFSETS = {
    0x1B226C, 0x1B2334, 0x1B2388, 0x1B23F4, 0x1B245C,
    0x1B24E4, 0x1B2580, 0x1B26DC, 0x1B27AC, 0x1B286C, 0x1B2928,
}

# Verified UTF-8 strings preceded by non-NUL binary bytes (missed by naive NUL-to-NUL scanning)
EBOOT_EXTRA_UTF8_OFFSETS = (0x1BEA48, 0x1BF6E8)


def extract_controls(text: str) -> List[str]:
    return CONTROL_RE.findall(text)


def extract_non_newline_controls(text: str) -> List[str]:
    return [tok for tok in CONTROL_RE.findall(text) if tok not in ("\n", "\r", "\t")]


def make_record(
    rec_id: str,
    source_file: str,
    category: str,
    jp: str,
    encoding: str,
    max_bytes: Optional[int],
    meta: Dict[str, Any],
    speaker: str = "",
    locked: bool = False,
    rebuild_supported: bool = True,
) -> Dict[str, Any]:
    return {
        "id": rec_id,
        "source_file": source_file,
        "category": category,
        "jp": jp,
        "zh": "",
        "speaker": speaker,
        "encoding": encoding,
        "max_bytes": max_bytes,
        "locked": locked,
        "rebuild_supported": rebuild_supported,
        "controls": extract_controls(jp),
        "jp_sha256": hashlib.sha256(jp.encode("utf-8")).hexdigest()[:16],
        "meta": meta,
    }


def extract_event_script(raw: bytes) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    pos = 0
    script_idx = 0
    while pos < len(raw):
        tag, csz = struct.unpack_from("<II", raw, pos)
        dec = decode_token(raw[pos + 8:pos + 8 + csz])
        pos = (pos + 8 + csz + 3) & ~3

        rpos = 0
        rec_idx = 0
        cur_speaker = ""
        while rpos < len(dec):
            op, rsz = struct.unpack_from("<II", dec, rpos)
            pay = dec[rpos + 8:rpos + 8 + rsz]
            if op in SCRIPT_TEXT_OPCODES:
                if op == 159:
                    uid = struct.unpack_from("<I", pay, 0)[0]
                    s = pay[4:].split(b"\0", 1)[0].decode("cp932")
                    if s:
                        records.append(make_record(
                            f"event_script/{tag:#010x}/rec_{rec_idx:05d}_op{op}",
                            "event_script.dat",
                            f"event_script.{SCRIPT_TEXT_OPCODES[op]}",
                            s,
                            "cp932",
                            None,
                            {"script_index": script_idx, "script_tag": f"{tag:#010x}", "record_index": rec_idx, "opcode": op, "prefix_u32": uid},
                        ))
                else:
                    s = pay.split(b"\0", 1)[0].decode("cp932")
                    if op in (52, 53, 54):
                        cur_speaker = s
                    if s:
                        records.append(make_record(
                            f"event_script/{tag:#010x}/rec_{rec_idx:05d}_op{op}",
                            "event_script.dat",
                            f"event_script.{SCRIPT_TEXT_OPCODES[op]}",
                            s,
                            "cp932",
                            None,
                            {"script_index": script_idx, "script_tag": f"{tag:#010x}", "record_index": rec_idx, "opcode": op},
                            speaker=cur_speaker if op in (55, 56, 57) else "",
                        ))
            rpos += 8 + rsz
            rec_idx += 1
        script_idx += 1
    return records


def extract_tablepack(hed: bytes, dat: bytes) -> Dict[str, List[Dict[str, Any]]]:
    _, _, entries = parse_ypac(hed, dat)
    by_table: Dict[str, List[Dict[str, Any]]] = {}
    for nm, _, comp in entries:
        if nm not in TABLEPACK_SCHEMAS:
            continue
        stride, fields = TABLEPACK_SCHEMAS[nm]
        dec = decode_token(comp)
        if len(dec) % stride != 0:
            raise ValueError(f"{nm} length {len(dec)} not divisible by stride {stride}")
        nrows = len(dec) // stride
        recs: List[Dict[str, Any]] = []
        stem = Path(nm).stem
        for r in range(nrows):
            base = r * stride
            row_cache: Dict[str, str] = {}
            for fname, off, cap in fields:
                slot = dec[base + off:base + off + cap]
                nul = slot.find(b"\0")
                if nul < 0:
                    raise ValueError(f"Missing NUL in {nm} row {r} field {fname} (off={off}, cap={cap})")
                s = slot[:nul].decode("cp932")
                row_cache[fname] = s
                if not s:
                    continue
                row_speaker = row_cache.get("speaker" + fname[-1], "") if (nm == "talkmes.dat" and fname.startswith("msg")) else ""
                # Lock race.dat eng_name by default until exact engine usage is runtime-verified
                is_locked = (nm == "race.dat" and fname == "eng_name")
                recs.append(make_record(
                    f"tablepack/{nm}/row_{r:04d}/{fname}",
                    f"table_tablepack.dat/{nm}",
                    f"tablepack.{stem}.{fname}",
                    s,
                    "cp932",
                    cap - 1,  # max usable bytes excluding NUL terminator
                    {"table": nm, "row": r, "field": fname, "stride": stride, "offset": off, "capacity": cap},
                    speaker=row_speaker,
                    locked=is_locked,
                ))
        by_table[stem] = recs
    return by_table


def extract_page_file(raw: bytes, filename: str, category: str) -> List[Dict[str, Any]]:
    pages = parse_page_container(raw, encoding="cp932")
    recs: List[Dict[str, Any]] = []
    for p in pages:
        pi = p["index"]
        if p["title"]:
            recs.append(make_record(
                f"{category}/page_{pi:03d}/title",
                filename,
                f"{category}.title",
                p["title"],
                "cp932",
                None,
                {"page": pi, "flag": p["flag"], "line_index": -1},
            ))
        for li, ln in enumerate(p["lines"]):
            if ln:
                recs.append(make_record(
                    f"{category}/page_{pi:03d}/line_{li:03d}",
                    filename,
                    f"{category}.line",
                    ln,
                    "cp932",
                    None,
                    {"page": pi, "flag": p["flag"], "line_index": li},
                ))
    return recs


def extract_strtbl(raw: bytes) -> List[Dict[str, Any]]:
    _, _, cols, rows = parse_gpd(raw, encoding="utf-8")
    recs: List[Dict[str, Any]] = []
    for r_idx, row in enumerate(rows):
        row_id, define_name, text = row[0], row[1], row[2]
        if not text:
            continue
        recs.append(make_record(
            f"table_strtbl/row_{r_idx:04d}/{define_name or row_id}",
            "table_strtbl.gpd",
            "table_strtbl",
            text,
            "utf-8",
            None,
            {"row": r_idx, "str_id": row_id, "define": define_name},
        ))
    return recs


def _make_eboot_record(data: bytes, pos: int, end: int, idx: int) -> Dict[str, Any]:
    s = data[pos:end].decode("utf-8")
    orig_len = end - pos
    is_debug = any(h in s for h in DEBUG_HINTS)
    is_quiz = pos in EBOOT_QUIZ_ALIAS_OFFSETS
    if is_quiz:
        cat = "eboot_ui.quiz_alias"
    elif is_debug:
        cat = "eboot_ui.debug"
    else:
        cat = "eboot_ui"
    return make_record(
        f"eboot/0x{pos:06x}",
        "decrypted_selfs/PCSG00398/eboot.bin",
        cat,
        s,
        "utf-8",
        orig_len,  # Conservative safe capacity: never expand into unverified trailing zero padding
        {
            "file_offset": f"0x{pos:06x}",
            "orig_byte_len": orig_len,
            "safe_slot_bytes": orig_len,
            "is_likely_debug": is_debug,
            "is_quiz_alias": is_quiz,
            "index": idx,
        },
        locked=(is_quiz or is_debug),
    )


def extract_eboot_ui(eboot_path: Path = EBOOT_DECRYPTED_PATH) -> List[Dict[str, Any]]:
    data = eboot_path.read_bytes()
    found: Dict[int, int] = {}  # start_off -> end_off

    # 1. NUL-delimited UTF-8 JP strings
    pos = 0
    while pos < len(data):
        if data[pos] == 0:
            pos += 1
            continue
        end = data.find(b"\0", pos)
        if end < 0:
            end = len(data)
        chunk = data[pos:end]
        if 3 <= len(chunk) <= 512 and any(b >= 0xE0 for b in chunk):
            try:
                s = chunk.decode("utf-8")
                if any(0x3040 <= ord(c) <= 0x30FF or 0x4E00 <= ord(c) <= 0x9FFF for c in s) and all(ord(c) >= 0x20 or c in "\r\n\t" for c in s):
                    found[pos] = end
            except UnicodeDecodeError:
                pass
        pos = end + 1

    # 2. Verified UTF-8 JP strings preceded by non-NUL binary bytes (0x1BEA48 & 0x1BF6E8)
    for off in EBOOT_EXTRA_UTF8_OFFSETS:
        end = data.find(b"\0", off)
        if end > off:
            s = data[off:end].decode("utf-8")
            if any(0x3040 <= ord(c) <= 0x30FF or 0x4E00 <= ord(c) <= 0x9FFF for c in s):
                found[off] = end

    recs: List[Dict[str, Any]] = []
    for idx, (st, ed) in enumerate(sorted(found.items())):
        recs.append(_make_eboot_record(data, st, ed, idx))
    return recs


def extract_trophy(trp_path: Path = TROPHY_TRP_PATH) -> List[Dict[str, Any]]:
    trp = trp_path.read_bytes()
    _, _, _, fcnt, esz, _ = struct.unpack_from(">IIQIII", trp, 0)
    recs: List[Dict[str, Any]] = []
    for i in range(fcnt):
        ep = 0x40 + i * esz
        nm = trp[ep:ep + 32].split(b"\0", 1)[0].decode("ascii")
        off, sz = struct.unpack_from(">QQ", trp, ep + 32)
        if nm == "TROP.SFM":
            root = ET.fromstring(trp[off:off + sz].decode("utf-8"))
            for tag in ("title-name", "title-detail"):
                val = root.findtext(tag) or ""
                if val:
                    recs.append(make_record(
                        f"trophy/{tag}",
                        "sce_sys/trophy/NPWR06848_00/TROPHY.TRP/TROP.SFM",
                        f"trophy.{tag}",
                        val,
                        "utf-8",
                        None,
                        {"xml_tag": tag},
                        rebuild_supported=False,
                    ))
            for t in root.findall("trophy"):
                tid = t.attrib["id"]
                for tag in ("name", "detail"):
                    val = t.findtext(tag) or ""
                    if val:
                        recs.append(make_record(
                            f"trophy/id_{tid}/{tag}",
                            "sce_sys/trophy/NPWR06848_00/TROPHY.TRP/TROP.SFM",
                            f"trophy.{tag}",
                            val,
                            "utf-8",
                            None,
                            {"trophy_id": tid, "xml_tag": tag},
                            rebuild_supported=False,
                        ))
    return recs


def extract_param_sfo(sfo_path: Path = PARAM_SFO_PATH) -> List[Dict[str, Any]]:
    sfo = sfo_path.read_bytes()
    _, _, key_off, data_off, cnt = struct.unpack_from("<4s4I", sfo, 0)
    recs: List[Dict[str, Any]] = []
    for i in range(cnt):
        ko, fmt, dlen, dmax, do = struct.unpack_from("<HHIII", sfo, 20 + i * 16)
        ke = sfo.index(b"\0", key_off + ko)
        k = sfo[key_off + ko:ke].decode("utf-8")
        if k in ("TITLE", "STITLE", "IMPORT_SAVEDATA_INFO"):
            val = sfo[data_off + do:data_off + do + dlen].rstrip(b"\0").decode("utf-8")
            recs.append(make_record(
                f"param_sfo/{k}",
                "sce_sys/param.sfo",
                "param_sfo",
                val,
                "utf-8",
                dmax - 1,
                {"key": k, "max_bytes": dmax},
                rebuild_supported=False,
            ))
    return recs


def collect_all_buckets() -> Dict[str, List[Dict[str, Any]]]:
    """Extract all text buckets directly from read-only game source files."""
    buckets: Dict[str, List[Dict[str, Any]]] = {}
    with PsarcArchive(PAC_PATH) as arc:
        buckets["event_script"] = extract_event_script(arc.read("event_script.dat"))
        tp_buckets = extract_tablepack(arc.read("table_tablepack.hed"), arc.read("table_tablepack.dat"))
        for stem, recs in tp_buckets.items():
            buckets[f"tablepack_{stem}"] = recs
        buckets["event_information"] = extract_page_file(arc.read("event_information.dat"), "event_information.dat", "event_information")
        buckets["event_tutorial"] = extract_page_file(arc.read("event_tutorial.dat"), "event_tutorial.dat", "event_tutorial")
        buckets["table_strtbl"] = extract_strtbl(arc.read("table_strtbl.gpd"))
    buckets["eboot_ui"] = extract_eboot_ui(EBOOT_DECRYPTED_PATH)
    buckets["trophy_sfm"] = extract_trophy(TROPHY_TRP_PATH)
    buckets["param_sfo"] = extract_param_sfo(PARAM_SFO_PATH)
    return buckets


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract all PCSG00398 text to bilingual JP-ZH JSON.")
    parser.add_argument("--out-dir", type=Path, default=OUT_JSON_DIR, help="Output directory for JSON files")
    parser.add_argument("--force", action="store_true", help="Allow overwriting existing JSON even if non-empty zh translations exist")
    args = parser.parse_args()

    out_dir = args.out_dir
    by_source_dir = out_dir / "by_source"
    master_path = out_dir / "all_text_zh_jp.json"

    # Guard against accidentally wiping existing human translations
    if master_path.exists() and not args.force:
        prev = json.loads(master_path.read_text(encoding="utf-8"))
        prev_zh = sum(1 for r in prev.get("entries", []) if r.get("zh"))
        if prev_zh > 0:
            raise RuntimeError(
                f"Refusing to overwrite {master_path}: contains {prev_zh} non-empty translations. "
                "Export to a separate --out-dir or pass --force."
            )

    out_dir.mkdir(parents=True, exist_ok=True)
    by_source_dir.mkdir(parents=True, exist_ok=True)
    ANALYSIS_DIR.mkdir(parents=True, exist_ok=True)

    buckets = collect_all_buckets()

    all_records: List[Dict[str, Any]] = []
    summary_sources: Dict[str, Dict[str, Any]] = {}
    seen_ids = set()

    for bname, recs in buckets.items():
        for r in recs:
            if r["id"] in seen_ids:
                raise ValueError(f"Duplicate stable ID: {r['id']}")
            seen_ids.add(r["id"])
        all_records.extend(recs)
        jp_chars = sum(len(r["jp"]) for r in recs)
        unique_jp = len({r["jp"] for r in recs})
        locked_cnt = sum(1 for r in recs if r.get("locked"))
        out_file = by_source_dir / f"{bname}.json"
        out_file.write_text(json.dumps(recs, ensure_ascii=False, indent=2), encoding="utf-8")
        summary_sources[bname] = {
            "file": str(out_file),
            "records": len(recs),
            "unique_jp": unique_jp,
            "jp_chars": jp_chars,
            "locked": locked_cnt,
            "rebuild_supported": recs[0]["rebuild_supported"] if recs else True,
        }

    master_payload = {
        "schema_version": "1.1",
        "game": {
            "title": "迷宮クロスブラッド インフィニティ ULTIMATE",
            "title_id": "PCSG00398",
            "content_id": "JP0745-PCSG00398_00-XBLOODINFINITY01",
            "version": "01.00",
        },
        "total_records": len(all_records),
        "total_unique_jp": len({r["jp"] for r in all_records}),
        "total_jp_chars": sum(len(r["jp"]) for r in all_records),
        "total_locked": sum(1 for r in all_records if r.get("locked")),
        "sources": summary_sources,
        "entries": all_records,
    }
    master_path.write_text(json.dumps(master_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    summary_path = ANALYSIS_DIR / "text_summary.json"
    summary_only = {k: v for k, v in master_payload.items() if k != "entries"}
    summary_path.write_text(json.dumps(summary_only, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"Extracted {len(all_records)} records ({master_payload['total_unique_jp']} unique JP, {master_payload['total_jp_chars']} chars, {master_payload['total_locked']} locked)")
    for bname, info in summary_sources.items():
        print(f"  {bname:24s}: {info['records']:6d} records | {info['unique_jp']:6d} unique | {info['jp_chars']:7d} chars | locked={info['locked']}")


if __name__ == "__main__":
    main()
