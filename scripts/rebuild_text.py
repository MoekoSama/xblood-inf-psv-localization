"""Rebuild text containers for PCSG00398 from bilingual JP-ZH JSON.

Audit-hardened safeguards (2026-12-25):
- Immutable baseline authority: offsets, capacities, original jp text, hashes, and lock status are
  always derived from the read-only original game sources (never trusted from user translation JSON).
- Rejects duplicate IDs, unknown IDs, embedded NUL characters, source-text drift (modified jp/jp_sha256),
  locked records (quiz aliases, debug strings, race eng_name) unless explicitly unlocked, and any control
  token mismatch (covering @%dr, @3r/@0r, @r0, @y, @n, %3r, printf placeholders, and optional newline count).
- Reports all unhandled extract-only IDs (trophy_sfm, param_sfo) explicitly instead of silently dropping them.
- Stages rebuilt files and verifies eboot write intervals are mutually disjoint and within original byte bounds.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from extract_all_text import (
    SCRIPT_TEXT_OPCODES,
    TABLEPACK_SCHEMAS,
    collect_all_buckets,
    extract_controls,
    extract_non_newline_controls,
)
from xblood_core import (
    EBOOT_DECRYPTED_PATH,
    PAC_PATH,
    PsarcArchive,
    build_gpd,
    build_page_container,
    decode_token,
    encode_token,
    parse_gpd,
    parse_page_container,
    parse_ypac,
    rebuild_ypac,
)


def make_sjis_encoder(charmap_path: Optional[Path] = None) -> Callable[[str], bytes]:
    if charmap_path is None:
        return lambda s: s.encode("cp932")
    cmap_data = json.loads(charmap_path.read_text(encoding="utf-8"))
    char_to_code: Dict[str, int] = {ch: int(code) for ch, code in cmap_data["char_to_sjis"].items()}

    def encode(s: str) -> bytes:
        out = bytearray()
        for ch in s:
            o = ord(ch)
            if o < 0x80:
                out.append(o)
            elif ch in char_to_code:
                code = char_to_code[ch]
                if code < 0x100:
                    out.append(code)
                else:
                    out.append((code >> 8) & 0xFF)
                    out.append(code & 0xFF)
            else:
                out.extend(ch.encode("cp932"))
        return bytes(out)

    return encode


def build_baseline_index() -> Dict[str, Dict]:
    """Build immutable authoritative record index directly from read-only game sources."""
    buckets = collect_all_buckets()
    index: Dict[str, Dict] = {}
    for recs in buckets.values():
        for r in recs:
            if r["id"] in index:
                raise ValueError(f"Duplicate baseline ID: {r['id']}")
            index[r["id"]] = r
    return index


def validate_and_load_translations(
    json_path: Path,
    baseline: Optional[Dict[str, Dict]] = None,
    allow_locked: bool = False,
    strict_newlines: bool = True,
) -> Tuple[Dict[str, str], List[str]]:
    """Validate translation JSON strictly against immutable original baseline.

    Returns (accepted_trans_by_id, unhandled_extract_only_ids).
    """
    if baseline is None:
        baseline = build_baseline_index()

    raw = json.loads(json_path.read_text(encoding="utf-8"))
    entries = raw["entries"] if isinstance(raw, dict) and "entries" in raw else raw
    if not isinstance(entries, list):
        raise ValueError("Translation JSON must be a list or contain an 'entries' list")

    seen: Set[str] = set()
    trans: Dict[str, str] = {}
    unhandled: List[str] = []

    for rec in entries:
        rid = rec.get("id")
        if not isinstance(rid, str) or not rid:
            raise ValueError(f"Invalid record ID: {rid!r}")
        if rid in seen:
            raise ValueError(f"Duplicate record ID in translation JSON: {rid}")
        seen.add(rid)

        if rid not in baseline:
            raise ValueError(f"Unknown record ID not present in game baseline: {rid}")
        base = baseline[rid]

        # Guard against source tampering in translation JSON
        if "jp" in rec and rec["jp"] != base["jp"]:
            raise ValueError(f"Source jp drift detected for {rid}: translation JSON altered original jp")
        if "jp_sha256" in rec and rec["jp_sha256"] != base["jp_sha256"]:
            raise ValueError(f"Source jp_sha256 mismatch for {rid}")

        zh = rec.get("zh", "")
        if not zh:
            continue
        if not isinstance(zh, str):
            raise ValueError(f"Non-string zh value for {rid}")
        if "\x00" in zh:
            raise ValueError(f"Embedded NUL character forbidden in {rid}")
        if base.get("locked") and not allow_locked:
            raise ValueError(f"Record {rid} ({base['category']}) is locked; refusing write unless allow_locked=True")
        if not base.get("rebuild_supported", True):
            unhandled.append(rid)
            continue

        # Validate all control tokens strictly against immutable baseline jp (never translation JSON's jp)
        src_tags = extract_non_newline_controls(base["jp"])
        dst_tags = extract_non_newline_controls(zh)
        if src_tags != dst_tags:
            raise ValueError(f"Control token mismatch in {rid}: baseline={src_tags} zh={dst_tags}")

        if strict_newlines:
            src_nl = base["jp"].count("\n")
            dst_nl = zh.count("\n")
            if src_nl != dst_nl:
                raise ValueError(f"Newline count mismatch in {rid}: baseline={src_nl} zh={dst_nl}")

        trans[rid] = zh

    return trans, unhandled


def load_translations(json_path: Path, **kwargs) -> Dict[str, str]:
    """Compatibility wrapper returning validated translation dict."""
    trans, _ = validate_and_load_translations(json_path, **kwargs)
    return trans


def rebuild_event_script(orig_raw: bytes, trans: Dict[str, str], enc_fn: Callable[[str], bytes], compress: bool = True) -> Tuple[bytes, int]:
    out = bytearray()
    pos = 0
    replaced = 0
    while pos < len(orig_raw):
        tag, csz = struct.unpack_from("<II", orig_raw, pos)
        orig_comp = orig_raw[pos + 8:pos + 8 + csz]
        dec = decode_token(orig_comp)
        pos = (pos + 8 + csz + 3) & ~3

        rpos = 0
        rec_idx = 0
        new_dec = bytearray()
        changed_script = False
        while rpos < len(dec):
            op, rsz = struct.unpack_from("<II", dec, rpos)
            pay = dec[rpos + 8:rpos + 8 + rsz]
            rec_id = f"event_script/{tag:#010x}/rec_{rec_idx:05d}_op{op}"
            if op in SCRIPT_TEXT_OPCODES and rec_id in trans:
                new_text = enc_fn(trans[rec_id]) + b"\0"
                if op == 159:
                    new_pay = bytearray(pay[:4] + new_text)
                else:
                    new_pay = bytearray(new_text)
                while len(new_pay) % 4 != 0:
                    new_pay.append(0)
                new_dec.extend(struct.pack("<II", op, len(new_pay)))
                new_dec.extend(new_pay)
                changed_script = True
                replaced += 1
            else:
                new_dec.extend(struct.pack("<II", op, rsz))
                new_dec.extend(pay)
            rpos += 8 + rsz
            rec_idx += 1

        comp_blob = encode_token(bytes(new_dec), compress=compress) if changed_script else orig_comp
        out.extend(struct.pack("<II", tag, len(comp_blob)))
        out.extend(comp_blob)
        while len(out) % 4 != 0:
            out.append(0)
    return bytes(out), replaced


def rebuild_tablepack(
    orig_hed: bytes,
    orig_dat: bytes,
    trans: Dict[str, str],
    enc_fn: Callable[[str], bytes],
    compress: bool = True,
) -> Tuple[bytes, bytes, int]:
    _, _, entries = parse_ypac(orig_hed, orig_dat)
    replacements: Dict[str, bytes] = {}
    replaced = 0
    for nm, _, comp in entries:
        if nm not in TABLEPACK_SCHEMAS:
            continue
        stride, fields = TABLEPACK_SCHEMAS[nm]
        dec = bytearray(decode_token(comp))
        nrows = len(dec) // stride
        changed = False
        for r in range(nrows):
            base = r * stride
            for fname, off, cap in fields:
                rec_id = f"tablepack/{nm}/row_{r:04d}/{fname}"
                if rec_id in trans:
                    enc = enc_fn(trans[rec_id])
                    if b"\x00" in enc:
                        raise ValueError(f"Encoded NUL in {rec_id}")
                    if len(enc) >= cap:
                        raise ValueError(f"Slot overflow in {rec_id}: {len(enc)} bytes > max {cap - 1}")
                    dec[base + off:base + off + cap] = enc + b"\0" * (cap - len(enc))
                    changed = True
                    replaced += 1
        if changed:
            replacements[nm] = encode_token(bytes(dec), compress=compress)
    new_hed, new_dat = rebuild_ypac(orig_hed, orig_dat, replacements)
    return new_hed, new_dat, replaced


def rebuild_page_file(orig_raw: bytes, category: str, trans: Dict[str, str], enc_fn: Callable[[str], bytes]) -> Tuple[bytes, int]:
    pages = parse_page_container(orig_raw, encoding="cp932")
    replaced = 0
    for p in pages:
        pi = p["index"]
        tid = f"{category}/page_{pi:03d}/title"
        if tid in trans:
            p["title"] = trans[tid]
            replaced += 1
        for li, ln in enumerate(p["lines"]):
            lid = f"{category}/page_{pi:03d}/line_{li:03d}"
            if lid in trans:
                p["lines"][li] = trans[lid]
                replaced += 1
    return build_page_container(pages, enc_fn), replaced


def rebuild_strtbl(orig_raw: bytes, trans: Dict[str, str]) -> Tuple[bytes, int]:
    v0, v1, cols, rows = parse_gpd(orig_raw, encoding="utf-8")
    replaced = 0
    for r_idx, row in enumerate(rows):
        rec_id = f"table_strtbl/row_{r_idx:04d}/{row[1] or row[0]}"
        if rec_id in trans:
            row[2] = trans[rec_id]
            replaced += 1
    return build_gpd(v0, v1, cols, rows, encoding="utf-8"), replaced


def rebuild_eboot_ui(
    orig_eboot: bytes,
    trans: Dict[str, str],
    baseline: Optional[Dict[str, Dict]] = None,
) -> Tuple[bytes, int]:
    """Patch eboot.bin strictly using authoritative offsets & conservative original byte lengths from baseline."""
    if baseline is None:
        baseline = build_baseline_index()
    buf = bytearray(orig_eboot)
    written_intervals: List[Tuple[int, int, str]] = []
    replaced = 0

    for rid, zh in trans.items():
        if not rid.startswith("eboot/"):
            continue
        base = baseline[rid]
        off = int(base["meta"]["file_offset"], 16)
        orig_len = int(base["meta"]["orig_byte_len"])
        orig_bytes = base["jp"].encode("utf-8")
        if orig_eboot[off:off + orig_len + 1] != orig_bytes + b"\0":
            raise ValueError(f"eboot baseline mismatch at {rid} (offset {off:#x})")
        enc = zh.encode("utf-8")
        if b"\x00" in enc:
            raise ValueError(f"Embedded NUL in eboot translation {rid}")
        if len(enc) > orig_len:
            raise ValueError(f"eboot slot overflow at {rid}: {len(enc)} bytes > conservative orig_len {orig_len}")
        span_end = off + orig_len + 1
        # Verify disjoint write intervals
        for prev_s, prev_e, prev_id in written_intervals:
            if not (span_end <= prev_s or off >= prev_e):
                raise ValueError(f"Overlapping eboot write spans: {rid} and {prev_id}")
        written_intervals.append((off, span_end, rid))
        buf[off:span_end] = enc + b"\0" * (orig_len + 1 - len(enc))
        replaced += 1

    if len(buf) != len(orig_eboot):
        raise ValueError("eboot length changed unexpectedly")
    return bytes(buf), replaced


def main() -> None:
    parser = argparse.ArgumentParser(description="Rebuild PCSG00398 text files from bilingual JSON.")
    parser.add_argument("--json", type=Path, required=True, help="Path to bilingual translation JSON")
    parser.add_argument("--charmap", type=Path, default=None, help="Optional custom_charmap.json")
    parser.add_argument("--out-dir", type=Path, required=True, help="Fresh staging output directory for rebuilt files")
    parser.add_argument("--allow-locked", action="store_true", help="Allow editing locked records (quiz aliases, debug, race eng_name)")
    parser.add_argument("--allow-newline-reflow", action="store_true", help="Allow changed newline counts during validation")
    parser.add_argument("--verify-identity", action="store_true", help="Verify exact byte-for-byte identity when zh is empty")
    args = parser.parse_args()

    baseline = build_baseline_index()
    trans, unhandled = validate_and_load_translations(
        args.json,
        baseline=baseline,
        allow_locked=args.allow_locked,
        strict_newlines=not args.allow_newline_reflow,
    )
    enc_fn = make_sjis_encoder(args.charmap)
    args.out_dir.mkdir(parents=True, exist_ok=True)

    with PsarcArchive(PAC_PATH) as arc:
        orig_es = arc.read("event_script.dat")
        orig_tp_hed = arc.read("table_tablepack.hed")
        orig_tp_dat = arc.read("table_tablepack.dat")
        orig_info = arc.read("event_information.dat")
        orig_tut = arc.read("event_tutorial.dat")
        orig_str = arc.read("table_strtbl.gpd")

    new_es, c_es = rebuild_event_script(orig_es, trans, enc_fn)
    new_hed, new_dat, c_tp = rebuild_tablepack(orig_tp_hed, orig_tp_dat, trans, enc_fn)
    new_info, c_info = rebuild_page_file(orig_info, "event_information", trans, enc_fn)
    new_tut, c_tut = rebuild_page_file(orig_tut, "event_tutorial", trans, enc_fn)
    new_str, c_str = rebuild_strtbl(orig_str, trans)
    orig_eboot = EBOOT_DECRYPTED_PATH.read_bytes()
    new_eboot, c_eb = rebuild_eboot_ui(orig_eboot, trans, baseline=baseline)

    consumed = c_es + c_tp + c_info + c_tut + c_str + c_eb
    if consumed != len(trans):
        raise RuntimeError(f"Translation consumption mismatch: consumed={consumed} != validated={len(trans)}")

    if args.verify_identity and not trans:
        if new_es != orig_es:
            raise ValueError("event_script.dat identity mismatch")
        if new_hed != orig_tp_hed or new_dat != orig_tp_dat:
            raise ValueError("tablepack identity mismatch")
        if new_info != orig_info:
            raise ValueError("event_information.dat identity mismatch")
        if new_tut != orig_tut:
            raise ValueError("event_tutorial.dat identity mismatch")
        if new_str != orig_str:
            raise ValueError("table_strtbl.gpd identity mismatch")
        if new_eboot != orig_eboot:
            raise ValueError("eboot.bin identity mismatch")
        print("IDENTITY VERIFICATION PASS: 100% byte-identical across all 6 text targets!")

    (args.out_dir / "event_script.dat").write_bytes(new_es)
    (args.out_dir / "table_tablepack.hed").write_bytes(new_hed)
    (args.out_dir / "table_tablepack.dat").write_bytes(new_dat)
    (args.out_dir / "event_information.dat").write_bytes(new_info)
    (args.out_dir / "event_tutorial.dat").write_bytes(new_tut)
    (args.out_dir / "table_strtbl.gpd").write_bytes(new_str)
    eb_out = args.out_dir / "eboot.bin"
    if c_eb > 0:
        eb_out.write_bytes(new_eboot)
    elif eb_out.exists():
        eb_out.unlink()

    report = {
        "consumed": {"script": c_es, "tablepack": c_tp, "info": c_info, "tut": c_tut, "strtbl": c_str, "eboot": c_eb},
        "total_consumed": consumed,
        "unhandled_extract_only_ids": unhandled,
    }
    (args.out_dir / "rebuild_text_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Rebuilt text assets -> {args.out_dir}: {report['consumed']} (unhandled extract-only={len(unhandled)})")


if __name__ == "__main__":
    main()
