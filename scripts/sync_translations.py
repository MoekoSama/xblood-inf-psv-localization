"""Bidirectional 500-entry translation chunk splitter, validator, status reporter, and merger for PCSG00398.

Usage:
  python scripts/sync_translations.py split   --master <path/to/all_text_zh_jp.json> [--chunk-size 500]
  python scripts/sync_translations.py validate
  python scripts/sync_translations.py status
  python scripts/sync_translations.py merge   --out <path/to/all_text_zh_jp.json> [--by-source-dir <dir>]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
CHUNKS_DIR = REPO_ROOT / "translations" / "chunks"
MANIFEST_PATH = CHUNKS_DIR / "manifest.json"
META_PATH = CHUNKS_DIR / "corpus_meta.json"


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def cmd_split(args: argparse.Namespace) -> None:
    master = json.loads(args.master.read_text(encoding="utf-8"))
    entries: List[Dict[str, Any]] = master["entries"]
    chunk_size: int = args.chunk_size

    CHUNKS_DIR.mkdir(parents=True, exist_ok=True)
    # Remove old chunk files before writing fresh set
    for old in CHUNKS_DIR.glob("chunk_*.json"):
        old.unlink()

    chunk_index = []
    for i in range(0, len(entries), chunk_size):
        num = i // chunk_size + 1
        part = entries[i:i + chunk_size]
        fname = f"chunk_{num:03d}.json"
        fpath = CHUNKS_DIR / fname
        raw = json.dumps(part, ensure_ascii=False, indent=2).encode("utf-8")
        fpath.write_bytes(raw)
        translated = sum(1 for r in part if r.get("zh"))
        locked = sum(1 for r in part if r.get("locked"))
        chunk_index.append({
            "file": fname,
            "start_index": i,
            "end_index": i + len(part) - 1,
            "count": len(part),
            "translated": translated,
            "locked": locked,
            "first_id": part[0]["id"],
            "last_id": part[-1]["id"],
            "sha256": sha256_bytes(raw),
            "bytes": len(raw),
        })

    corpus_meta = {
        "schema_version": master.get("schema_version", "1.1"),
        "game": master.get("game", {}),
        "total_records": len(entries),
        "total_unique_jp": master.get("total_unique_jp"),
        "total_jp_chars": master.get("total_jp_chars"),
        "total_locked": master.get("total_locked"),
        "sources": {
            k: {sk: sv for sk, sv in v.items() if sk != "file"}
            for k, v in master.get("sources", {}).items()
        },
    }
    META_PATH.write_text(json.dumps(corpus_meta, ensure_ascii=False, indent=2), encoding="utf-8")

    manifest = {
        "schema_version": corpus_meta["schema_version"],
        "chunk_size": chunk_size,
        "total_chunks": len(chunk_index),
        "total_records": len(entries),
        "total_translated": sum(c["translated"] for c in chunk_index),
        "total_locked": sum(c["locked"] for c in chunk_index),
        "chunks": chunk_index,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    max_kb = max(c["bytes"] for c in chunk_index) / 1024.0
    print(f"Split {len(entries)} records into {len(chunk_index)} chunks under {CHUNKS_DIR} (max chunk {max_kb:.1f} KB)")


def load_all_chunks() -> List[Dict[str, Any]]:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    all_entries: List[Dict[str, Any]] = []
    seen = set()
    for ch in manifest["chunks"]:
        fpath = CHUNKS_DIR / ch["file"]
        part = json.loads(fpath.read_text(encoding="utf-8"))
        if len(part) != ch["count"]:
            raise ValueError(f"{ch['file']}: count {len(part)} != manifest {ch['count']}")
        for rec in part:
            rid = rec["id"]
            if rid in seen:
                raise ValueError(f"Duplicate ID across chunks: {rid}")
            seen.add(rid)
            if "\x00" in rec.get("zh", ""):
                raise ValueError(f"Embedded NUL in zh for {rid}")
            if rec.get("jp_sha256") != hashlib.sha256(rec["jp"].encode("utf-8")).hexdigest()[:16]:
                raise ValueError(f"jp_sha256 drift in {ch['file']} for {rid}")
            if rec.get("locked") and rec.get("zh"):
                raise ValueError(f"Locked record edited in {ch['file']}: {rid}")
            all_entries.append(rec)
    if len(all_entries) != manifest["total_records"]:
        raise ValueError(f"Total records {len(all_entries)} != manifest {manifest['total_records']}")
    return all_entries


def cmd_validate(_args: argparse.Namespace) -> None:
    entries = load_all_chunks()
    # Import control check from extract_all_text when available
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from extract_all_text import extract_non_newline_controls
    bad_ctrl = 0
    for rec in entries:
        zh = rec.get("zh", "")
        if not zh:
            continue
        if extract_non_newline_controls(rec["jp"]) != extract_non_newline_controls(zh):
            print(f"ERROR control mismatch: {rec['id']}", file=sys.stderr)
            bad_ctrl += 1
    if bad_ctrl:
        raise SystemExit(f"Validation failed: {bad_ctrl} control mismatches")
    print(f"VALIDATE PASS: {len(entries)} records across chunks (0 duplicate IDs, 0 jp drift, 0 NUL, 0 control errors)")


def cmd_status(_args: argparse.Namespace) -> None:
    entries = load_all_chunks()
    tot = len(entries)
    locked = sum(1 for r in entries if r.get("locked"))
    trans = sum(1 for r in entries if r.get("zh"))
    editable = tot - locked
    pct = (trans / editable * 100.0) if editable else 0.0
    print(f"Total: {tot} | Editable: {editable} | Locked: {locked} | Translated: {trans} ({pct:.2f}%)")


def cmd_merge(args: argparse.Namespace) -> None:
    entries = load_all_chunks()
    meta = json.loads(META_PATH.read_text(encoding="utf-8"))
    merged = {
        "schema_version": meta["schema_version"],
        "game": meta["game"],
        "total_records": len(entries),
        "total_unique_jp": len({r["jp"] for r in entries}),
        "total_jp_chars": sum(len(r["jp"]) for r in entries),
        "total_locked": sum(1 for r in entries if r.get("locked")),
        "sources": meta["sources"],
        "entries": entries,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(merged, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Merged {len(entries)} records -> {args.out}")

    if args.by_source_dir:
        args.by_source_dir.mkdir(parents=True, exist_ok=True)
        by_src: Dict[str, List[Dict[str, Any]]] = {}
        for r in entries:
            cat = r["category"]
            if cat.startswith("event_script."):
                key = "event_script"
            elif cat.startswith("tablepack."):
                key = "tablepack_" + cat.split(".")[1]
            elif cat.startswith("event_information."):
                key = "event_information"
            elif cat.startswith("event_tutorial."):
                key = "event_tutorial"
            elif cat == "table_strtbl":
                key = "table_strtbl"
            elif cat.startswith("eboot_ui"):
                key = "eboot_ui"
            elif cat.startswith("trophy."):
                key = "trophy_sfm"
            elif cat == "param_sfo":
                key = "param_sfo"
            else:
                key = cat
            by_src.setdefault(key, []).append(r)
        for k, recs in by_src.items():
            (args.by_source_dir / f"{k}.json").write_text(json.dumps(recs, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"Wrote {len(by_src)} split source JSONs -> {args.by_source_dir}")


def main() -> None:
    parser = argparse.ArgumentParser(description="PCSG00398 translation chunk manager")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_split = sub.add_parser("split")
    p_split.add_argument("--master", type=Path, required=True)
    p_split.add_argument("--chunk-size", type=int, default=500)
    p_split.set_defaults(func=cmd_split)

    p_val = sub.add_parser("validate")
    p_val.set_defaults(func=cmd_validate)

    p_st = sub.add_parser("status")
    p_st.set_defaults(func=cmd_status)

    p_m = sub.add_parser("merge")
    p_m.add_argument("--out", type=Path, required=True)
    p_m.add_argument("--by-source-dir", type=Path, default=None)
    p_m.set_defaults(func=cmd_merge)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
