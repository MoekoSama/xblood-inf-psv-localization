"""Extract ALL images from PCSG00398 into PNGs and write a complete, accurate image_manifest.json.

Audit-hardened extraction (2026-12-25):
1. All 1,066 loose .exg files in image.pac -> outputs/images/loose_exg/ (1,089 frames)
2. All 5,195 .exg files inside all 74 YPAC packs -> outputs/images/ypac_exg/<pack>/ (6,987 frames)
3. All 104 .efc effect containers -> outputs/images/efc_exg/<efc>/ (2,993 complete frames extracted;
   104 short final frames explicitly recorded in manifest['efc_short_frames'] with missing byte counts,
   never reading past PSARC entry bounds or fabricating inferred pixels!)
4. All 53 loose PNGs in PCSG00398 -> outputs/images/sce_sys/
5. All 51 PNGs embedded in TROPHY.TRP -> outputs/images/trophy/

Security & accuracy:
- Validates all container entry paths against absolute paths, drive letters, '..' traversal, and case-folded collisions.
- Distinguishes `supports_alpha` from `has_transparent_pixels` accurately on every image (including native PNGs).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import shutil
import struct
import time
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import numpy as np
from PIL import Image

from exg_codec import decode_exg_frame, parse_efc_frames, parse_exg_frames
from xblood_core import PAC_PATH, PCSG_DIR, TROPHY_TRP_PATH, PsarcArchive, parse_ypac

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUT_IMG_DIR = PROJECT_ROOT / "outputs" / "images"
MANIFEST_PATH = PROJECT_ROOT / "analysis" / "image_manifest.json"


def safe_rel_path(raw_name: str, base_root: Path) -> Path:
    """Validate archive entry path against traversal, absolute paths, and drive prefixes."""
    if not raw_name or ":" in raw_name or raw_name.startswith(("/", "\\")):
        raise ValueError(f"Unsafe archive entry path: {raw_name!r}")
    parts = [p for p in raw_name.replace("\\", "/").split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Traversal component in archive entry path: {raw_name!r}")
    resolved = (base_root / Path(*parts)).resolve()
    root_resolved = base_root.resolve()
    if root_resolved not in resolved.parents and resolved != root_resolved:
        raise ValueError(f"Output path escapes root: {resolved}")
    return resolved


def inspect_native_png_alpha(img: Image.Image) -> Tuple[bool, bool]:
    """Return (supports_alpha, has_transparent_pixels) for a native PNG."""
    mode = img.mode
    if mode in ("RGBA", "LA", "PA"):
        arr = np.asarray(img.convert("RGBA"), dtype=np.uint8)
        return True, bool(int(arr[:, :, 3].min()) < 255)
    if "transparency" in img.info:
        arr = np.asarray(img.convert("RGBA"), dtype=np.uint8)
        return True, bool(int(arr[:, :, 3].min()) < 255)
    return False, False


def _decode_and_save_exg(task: Tuple[str, str, str, bytes, Path, bool]) -> List[Dict[str, Any]]:
    source_kind, container, entry_name, raw_bytes, out_base, skip_existing = task
    frames = parse_exg_frames(raw_bytes)
    multi = len(frames) > 1
    rows: List[Dict[str, Any]] = []
    for meta, pay in frames:
        out_path = out_base.with_name(f"{out_base.stem}_f{meta.index:02d}.png") if multi else out_base.with_suffix(".png")
        img = decode_exg_frame(meta, pay)
        arr = np.asarray(img, dtype=np.uint8)
        supports_alpha = True if meta.fmt == 0 else bool(meta.f2)
        has_trans = bool(int(arr[:, :, 3].min()) < 255)
        if not (skip_existing and out_path.exists() and out_path.stat().st_size > 0):
            out_path.parent.mkdir(parents=True, exist_ok=True)
            img.save(out_path, format="PNG", compress_level=1)
        rows.append({
            "source_kind": source_kind,
            "container": container,
            "entry": entry_name,
            "frame": meta.index,
            "frame_count": len(frames),
            "fmt": meta.fmt,
            "supports_alpha": supports_alpha,
            "has_transparent_pixels": has_trans,
            "has_alpha": supports_alpha,  # backwards-compatible alias
            "f1": meta.f1,
            "f2": meta.f2,
            "w": meta.w,
            "h": meta.h,
            "cx": meta.cx,
            "cy": meta.cy,
            "cw": meta.cw,
            "ch": meta.ch,
            "png_w": img.width,
            "png_h": img.height,
            "output_path": str(out_path),
        })
    return rows


def _decode_and_save_efc(task: Tuple[str, bytes, Path, bool]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    efc_name, raw_bytes, out_dir, skip_existing = task
    parsed = parse_efc_frames(raw_bytes)
    rows: List[Dict[str, Any]] = []
    short_rows: List[Dict[str, Any]] = []
    stem = Path(efc_name).stem

    for meta, pay in parsed["complete_frames"]:
        out_path = out_dir / f"{stem}_f{meta.index:03d}.png"
        img = decode_exg_frame(meta, pay)
        arr = np.asarray(img, dtype=np.uint8)
        supports_alpha = bool(meta.f2) if meta.fmt == 7 else True
        has_trans = bool(int(arr[:, :, 3].min()) < 255)
        if not (skip_existing and out_path.exists() and out_path.stat().st_size > 0):
            out_path.parent.mkdir(parents=True, exist_ok=True)
            img.save(out_path, format="PNG", compress_level=1)
        rows.append({
            "source_kind": "efc_exg",
            "container": efc_name,
            "entry": efc_name,
            "frame": meta.index,
            "frame_count": parsed["declared_frames"],
            "fmt": meta.fmt,
            "supports_alpha": supports_alpha,
            "has_transparent_pixels": has_trans,
            "has_alpha": supports_alpha,
            "f1": meta.f1,
            "f2": meta.f2,
            "w": meta.w,
            "h": meta.h,
            "cx": meta.cx,
            "cy": meta.cy,
            "cw": meta.cw,
            "ch": meta.ch,
            "png_w": img.width,
            "png_h": img.height,
            "output_path": str(out_path),
        })

    for sf in parsed["short_frames"]:
        sf_rec = dict(sf)
        sf_rec["container"] = efc_name
        sf_rec["status"] = "truncated_in_source_entry_not_exported"
        short_rows.append(sf_rec)
    return rows, short_rows


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract all PCSG00398 images (EXG + YPAC EXG + EFC + native PNGs).")
    parser.add_argument("--skip-existing", action="store_true", help="Reuse existing non-empty PNG files while refreshing manifest and extracting missing EFC frames")
    args = parser.parse_args()

    t0 = time.time()
    OUT_IMG_DIR.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)

    all_rows: List[Dict[str, Any]] = []
    efc_short_frames: List[Dict[str, Any]] = []
    seen_out_casefold: Set[str] = set()
    stats = {
        "loose_exg_files": 0,
        "loose_exg_frames": 0,
        "ypac_exg_files": 0,
        "ypac_exg_frames": 0,
        "efc_files": 0,
        "efc_declared_frames": 0,
        "efc_complete_frames": 0,
        "efc_short_final_frames": 0,
        "sce_sys_pngs": 0,
        "trophy_pngs": 0,
    }

    def register_rows(rows: List[Dict[str, Any]]) -> None:
        for r in rows:
            key = r["output_path"].lower()
            if key in seen_out_casefold:
                raise ValueError(f"Case-folded output path collision: {r['output_path']}")
            seen_out_casefold.add(key)
        all_rows.extend(rows)

    with PsarcArchive(PAC_PATH) as arc:
        # 1. Loose .exg files
        loose_root = OUT_IMG_DIR / "loose_exg"
        loose_names = [n for n in arc.names if n.lower().endswith(".exg")]
        loose_tasks = [
            ("loose_exg", "image.pac", nm, arc.read(nm), safe_rel_path(nm, loose_root), args.skip_existing)
            for nm in loose_names
        ]
        stats["loose_exg_files"] = len(loose_tasks)
        print(f"Processing {len(loose_tasks)} loose EXG files...", flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for rows in pool.map(_decode_and_save_exg, loose_tasks):
                register_rows(rows)
                stats["loose_exg_frames"] += len(rows)
        print(f"  Done loose EXG: {stats['loose_exg_frames']} PNG frames ({time.time()-t0:.1f}s)", flush=True)

        # 2. YPAC-embedded .exg files
        hed_names = [n for n in arc.names if n.lower().endswith(".hed")]
        print(f"Processing {len(hed_names)} YPAC packs...", flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for pi, hn in enumerate(hed_names):
                dn = hn[:-4] + ".dat"
                hb = arc.read(hn)
                db = arc.read(dn)
                _, _, entries = parse_ypac(hb, db)
                pack_stem = Path(hn).stem
                pack_root = OUT_IMG_DIR / "ypac_exg" / pack_stem
                pack_tasks = []
                for ename, _, payload in entries:
                    if not ename.lower().endswith(".exg"):
                        continue
                    out_base = safe_rel_path(ename, pack_root)
                    pack_tasks.append(("ypac_exg", dn, ename, payload, out_base, args.skip_existing))
                if not pack_tasks:
                    continue
                stats["ypac_exg_files"] += len(pack_tasks)
                for rows in pool.map(_decode_and_save_exg, pack_tasks):
                    register_rows(rows)
                    stats["ypac_exg_frames"] += len(rows)
        print(f"  Done YPAC EXG: {stats['ypac_exg_frames']} PNG frames ({time.time()-t0:.1f}s)", flush=True)

        # 3. EFC effect containers (separate layer: outputs/images/efc_exg/)
        efc_names = [n for n in arc.names if n.lower().endswith(".efc")]
        stats["efc_files"] = len(efc_names)
        efc_root = OUT_IMG_DIR / "efc_exg"
        efc_tasks = [
            (nm, arc.read(nm), safe_rel_path(Path(nm).stem, efc_root), args.skip_existing)
            for nm in efc_names
        ]
        print(f"Processing {len(efc_tasks)} EFC effect containers...", flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for rows, srows in pool.map(_decode_and_save_efc, efc_tasks):
                register_rows(rows)
                efc_short_frames.extend(srows)
                stats["efc_complete_frames"] += len(rows)
                stats["efc_short_final_frames"] += len(srows)
        stats["efc_declared_frames"] = stats["efc_complete_frames"] + stats["efc_short_final_frames"]
        print(
            f"  Done EFC: {stats['efc_complete_frames']} complete PNG frames + "
            f"{stats['efc_short_final_frames']} truncated final frames recorded ({time.time()-t0:.1f}s)",
            flush=True,
        )

    # 4. Loose PNGs under PCSG00398
    sce_root = OUT_IMG_DIR / "sce_sys"
    for png in sorted(PCSG_DIR.rglob("*.png")):
        rel = png.relative_to(PCSG_DIR)
        dst = safe_rel_path(str(rel), sce_root)
        if not (args.skip_existing and dst.exists() and dst.stat().st_size == png.stat().st_size):
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(png, dst)
        with Image.open(dst) as im:
            pw, ph = im.size
            sup_a, has_t = inspect_native_png_alpha(im)
        register_rows([{
            "source_kind": "sce_sys_png",
            "container": "PCSG00398",
            "entry": str(rel).replace("\\", "/"),
            "frame": 0,
            "frame_count": 1,
            "fmt": "png",
            "supports_alpha": sup_a,
            "has_transparent_pixels": has_t,
            "has_alpha": sup_a,
            "png_w": pw,
            "png_h": ph,
            "output_path": str(dst),
        }])
        stats["sce_sys_pngs"] += 1

    # 5. TROPHY.TRP embedded PNGs
    trp = TROPHY_TRP_PATH.read_bytes()
    _, _, _, fcnt, esz, _ = struct.unpack_from(">IIQIII", trp, 0)
    trp_root = OUT_IMG_DIR / "trophy"
    for i in range(fcnt):
        ep = 0x40 + i * esz
        nm = trp[ep:ep + 32].split(b"\0", 1)[0].decode("ascii")
        off, sz = struct.unpack_from(">QQ", trp, ep + 32)
        if nm.upper().endswith(".PNG"):
            dst = safe_rel_path(nm, trp_root)
            if not (args.skip_existing and dst.exists() and dst.stat().st_size == sz):
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(trp[off:off + sz])
            with Image.open(dst) as im:
                pw, ph = im.size
                sup_a, has_t = inspect_native_png_alpha(im)
            register_rows([{
                "source_kind": "trophy_png",
                "container": "TROPHY.TRP",
                "entry": nm,
                "frame": 0,
                "frame_count": 1,
                "fmt": "png",
                "supports_alpha": sup_a,
                "has_transparent_pixels": has_t,
                "has_alpha": sup_a,
                "png_w": pw,
                "png_h": ph,
                "output_path": str(dst),
            }])
            stats["trophy_pngs"] += 1

    manifest = {
        "game_title_id": "PCSG00398",
        "elapsed_seconds": round(time.time() - t0, 2),
        "total_pngs": len(all_rows),
        "total_regular_pngs": stats["loose_exg_frames"] + stats["ypac_exg_frames"] + stats["sce_sys_pngs"] + stats["trophy_pngs"],
        "total_efc_complete_pngs": stats["efc_complete_frames"],
        "total_efc_short_final_frames": stats["efc_short_final_frames"],
        "stats": stats,
        "efc_short_frames": efc_short_frames,
        "images": all_rows,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"DONE! Total extracted PNGs = {len(all_rows)} (regular={manifest['total_regular_pngs']}, efc_complete={stats['efc_complete_frames']}, efc_short_unexported={stats['efc_short_final_frames']}) in {time.time()-t0:.1f}s")


if __name__ == "__main__":
    main()
