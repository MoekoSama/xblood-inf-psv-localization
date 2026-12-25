"""CLI tool to re-encode edited PNGs back into EXGr (.exg) files with verify-before-write safety."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Dict

import numpy as np
from PIL import Image

from exg_codec import decode_exg_frame, parse_exg_frames, replace_exg_frames


def main() -> None:
    parser = argparse.ArgumentParser(description="Rebuild EXGr (.exg) from original EXG + edited PNG frame(s).")
    parser.add_argument("--orig-exg", type=Path, required=True, help="Original .exg file path")
    parser.add_argument("--png", action="append", required=True, help="Replacement frame as FRAME_INDEX=PATH (or just PATH for frame 0)")
    parser.add_argument("--out-exg", type=Path, required=True, help="Output .exg file path")
    parser.add_argument("--force-bgra", action="store_true", help="Upgrade fmt=7 indexed frames to lossless fmt=0 BGRA32")
    parser.add_argument("--allow-outside-lossy", action="store_true", help="Allow full-image requantization if free palette slots are exhausted")
    parser.add_argument("--max-outside-diff", type=int, default=0, help="Maximum allowed channel diff on unedited pixels (default 0)")
    args = parser.parse_args()

    orig_bytes = args.orig_exg.read_bytes()
    orig_frames = parse_exg_frames(orig_bytes)
    replacements: Dict[int, Image.Image] = {}
    for spec in args.png:
        if "=" in spec:
            idx_s, p_s = spec.split("=", 1)
            idx = int(idx_s)
            path = Path(p_s)
        else:
            idx = 0
            path = Path(spec)
        if idx < 0 or idx >= len(orig_frames):
            raise ValueError(f"Invalid frame index {idx} (container has {len(orig_frames)} frames)")
        if idx in replacements:
            raise ValueError(f"Duplicate frame index {idx} specified")
        replacements[idx] = Image.open(path).convert("RGBA")

    rebuilt = replace_exg_frames(
        orig_bytes,
        replacements,
        force_bgra=args.force_bgra,
        allow_outside_lossy=args.allow_outside_lossy,
    )

    # Verify BEFORE writing target output file
    new_frames = parse_exg_frames(rebuilt)
    if len(new_frames) != len(orig_frames):
        raise ValueError("Frame count changed unexpectedly")
    for idx, src_img in replacements.items():
        orig_meta, orig_pay = orig_frames[idx]
        orig_img = decode_exg_frame(orig_meta, orig_pay)
        meta, pay = new_frames[idx]
        dec_img = decode_exg_frame(meta, pay)
        if dec_img.size != src_img.size:
            raise ValueError(f"Size mismatch on frame {idx}: {dec_img.size} != {src_img.size}")
        src_arr = np.asarray(src_img, dtype=np.int16)
        dec_arr = np.asarray(dec_img, dtype=np.int16)
        diff = np.abs(dec_arr - src_arr)
        outside_max = 0
        if orig_img.size == src_img.size:
            orig_arr = np.asarray(orig_img, dtype=np.int16)
            unchanged = ~np.any(src_arr != orig_arr, axis=2)
            if np.any(unchanged):
                outside_max = int(diff[unchanged].max())
                if outside_max > args.max_outside_diff:
                    raise ValueError(
                        f"Outside-edit pixel corruption on frame {idx}: max_diff={outside_max} > {args.max_outside_diff}"
                    )
        print(
            f"Frame {idx}: fmt={meta.fmt} size={dec_img.size} bytes={len(pay)} "
            f"max_diff={int(diff.max())} mae={float(diff.mean()):.4f} outside_max_diff={outside_max}"
        )

    args.out_exg.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.out_exg.with_suffix(args.out_exg.suffix + ".tmp")
    tmp.write_bytes(rebuilt)
    tmp.replace(args.out_exg)
    print(f"Verified & wrote rebuilt EXGr -> {args.out_exg} ({len(rebuilt)} bytes)")


if __name__ == "__main__":
    main()
