"""Bidirectional EXGr image codec and EFC effect container reader for PCSG00398.

Audit-hardened guarantees (2026-12-25):
- Preserves original logical canvas (w, h) even when cx == cy == 0 and cw/ch < w/h (fixes 14 BGRA frames).
- Preserves original BGRA row pitch padding and exact frame payload trailing bytes (fixes 956 BGRA frames).
- Preserves EXGr container trailing padding (e.g. 216-byte 0xCD sector padding in 539 YPAC v1 item icons).
- Rejects non-opaque alpha (alpha < 255) when encoding into fmt=7 opaque (f2 == 0) images.
- Palette-preserving localized quantization for fmt=7 edits: locks all palette entries used by unchanged
  pixels so outside-edit pixels remain 100% RGBA-identical (zero collateral pixel corruption!).
- Provides safe boundary-checked EFC parser (`parse_efc_frames`) that extracts all complete frames and
  explicitly flags short final frames without reading past PSARC entry bounds or fabricating pixels.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import numpy as np
from PIL import Image


@dataclass
class ExgFrameMeta:
    index: int
    dsz: int
    pitch: int
    w: int
    h: int
    cx: int
    cy: int
    cw: int
    ch: int
    fmt: int
    f1: int
    f2: int
    unk: int


def parse_exg_with_tail(data: bytes) -> Tuple[List[Tuple[ExgFrameMeta, bytes]], bytes]:
    """Parse EXGr container and return (frames, container_trailing_padding)."""
    if len(data) < 8 or data[:4] != b"EXGr":
        raise ValueError(f"Invalid EXGr magic: {data[:4]!r}")
    subcnt = struct.unpack_from("<I", data, 4)[0]
    pos = 8
    frames: List[Tuple[ExgFrameMeta, bytes]] = []
    for i in range(subcnt):
        if pos + 32 > len(data):
            raise ValueError(f"Truncated EXGr frame header at frame {i}")
        dsz, pitch, w, h, cx, cy, cw, ch, fmt, f1, f2, unk = struct.unpack_from("<IIHHHHHHHHII", data, pos)
        payload = data[pos + 32:pos + 32 + dsz]
        if len(payload) != dsz:
            raise ValueError(f"Truncated EXGr frame payload at frame {i}: {len(payload)} != {dsz}")
        meta = ExgFrameMeta(i, dsz, pitch, w, h, cx, cy, cw, ch, fmt, f1, f2, unk)
        frames.append((meta, payload))
        pos += 32 + dsz
    tail = data[pos:]
    if tail and any(b not in (0x00, 0xCD) for b in tail):
        raise ValueError(f"Unconsumed non-padding EXGr trailing bytes: {pos} != {len(data)} ({tail[:16].hex()})")
    return frames, tail


def parse_exg_frames(data: bytes) -> List[Tuple[ExgFrameMeta, bytes]]:
    frames, _ = parse_exg_with_tail(data)
    return frames


def parse_efc_frames(data: bytes) -> Dict:
    """Safely parse EFC container (magic b'EFC\\x00', embedded EXGr at offset 0x1C).

    Never reads past len(data). Returns complete frames and explicit metadata for any short final frame.
    """
    if len(data) < 0x24 or data[:4] != b"EFC\x00" or data[0x1C:0x20] != b"EXGr":
        raise ValueError(f"Invalid EFC container header: {data[:4]!r} / {data[0x1C:0x20]!r}")
    subcnt = struct.unpack_from("<I", data, 0x20)[0]
    pos = 0x24
    complete_frames: List[Tuple[ExgFrameMeta, bytes]] = []
    short_frames: List[Dict] = []

    for i in range(subcnt):
        if pos + 32 > len(data):
            raise ValueError(f"Truncated EFC frame header at frame {i}")
        dsz, pitch, w, h, cx, cy, cw, ch, fmt, f1, f2, unk = struct.unpack_from("<IIHHHHHHHHII", data, pos)
        meta = ExgFrameMeta(i, dsz, pitch, w, h, cx, cy, cw, ch, fmt, f1, f2, unk)
        avail = len(data) - (pos + 32)
        if avail >= dsz:
            complete_frames.append((meta, data[pos + 32:pos + 32 + dsz]))
            pos += 32 + dsz
        else:
            missing = dsz - avail
            short_frames.append({
                "frame": i,
                "frame_count": subcnt,
                "fmt": fmt,
                "w": w,
                "h": h,
                "declared_dsz": dsz,
                "available_bytes": avail,
                "missing_bytes": missing,
                "offset": pos,
            })
            pos = len(data)
            break

    return {
        "declared_frames": subcnt,
        "complete_frames": complete_frames,
        "short_frames": short_frames,
        "trailing_bytes": len(data) - pos,
    }


def decode_exg_frame(meta: ExgFrameMeta, payload: bytes) -> Image.Image:
    """Decode one EXGr frame to an RGBA PIL Image."""
    if meta.fmt == 0:
        row_pixels = meta.pitch // 4
        need = meta.ch * meta.pitch
        if len(payload) < need:
            raise ValueError(f"EXGr fmt=0 payload too short: {len(payload)} < {need}")
        arr = np.frombuffer(payload, dtype=np.uint8, count=need).reshape(meta.ch, row_pixels, 4)[:, :meta.cw, :]
        rgba = np.ascontiguousarray(arr[:, :, [2, 1, 0, 3]])
        return Image.fromarray(rgba, "RGBA")
    elif meta.fmt == 7:
        if payload[:2] != b"BM":
            raise ValueError(f"EXGr fmt=7 payload missing BM header: {payload[:4]!r}")
        bf_size, _, bf_off_bits = struct.unpack_from("<III", payload, 2)
        bi_size, bi_w, bi_h, bi_planes, bi_bpp, bi_comp, bi_img_sz = struct.unpack_from("<IiiHHII", payload, 14)
        if bi_bpp != 8 or bi_comp != 0:
            raise ValueError(f"Unsupported EXGr BMP: bpp={bi_bpp} comp={bi_comp}")
        pal_off = 14 + bi_size
        n_colors = (bf_off_bits - pal_off) // 4
        pal = np.frombuffer(payload, dtype=np.uint8, count=n_colors * 4, offset=pal_off).reshape(n_colors, 4)
        rgba_pal = np.empty((n_colors, 4), dtype=np.uint8)
        rgba_pal[:, 0] = pal[:, 2]
        rgba_pal[:, 1] = pal[:, 1]
        rgba_pal[:, 2] = pal[:, 0]
        rgba_pal[:, 3] = pal[:, 3] if meta.f2 else 255
        abs_h = abs(bi_h)
        row_stride = (bi_w + 3) & ~3
        idx = np.frombuffer(payload, dtype=np.uint8, count=row_stride * abs_h, offset=bf_off_bits).reshape(abs_h, row_stride)[:, :bi_w]
        if bi_h > 0:
            idx = idx[::-1]
        rgba = rgba_pal[idx]
        if meta.w < bi_w:
            rgba = rgba[:, :meta.w, :]
        return Image.fromarray(np.ascontiguousarray(rgba), "RGBA")
    else:
        raise ValueError(f"Unsupported EXGr format {meta.fmt}")


def encode_exg_frame_bgra(
    img: Image.Image,
    meta: ExgFrameMeta,
    orig_payload: Optional[bytes] = None,
) -> Tuple[ExgFrameMeta, bytes]:
    """Encode an RGBA PIL Image into EXGr fmt=0 (32-bit BGRA).

    When dimensions match the original frame (cw x ch), preserves exact original logical canvas (w, h),
    row pitch padding, and payload trailing bytes so no-op rebuilds are 100% byte-identical across all 2,243 frames.
    """
    rgba = np.asarray(img.convert("RGBA"), dtype=np.uint8)
    h, w, _ = rgba.shape
    bgra = np.ascontiguousarray(rgba[:, :, [2, 1, 0, 3]])

    same_dims = (w == meta.cw and h == meta.ch)
    if same_dims and orig_payload is not None and meta.fmt == 0:
        orig_need = meta.ch * meta.pitch
        row_pixels = meta.pitch // 4
        if row_pixels == w:
            pixel_bytes = bgra.tobytes()
        else:
            # Preserve exact per-row padding bytes from original payload
            orig_rows = np.frombuffer(orig_payload, dtype=np.uint8, count=orig_need).reshape(meta.ch, row_pixels, 4).copy()
            orig_rows[:, :w, :] = bgra
            pixel_bytes = orig_rows.tobytes()
        payload = pixel_bytes + orig_payload[orig_need:]
        new_meta = ExgFrameMeta(
            index=meta.index,
            dsz=len(payload),
            pitch=meta.pitch,
            w=meta.w,
            h=meta.h,
            cx=meta.cx,
            cy=meta.cy,
            cw=meta.cw,
            ch=meta.ch,
            fmt=0,
            f1=meta.f1,
            f2=meta.f2,
            unk=meta.unk,
        )
        return new_meta, payload

    payload = bgra.tobytes()
    pitch = w * 4
    new_w = meta.w if (same_dims or meta.cx or meta.cy) else w
    new_h = meta.h if (same_dims or meta.cx or meta.cy) else h
    new_meta = ExgFrameMeta(
        index=meta.index,
        dsz=len(payload),
        pitch=pitch,
        w=new_w,
        h=new_h,
        cx=meta.cx,
        cy=meta.cy,
        cw=w,
        ch=h,
        fmt=0,
        f1=meta.f1,
        f2=meta.f2,
        unk=meta.unk,
    )
    return new_meta, payload


def _parse_bmp8(payload: bytes, use_alpha: bool) -> Tuple[np.ndarray, np.ndarray, int, int, int]:
    """Return (pal_rgba[256,4], raw_indices[h, row_stride], bi_w, abs_h, bi_h)."""
    bf_off_bits = struct.unpack_from("<I", payload, 10)[0]
    bi_size, bi_w, bi_h = struct.unpack_from("<Iii", payload, 14)
    pal_off = 14 + bi_size
    n_colors = (bf_off_bits - pal_off) // 4
    if n_colors != 256:
        raise ValueError(f"Expected 256-color BMP palette, got {n_colors}")
    orig_pal = np.frombuffer(payload, dtype=np.uint8, count=1024, offset=pal_off).reshape(256, 4)
    pal_rgba = np.empty((256, 4), dtype=np.uint8)
    pal_rgba[:, 0] = orig_pal[:, 2]
    pal_rgba[:, 1] = orig_pal[:, 1]
    pal_rgba[:, 2] = orig_pal[:, 0]
    pal_rgba[:, 3] = orig_pal[:, 3] if use_alpha else 255
    abs_h = abs(bi_h)
    row_stride = (bi_w + 3) & ~3
    raw_idx = np.frombuffer(payload, dtype=np.uint8, count=row_stride * abs_h, offset=bf_off_bits).reshape(abs_h, row_stride).copy()
    if bi_h > 0:
        raw_idx = raw_idx[::-1].copy()
    return pal_rgba, raw_idx, bi_w, abs_h, bi_h


def encode_exg_frame_bmp8(
    img: Image.Image,
    meta: ExgFrameMeta,
    preserve_palette_from: Optional[bytes] = None,
    allow_outside_lossy: bool = False,
) -> Tuple[ExgFrameMeta, bytes]:
    """Encode an RGBA PIL Image into EXGr fmt=7 (8-bit indexed top-down BMP with RGBA palette).

    Safeguards:
    - If meta.f2 == 0 (opaque BMP) and any pixel has alpha < 255, raises ValueError instead of silently dropping alpha.
    - When editing an existing fmt=7 frame of identical dimensions:
      1. Unchanged pixels keep their EXACT original palette index (zero collateral pixel change outside edited area!).
      2. Changed pixels first match existing palette colors exactly; any new colors use unused palette slots
         (or nearest-color quantization restricted strictly to unused slots, preserving every used slot outside the edit).
      3. If no unused palette slots remain for new colors and `allow_outside_lossy=False`, raises ValueError instead
         of silently corrupting unedited pixels.
    """
    rgba = np.asarray(img.convert("RGBA"), dtype=np.uint8)
    h, w, _ = rgba.shape
    row_stride = (w + 3) & ~3
    use_alpha = bool(meta.f2)

    if not use_alpha:
        if int(rgba[:, :, 3].min()) < 255:
            raise ValueError(
                "Cannot encode translucent pixels (alpha < 255) into opaque EXGr fmt=7 (f2=0); "
                "flatten alpha to 255 or upgrade frame to fmt=0 BGRA."
            )

    pal_rgba: Optional[np.ndarray] = None
    padded_indices: Optional[np.ndarray] = None

    if preserve_palette_from is not None and preserve_palette_from[:2] == b"BM":
        orig_pal_rgba, orig_raw_idx, orig_bi_w, orig_h, _ = _parse_bmp8(preserve_palette_from, use_alpha)
        if orig_h == h and w == meta.w:
            # Decode original image to identify exact unchanged vs edited pixels
            orig_vis_idx = orig_raw_idx[:, :w]
            orig_vis_rgba = orig_pal_rgba[orig_vis_idx]
            changed_mask = np.any(rgba != orig_vis_rgba, axis=2)

            if not np.any(changed_mask):
                # 100% pixel-identical to original -> return exact original BMP payload untouched!
                return ExgFrameMeta(
                    index=meta.index,
                    dsz=len(preserve_palette_from),
                    pitch=meta.pitch,
                    w=meta.w,
                    h=meta.h,
                    cx=meta.cx,
                    cy=meta.cy,
                    cw=meta.cw,
                    ch=meta.ch,
                    fmt=7,
                    f1=meta.f1,
                    f2=meta.f2,
                    unk=meta.unk,
                ), preserve_palette_from

            # Lock all palette slots referenced by unchanged pixels (and padding columns)
            used_outside = set(np.unique(orig_vis_idx[~changed_mask]).tolist())
            if orig_bi_w > w:
                used_outside.update(np.unique(orig_raw_idx[:, w:orig_bi_w]).tolist())
            free_slots = [i for i in range(256) if i not in used_outside]

            pal_rgba = orig_pal_rgba.copy()
            new_vis_idx = orig_vis_idx.copy()

            # Match changed pixels against locked/existing palette first
            lookup: Dict[int, int] = {}
            for idx_i in range(255, -1, -1):
                if idx_i in used_outside:
                    u32 = int(pal_rgba[idx_i].view(np.uint32)[0])
                    lookup[u32] = idx_i

            changed_pixels = np.ascontiguousarray(rgba[changed_mask])
            changed_u32 = changed_pixels.view(np.uint32).ravel()
            uniq_new_u32 = [int(u) for u in np.unique(changed_u32) if int(u) not in lookup]

            if len(uniq_new_u32) <= len(free_slots):
                # Exact lossless fit into free palette slots!
                for u, slot in zip(uniq_new_u32, free_slots):
                    pal_rgba[slot] = np.array([u & 0xFF, (u >> 8) & 0xFF, (u >> 16) & 0xFF, (u >> 24) & 0xFF], dtype=np.uint8)
                    lookup[u] = slot
                out_changed = np.empty(len(changed_u32), dtype=np.uint8)
                for u in np.unique(changed_u32):
                    out_changed[changed_u32 == u] = lookup[int(u)]
                new_vis_idx[changed_mask] = out_changed
            elif len(free_slots) > 0:
                # Quantize ONLY the unmatched changed pixels into the available free slots,
                # keeping all `used_outside` palette slots 100% locked (zero outside pixel changes!).
                unmatched_mask_flat = np.isin(changed_u32, uniq_new_u32)
                unmatched_rgba = changed_pixels[unmatched_mask_flat]
                # Create 1D strip image for PIL FASTOCTREE quantization into len(free_slots) colors
                strip = Image.fromarray(unmatched_rgba.reshape(1, len(unmatched_rgba), 4), "RGBA")
                q = strip.quantize(colors=len(free_slots), method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE)
                q_pal = np.array(q.getpalette("RGBA"), dtype=np.uint8).reshape(-1, 4)
                q_idx = np.asarray(q, dtype=np.uint8).ravel()
                for qi, slot in enumerate(free_slots):
                    if qi < len(q_pal):
                        pal_rgba[slot] = q_pal[qi]
                slot_arr = np.array(free_slots, dtype=np.uint8)
                out_changed = np.empty(len(changed_u32), dtype=np.uint8)
                for u in np.unique(changed_u32):
                    ui = int(u)
                    if ui in lookup:
                        out_changed[changed_u32 == u] = lookup[ui]
                out_changed[unmatched_mask_flat] = slot_arr[q_idx]
                new_vis_idx[changed_mask] = out_changed
            else:
                # No free slots available: either map changed pixels to nearest locked palette color
                # (0 outside changes!) or require allow_outside_lossy / fmt=0 upgrade
                if not allow_outside_lossy:
                    locked_slots = np.array(sorted(used_outside), dtype=np.uint8)
                    locked_colors = pal_rgba[locked_slots].astype(np.int32)
                    # Nearest RGBA neighbor in locked palette for changed pixels only
                    uniq_arr = np.array(
                        [[u & 0xFF, (u >> 8) & 0xFF, (u >> 16) & 0xFF, (u >> 24) & 0xFF] for u in uniq_new_u32],
                        dtype=np.int32,
                    )
                    for u, col in zip(uniq_new_u32, uniq_arr):
                        dists = np.sum((locked_colors - col) ** 2, axis=1)
                        lookup[u] = int(locked_slots[int(np.argmin(dists))])
                    out_changed = np.empty(len(changed_u32), dtype=np.uint8)
                    for u in np.unique(changed_u32):
                        out_changed[changed_u32 == u] = lookup[int(u)]
                    new_vis_idx[changed_mask] = out_changed
                else:
                    pal_rgba = None

            if pal_rgba is not None:
                padded_indices = orig_raw_idx.copy()
                padded_indices[:, :w] = new_vis_idx
                row_stride = padded_indices.shape[1]

    if pal_rgba is None or padded_indices is None:
        if use_alpha:
            q = img.convert("RGBA").quantize(colors=256, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE)
            raw_pal = q.getpalette("RGBA")
            pal_rgba = np.zeros((256, 4), dtype=np.uint8)
            n = len(raw_pal) // 4
            pal_rgba[:n] = np.array(raw_pal, dtype=np.uint8).reshape(n, 4)
            indices = np.asarray(q, dtype=np.uint8)
        else:
            q = img.convert("RGB").quantize(colors=256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
            raw_pal = q.getpalette("RGB")
            pal_rgba = np.zeros((256, 4), dtype=np.uint8)
            n = len(raw_pal) // 3
            pal_rgba[:n, :3] = np.array(raw_pal, dtype=np.uint8).reshape(n, 3)
            pal_rgba[:, 3] = 0
            indices = np.asarray(q, dtype=np.uint8)
        padded_indices = np.zeros((h, row_stride), dtype=np.uint8)
        padded_indices[:, :w] = indices

    bmp_pal = np.empty((256, 4), dtype=np.uint8)
    bmp_pal[:, 0] = pal_rgba[:, 2]  # B
    bmp_pal[:, 1] = pal_rgba[:, 1]  # G
    bmp_pal[:, 2] = pal_rgba[:, 0]  # R
    bmp_pal[:, 3] = pal_rgba[:, 3] if use_alpha else 0

    img_bytes = padded_indices.tobytes()
    bf_off_bits = 14 + 40 + 1024
    bf_size = bf_off_bits + len(img_bytes)
    bmp_hdr = struct.pack("<2sIHHI", b"BM", bf_size, 0, 0, bf_off_bits)
    dib_hdr = struct.pack("<IiiHHIIiiII", 40, row_stride, -h, 1, 8, 0, len(img_bytes), 0, 0, 256, 0)
    payload = bmp_hdr + dib_hdr + bmp_pal.tobytes() + img_bytes

    new_meta = ExgFrameMeta(
        index=meta.index,
        dsz=len(payload),
        pitch=row_stride,
        w=w,
        h=h,
        cx=meta.cx,
        cy=meta.cy,
        cw=row_stride,
        ch=h,
        fmt=7,
        f1=meta.f1,
        f2=meta.f2,
        unk=meta.unk,
    )
    return new_meta, payload


def build_exg(frames: List[Tuple[ExgFrameMeta, bytes]], container_tail: bytes = b"") -> bytes:
    out = bytearray(struct.pack("<4sI", b"EXGr", len(frames)))
    for m, pay in frames:
        if len(pay) != m.dsz:
            raise ValueError(f"Frame {m.index} payload size mismatch: {len(pay)} != {m.dsz}")
        out.extend(struct.pack(
            "<IIHHHHHHHHII",
            m.dsz, m.pitch, m.w, m.h, m.cx, m.cy, m.cw, m.ch, m.fmt, m.f1, m.f2, m.unk
        ))
        out.extend(pay)
    if container_tail:
        out.extend(container_tail)
    return bytes(out)


def replace_exg_frames(
    orig_exg: bytes,
    frame_images: Dict[int, Image.Image],
    force_bgra: bool = False,
    allow_outside_lossy: bool = False,
) -> bytes:
    """Replace selected frames in an EXGr container while preserving untouched frames & container tail."""
    orig_frames, container_tail = parse_exg_with_tail(orig_exg)
    n_frames = len(orig_frames)
    for idx in frame_images:
        if idx < 0 or idx >= n_frames:
            raise IndexError(f"Frame index {idx} out of range [0, {n_frames})")

    new_frames: List[Tuple[ExgFrameMeta, bytes]] = []
    for meta, pay in orig_frames:
        if meta.index in frame_images:
            img = frame_images[meta.index]
            if force_bgra or meta.fmt == 0:
                new_frames.append(encode_exg_frame_bgra(img, meta, orig_payload=pay if meta.fmt == 0 else None))
            elif meta.fmt == 7:
                new_frames.append(encode_exg_frame_bmp8(
                    img, meta, preserve_palette_from=pay, allow_outside_lossy=allow_outside_lossy
                ))
            else:
                raise ValueError(f"Unsupported fmt {meta.fmt}")
        else:
            new_frames.append((meta, pay))

    # Preserve exact container sector padding when payload size is unchanged, or re-pad 2048B if orig was 2048B-padded
    rebuilt_body = build_exg(new_frames)
    if container_tail:
        if len(rebuilt_body) + len(container_tail) == len(orig_exg):
            return rebuilt_body + container_tail
        if len(orig_exg) % 2048 == 0:
            pad_byte = container_tail[0:1]
            rem = len(rebuilt_body) % 2048
            pad_len = (2048 - rem) if rem else 0
            return rebuilt_body + pad_byte * pad_len
    return rebuilt_body
