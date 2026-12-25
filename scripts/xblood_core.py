"""Core binary codecs and container readers/writers for PCSG00398 (Meikyuu Cross Blood Infinity ULTIMATE).

Covers:
- PSARC v1.4 (zlib, flags=1, uppercase MD5 path digests) reader & writer
- YPAC v1 (0x410 header) and v2 (0x10 header) reader & writer
- Experience 16-bit token LZSS + 256-byte substitution table decoder & encoder
- GPD / LOD UTF-8 / CP932 table reader & writer
- event_information / event_tutorial page table reader & writer
"""
from __future__ import annotations

import hashlib
import os
import struct
import zlib
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


def _load_dotenv(repo_root: Path) -> Dict[str, str]:
    env_file = repo_root / ".env"
    values: Dict[str, str] = {}
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip().strip('"').strip("'")
    return values


PROJECT_ROOT = Path(__file__).resolve().parent.parent
_DOTENV = _load_dotenv(PROJECT_ROOT)


def get_env_path(key: str, default: str) -> Path:
    val = os.environ.get(key) or _DOTENV.get(key) or default
    p = Path(val)
    return p if p.is_absolute() else (PROJECT_ROOT / p).resolve()


GAME_ROOT = get_env_path("XBLOOD_GAME_ROOT", r"E:\PSV游戏\迷宫X血 无限")
PCSG_DIR = GAME_ROOT / "PCSG00398"
PAC_PATH = PCSG_DIR / "image.pac"
EBOOT_DECRYPTED_PATH = GAME_ROOT / "decrypted_selfs" / "PCSG00398" / "eboot.bin"
PARAM_SFO_PATH = PCSG_DIR / "sce_sys" / "param.sfo"
TROPHY_TRP_PATH = PCSG_DIR / "sce_sys" / "trophy" / "NPWR06848_00" / "TROPHY.TRP"

ENC_TABLE_OFFSET = 0x1C03B8
DEC_TABLE_OFFSET = 0x1C04B8

_CACHED_TABLES: Optional[Tuple[bytes, bytes]] = None


def get_substitution_tables(eboot_path: Path = EBOOT_DECRYPTED_PATH) -> Tuple[bytes, bytes]:
    """Return (enc_table, dec_table) read directly from the decrypted eboot.bin."""
    global _CACHED_TABLES
    if _CACHED_TABLES is None:
        raw = eboot_path.read_bytes()
        enc = raw[ENC_TABLE_OFFSET:ENC_TABLE_OFFSET + 256]
        dec = raw[DEC_TABLE_OFFSET:DEC_TABLE_OFFSET + 256]
        if len(set(enc)) != 256 or len(set(dec)) != 256:
            raise ValueError("Invalid substitution table in eboot.bin")
        if any(dec[enc[i]] != i for i in range(256)):
            raise ValueError("Substitution tables are not exact inverses")
        _CACHED_TABLES = (enc, dec)
    return _CACHED_TABLES


# ---------------------------------------------------------------------------
# PSARC v1.4 (flags=1, uppercase MD5)
# ---------------------------------------------------------------------------

class PsarcArchive:
    """Strict reader for PSV PSARC v1.4 archives (zlib, flags=0 or flags=1)."""

    def __init__(self, path: Path = PAC_PATH):
        self.path = Path(path)
        self._fp = self.path.open("rb")
        hdr = self._fp.read(32)
        (
            magic,
            maj,
            minv,
            comp,
            self.toc_len,
            self.entry_size,
            self.count,
            self.block_size,
            self.flags,
        ) = struct.unpack(">4sHH4s5I", hdr)
        if magic != b"PSAR" or (maj, minv) != (1, 4) or comp != b"zlib":
            raise ValueError(f"Unsupported PSARC header: {magic!r} v{maj}.{minv} {comp!r}")
        if self.entry_size != 30 or self.block_size != 65536:
            raise ValueError(f"Unsupported PSARC geometry: entry_size={self.entry_size} block={self.block_size}")
        recs = self._fp.read(self.count * 30)
        tbl_len = self.toc_len - 32 - len(recs)
        self.blocks = struct.unpack(f">{tbl_len // 2}H", self._fp.read(tbl_len))
        self.entries = []
        for i in range(self.count):
            r = recs[i * 30:(i + 1) * 30]
            self.entries.append({
                "index": i,
                "digest": r[:16],
                "block_index": int.from_bytes(r[16:20], "big"),
                "size": int.from_bytes(r[20:25], "big"),
                "offset": int.from_bytes(r[25:30], "big"),
            })
        self.names: List[str] = self.read_by_index(0).decode("utf-8").splitlines()
        if len(self.names) != self.count - 1:
            raise ValueError(f"Manifest line count mismatch: {len(self.names)} vs {self.count - 1}")
        self.name_to_index: Dict[str, int] = {nm: i + 1 for i, nm in enumerate(self.names)}

    def close(self) -> None:
        if self._fp:
            self._fp.close()
            self._fp = None

    def __enter__(self) -> "PsarcArchive":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def verify_digests(self) -> int:
        bad = 0
        for nm, entry in zip(self.names, self.entries[1:]):
            key = nm.upper().encode("utf-8") if self.flags & 1 else nm.encode("utf-8")
            if hashlib.md5(key).digest() != entry["digest"]:
                bad += 1
        return bad

    def read_by_index(self, idx: int) -> bytes:
        entry = self.entries[idx]
        sz = entry["size"]
        bi = entry["block_index"]
        self._fp.seek(entry["offset"])
        out = bytearray()
        nblk = (sz + self.block_size - 1) // self.block_size
        for k in range(nblk):
            exp = min(self.block_size, sz - len(out))
            stored = self.blocks[bi + k] or self.block_size
            raw = self._fp.read(stored)
            if len(raw) != stored:
                raise IOError(f"Short read in PSARC entry {idx} block {k}")
            if stored == exp:
                out.extend(raw)
            else:
                dec = zlib.decompress(raw)
                if len(dec) != exp:
                    raise ValueError(f"Block size mismatch in entry {idx} block {k}: {len(dec)} != {exp}")
                out.extend(dec)
        if len(out) != sz:
            raise ValueError(f"Entry {idx} size mismatch: {len(out)} != {sz}")
        return bytes(out)

    def read(self, name: str) -> bytes:
        return self.read_by_index(self.name_to_index[name])


def build_psarc(
    items: Sequence[Tuple[str, bytes]],
    out_path: Path,
    flags: int = 1,
    block_size: int = 65536,
    zlib_level: int = 6,
    compress_entries: bool = False,
    align_entries: int = 0,
) -> Dict[str, int]:
    """Pack (name, data) pairs into a standard PSARC v1.4 archive (zlib, flags=1 uppercase MD5).

    Matches original PCSG00398 image.pac conventions by default:
    - Manifest has no trailing newline and is zlib-compressed.
    - Named entries are stored raw (compress_entries=False), matching all 2,260 original entries.
    - Optional `align_entries` (e.g., 8192) pads entry offsets with zero blocks if needed.
    """
    manifest = "\n".join(name for name, _ in items).encode("utf-8")
    all_blobs: List[Tuple[bytes, bytes, bool]] = [(bytes(16), manifest, True)]
    for name, data in items:
        key = name.upper().encode("utf-8") if flags & 1 else name.encode("utf-8")
        all_blobs.append((hashlib.md5(key).digest(), data, compress_entries))

    block_sizes: List[int] = []
    compressed_chunks: List[bytes] = []
    entry_meta: List[Tuple[bytes, int, int, int]] = []  # digest, block_index, uncompressed_size, rel_offset
    rel_offset = 0

    for digest, blob, do_compress in all_blobs:
        if align_entries and rel_offset % align_entries != 0:
            pad_len = align_entries - (rel_offset % align_entries)
            compressed_chunks.append(b"\x00" * pad_len)
            rel_offset += pad_len
        bi = len(block_sizes)
        entry_meta.append((digest, bi, len(blob), rel_offset))
        for pos in range(0, len(blob), block_size):
            chunk = blob[pos:pos + block_size]
            if do_compress:
                comp = zlib.compress(chunk, zlib_level)
                stored = comp if len(comp) < len(chunk) else chunk
            else:
                stored = chunk
            sz_field = 0 if len(stored) == block_size else len(stored)
            block_sizes.append(sz_field)
            compressed_chunks.append(stored)
            rel_offset += len(stored)

    count = len(all_blobs)
    toc_len = 32 + count * 30 + len(block_sizes) * 2
    header = struct.pack(">4sHH4s5I", b"PSAR", 1, 4, b"zlib", toc_len, 30, count, block_size, flags)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
    with tmp_path.open("wb") as f:
        f.write(header)
        for digest, bi, ulen, roff in entry_meta:
            abs_off = toc_len + roff
            f.write(digest)
            f.write(bi.to_bytes(4, "big"))
            f.write(ulen.to_bytes(5, "big"))
            f.write(abs_off.to_bytes(5, "big"))
        if block_sizes:
            f.write(struct.pack(f">{len(block_sizes)}H", *block_sizes))
        for ch in compressed_chunks:
            f.write(ch)
    tmp_path.replace(out_path)
    return {"entries": len(items), "blocks": len(block_sizes), "toc_len": toc_len, "total_bytes": toc_len + rel_offset}


# ---------------------------------------------------------------------------
# YPAC (.hed + .dat) v1 & v2
# ---------------------------------------------------------------------------

def parse_ypac(hed: bytes, dat: bytes) -> Tuple[int, bytes, List[Tuple[str, bytes, bytes]]]:
    """Parse YPAC v1/v2 container.

    Returns (version, raw_header_prefix, list of (name, raw_64b_name_field, payload_bytes)).
    """
    if len(hed) < 16 or hed[:4] != b"YPAC":
        raise ValueError("Invalid YPAC magic")
    ver, declared, stride = struct.unpack_from("<III", hed, 4)
    if stride != 72 or ver not in (1, 2):
        raise ValueError(f"Unsupported YPAC version={ver} stride={stride}")
    hdr_sz = 0x410 if ver == 1 else 0x10
    if (len(hed) - hdr_sz) % 72 != 0:
        raise ValueError("YPAC header size not aligned to 72-byte entries")
    count = (len(hed) - hdr_sz) // 72
    if declared != count:
        raise ValueError(f"YPAC count mismatch: declared={declared} actual={count}")
    entries: List[Tuple[str, bytes, bytes]] = []
    for i in range(count):
        row = hdr_sz + i * 72
        raw_name = hed[row:row + 64]
        name = raw_name.split(b"\0", 1)[0].decode("ascii")
        sz, off = struct.unpack_from("<II", hed, row + 64)
        if off + sz > len(dat):
            raise ValueError(f"YPAC entry {name!r} out of bounds: {off}+{sz} > {len(dat)}")
        entries.append((name, raw_name, dat[off:off + sz]))
    return ver, hed[:hdr_sz], entries


def rebuild_ypac(
    hed: bytes,
    dat: bytes,
    replacements: Dict[str, bytes],
) -> Tuple[bytes, bytes]:
    """Rebuild YPAC .hed/.dat preserving untouched entries and original name-field padding bytes."""
    ver, prefix, entries = parse_ypac(hed, dat)
    unknown = set(replacements) - {nm for nm, _, _ in entries}
    if unknown:
        raise ValueError(f"Unknown YPAC replacement entries: {sorted(unknown)}")
    new_hed = bytearray(prefix)
    new_dat = bytearray()
    for nm, raw_name, payload in entries:
        blob = replacements.get(nm, payload)
        off = len(new_dat)
        new_hed.extend(raw_name)
        new_hed.extend(struct.pack("<II", len(blob), off))
        new_dat.extend(blob)
    return bytes(new_hed), bytes(new_dat)


# ---------------------------------------------------------------------------
# Experience 16-bit token LZSS + 256-byte substitution table
# ---------------------------------------------------------------------------

def decode_token(raw: bytes, dec_table: Optional[bytes] = None) -> bytes:
    """Decode an Experience 16-bit token-LZSS + byte-substituted stream."""
    if dec_table is None:
        _, dec_table = get_substitution_tables()
    length, cnt = struct.unpack_from("<II", raw, 0)
    pos = 8
    out = bytearray()
    flags = 0
    for idx in range(cnt):
        if idx % 16 == 0:
            flags = struct.unpack_from("<H", raw, pos)[0]
            pos += 2
        word = struct.unpack_from("<H", raw, pos)[0]
        pos += 2
        if (flags >> (idx % 16)) & 1:
            dist = word >> 7
            size = word & 0x7F
            if not dist or not size or dist * 2 > len(out):
                raise ValueError(f"Invalid LZSS match at token {idx}: dist={dist} size={size} out={len(out)}")
            for _ in range(size * 2):
                out.append(out[-dist * 2])
        else:
            out.append(dec_table[word & 0xFF])
            out.append(dec_table[word >> 8])
    if pos != len(raw) or not (length <= len(out) <= length + 1):
        raise ValueError(f"Token stream bounds mismatch: pos={pos}/{len(raw)} out={len(out)} len={length}")
    return bytes(out[:length])


def encode_token(data: bytes, enc_table: Optional[bytes] = None, compress: bool = True) -> bytes:
    """Encode bytes into Experience 16-bit token-LZSS + byte-substituted format.

    When compress=True, performs fast hash-chain LZSS matching on 16-bit word boundaries
    (max distance 511 words, max match 127 words) producing compact output close to original size.
    """
    if enc_table is None:
        enc_table, _ = get_substitution_tables()
    orig_len = len(data)
    padded = data + (b"\0" if orig_len % 2 else b"")
    nwords = len(padded) // 2
    words = [struct.unpack_from("<H", padded, i * 2)[0] for i in range(nwords)]

    tokens: List[Tuple[bool, int]] = []  # (is_match, u16_value)
    if not compress:
        for i in range(0, len(padded), 2):
            w = enc_table[padded[i]] | (enc_table[padded[i + 1]] << 8)
            tokens.append((False, w))
    else:
        # Hash-indexed 2-word match finder (distance 1..511, length 2..127 words)
        buckets: Dict[Tuple[int, int], List[int]] = {}
        i = 0
        while i < nwords:
            best_len = 0
            best_dist = 0
            if i + 1 < nwords:
                key = (words[i], words[i + 1])
                cands = buckets.get(key)
                if cands:
                    min_pos = max(0, i - 511)
                    max_possible = min(127, nwords - i)
                    for p in reversed(cands):
                        if p < min_pos:
                            break
                        # measure match length (supports overlapping RLE copies)
                        m = 2
                        while m < max_possible and words[p + m] == words[i + m]:
                            m += 1
                        if m > best_len:
                            best_len = m
                            best_dist = i - p
                            if best_len == max_possible:
                                break
                if cands is None:
                    buckets[key] = [i]
                else:
                    cands.append(i)
                    if len(cands) > 16:
                        del cands[:-16]
            if best_len >= 2:
                tokens.append((True, (best_dist << 7) | best_len))
                # index intermediate positions for better ratio
                for j in range(i + 1, min(i + best_len, nwords - 1)):
                    k2 = (words[j], words[j + 1])
                    b2 = buckets.get(k2)
                    if b2 is None:
                        buckets[k2] = [j]
                    else:
                        b2.append(j)
                        if len(b2) > 16:
                            del b2[:-16]
                i += best_len
            else:
                b0 = padded[i * 2]
                b1 = padded[i * 2 + 1]
                tokens.append((False, enc_table[b0] | (enc_table[b1] << 8)))
                i += 1

    out = bytearray(struct.pack("<II", orig_len, len(tokens)))
    for base in range(0, len(tokens), 16):
        group = tokens[base:base + 16]
        fl = 0
        for bit, (is_m, _) in enumerate(group):
            if is_m:
                fl |= 1 << bit
        out.extend(struct.pack("<H", fl))
        for _, val in group:
            out.extend(struct.pack("<H", val))
    return bytes(out)


# ---------------------------------------------------------------------------
# GPD table (table_strtbl.gpd etc.)
# ---------------------------------------------------------------------------

def parse_gpd(data: bytes, encoding: str = "utf-8") -> Tuple[int, int, List[str], List[List[str]]]:
    v0, v1, cols, rows, _name_sz = struct.unpack_from("<5I", data, 0)
    if data[20:24] != b"Name":
        raise ValueError("Missing GPD Name block")
    pos = 24
    col_names = []
    for _ in range(cols):
        slen = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        col_names.append(data[pos:pos + slen].decode(encoding))
        if data[pos + slen] != 0:
            raise ValueError("Missing NUL in GPD column name")
        pos += slen + 1
    _parm_sz = struct.unpack_from("<I", data, pos)[0]
    pos += 4
    if data[pos:pos + 4] != b"Parm":
        raise ValueError("Missing GPD Parm block")
    pos += 4
    row_cnt = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if row_cnt != rows:
        raise ValueError(f"GPD row count mismatch: {row_cnt} != {rows}")
    table: List[List[str]] = []
    for _ in range(rows):
        row = []
        for _ in range(cols):
            slen = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            row.append(data[pos:pos + slen].decode(encoding))
            if data[pos + slen] != 0:
                raise ValueError("Missing NUL in GPD cell")
            pos += slen + 1
        table.append(row)
    if pos != len(data):
        raise ValueError(f"Trailing bytes in GPD: {pos} != {len(data)}")
    return v0, v1, col_names, table


def build_gpd(v0: int, v1: int, col_names: Sequence[str], table: Sequence[Sequence[str]], encoding: str = "utf-8") -> bytes:
    name_body = bytearray()
    name_chars_bytes = 0
    for c in col_names:
        b = c.encode(encoding)
        name_chars_bytes += len(b)
        name_body.extend(struct.pack("<H", len(b)))
        name_body.extend(b)
        name_body.append(0)
    parm_body = bytearray(struct.pack("<H", len(table)))
    for row in table:
        if len(row) != len(col_names):
            raise ValueError("GPD row column count mismatch")
        for cell in row:
            b = cell.encode(encoding)
            parm_body.extend(struct.pack("<H", len(b)))
            parm_body.extend(b)
            parm_body.append(0)
    total_size = 20 + 4 + len(name_body) + 4 + 4 + len(parm_body)
    out = bytearray()
    out.extend(struct.pack("<5I", v0, v1, len(col_names), len(table), name_chars_bytes))
    out.extend(b"Name")
    out.extend(name_body)
    out.extend(struct.pack("<I", total_size))
    out.extend(b"Parm")
    out.extend(parm_body)
    return bytes(out)


# ---------------------------------------------------------------------------
# Page-table text containers (event_information.dat & event_tutorial.dat)
# ---------------------------------------------------------------------------

def parse_page_container(data: bytes, encoding: str = "cp932") -> List[Dict]:
    """Parse event_information.dat or event_tutorial.dat.

    Format: u32 count, count * u32 offsets.
    Each section: u16 flag, u16 n_body_lines, u32 title_off, n_body_lines * u16 body_line_offs,
    followed by NUL-terminated strings and 4-byte alignment zero padding.
    """
    cnt = struct.unpack_from("<I", data, 0)[0]
    offs = list(struct.unpack_from(f"<{cnt}I", data, 4))
    pages = []
    for i in range(cnt):
        st = offs[i]
        ed = offs[i + 1] if i + 1 < cnt else len(data)
        sec = data[st:ed]
        flag, n_body, title_off = struct.unpack_from("<HHI", sec, 0)
        if title_off != 8 + n_body * 2:
            raise ValueError(f"Page {i} unexpected title_off {title_off} vs {8 + n_body * 2}")
        body_offs = list(struct.unpack_from(f"<{n_body}H", sec, 8))
        t_end = sec.index(b"\0", title_off)
        title = sec[title_off:t_end].decode(encoding)
        lines = []
        for bo in body_offs:
            if bo == 0:
                lines.append(None)
            else:
                e = sec.index(b"\0", bo)
                lines.append(sec[bo:e].decode(encoding))
        pages.append({"index": i, "flag": flag, "title": title, "lines": lines})
    return pages


def build_page_container(pages: Sequence[Dict], encode_fn) -> bytes:
    """Rebuild event_information.dat or event_tutorial.dat from parsed pages.

    encode_fn(str) -> bytes (without trailing NUL).
    """
    cnt = len(pages)
    header_size = 4 + cnt * 4
    body = bytearray()
    offs = []
    for p in pages:
        offs.append(header_size + len(body))
        lines = p["lines"]
        n_body = len(lines)
        title_off = 8 + n_body * 2
        str_blob = bytearray()
        t_bytes = encode_fn(p["title"]) + b"\0"
        str_blob.extend(t_bytes)
        body_offs = []
        for ln in lines:
            if ln is None:
                body_offs.append(0)
            else:
                body_offs.append(title_off + len(str_blob))
                str_blob.extend(encode_fn(ln) + b"\0")
        sec = bytearray(struct.pack("<HHI", p["flag"], n_body, title_off))
        for bo in body_offs:
            sec.extend(struct.pack("<H", bo))
        sec.extend(str_blob)
        while len(sec) % 4 != 0:
            sec.append(0)
        body.extend(sec)
    out = bytearray(struct.pack("<I", cnt))
    for o in offs:
        out.extend(struct.pack("<I", o))
    out.extend(body)
    return bytes(out)
