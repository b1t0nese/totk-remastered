#!/usr/bin/env python3
"""Self-contained Nintendo Switch TotK RomFS format library.

Pure-Python readers, writers, and round-trip verifiers for:
  - ZsDic (Pack/ZsDic.pack.zs) Zstd dictionary manager (dict_id 0/1/2/3)
  - SARC v1 (LE) detailed parser & alignment-preserving rebuilder (up to 16 KiB FRES/GPU align)
  - BYML v2..v7 (LE 'YB' & BE 'BY') typed parser & serializer
  - AAMP v2 (LE) binary parameter archive parser, serializer & structural comparator
  - RESTBL v1 (ResourceSizeTable.Product.*.rsizetable.zs) reader, updater & serializer
  - Read-only streaming Switch NSP / NCA3 / RomFS / BKTR (AES-CTR-EX) reader for Base v1.0.0 & Update v1.4.3

All write operations target caller-provided paths only; input NSPs and metadata are read-only.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from pathlib import Path
import struct
from typing import Any, BinaryIO, Iterator
import zlib

from Crypto.Cipher import AES
from Crypto.Util import Counter as CryptoCounter
import zstandard as zstd

# =============================================================================
# Constants & Helpers
# =============================================================================

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
ZSTD_DICT_MAGIC = b"\x37\xa4\x30\xec"

import os

DEFAULT_ROMFS_META = Path(os.environ.get("TOTK_ROMFS_DIR", "dump/romfs"))
DEFAULT_BASE_NSP = Path(os.environ.get("TOTK_BASE_NSP", "dump/totk_base.nsp"))
DEFAULT_UPDATE_NSP = Path(os.environ.get("TOTK_UPDATE_NSP", "dump/totk_update.nsp"))
DEFAULT_KEYS_DIR = Path.home() / ".switch"


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def crc32_u32(name: str) -> int:
    return zlib.crc32(name.encode("utf-8")) & 0xFFFFFFFF


def f32_bits(v: float) -> int:
    return struct.unpack("<I", struct.pack("<f", float(v)))[0]


def f32_quant(v: float) -> float:
    return struct.unpack("<f", struct.pack("<f", float(v)))[0]


def f32_equal(a: Any, b: float) -> bool:
    return isinstance(a, (int, float)) and not isinstance(a, bool) and f32_bits(float(a)) == f32_bits(float(b))


# =============================================================================
# SARC v1 (Little-Endian) Detailed Parser & Alignment-Preserving Rebuilder
# =============================================================================

SHADER_MAGICS_4K = (b"FSHA", b"BAHS", b"BNSH", b"BNTX")
FRES_MAGICS_8K = (b"FRES",)
MAX_PRESERVED_ALIGN = 0x4000  # Preserve up to 16 KiB alignment (covers FRES 8 KiB / 16 KiB & NVN 4 KiB)


@dataclass
class SarcMember:
    index: int
    name: str
    nhash: int
    attr: int
    start_off: int
    end_off: int
    data: bytes


@dataclass
class ParsedSarc:
    hdr_len: int
    fsize: int
    data_off: int
    sfat_hdr: int
    sfnt_off: int
    header_prefix: bytes
    members: list[SarcMember]
    tail_pad: int

    def by_name(self) -> dict[str, SarcMember]:
        return {m.name: m for m in self.members}


def parse_sarc_entries(data: bytes) -> dict[str, bytes]:
    parsed = parse_sarc_detailed(data)
    return {m.name: m.data for m in parsed.members}


def parse_sarc_detailed(data: bytes) -> ParsedSarc:
    if len(data) < 0x20 or data[:4] != b"SARC":
        raise ValueError(f"Expected SARC header, got {data[:4]!r}")
    hdr_len, bom, fsize, data_off, _ver = struct.unpack_from("<HHIIH", data, 4)
    if bom != 0xFEFF:
        raise ValueError(f"Unsupported SARC BOM 0x{bom:04x} (expected LE 0xFEFF)")
    if fsize != len(data):
        raise ValueError(f"SARC fsize 0x{fsize:x} != len 0x{len(data):x}")
    sfat_magic, sfat_hdr, node_cnt, _hkey = struct.unpack_from("<4sHHI", data, hdr_len)
    if sfat_magic != b"SFAT":
        raise ValueError(f"Expected SFAT at 0x{hdr_len:x}, got {sfat_magic!r}")
    sfnt_off = hdr_len + sfat_hdr + node_cnt * 16
    if data[sfnt_off : sfnt_off + 4] != b"SFNT":
        raise ValueError(f"Expected SFNT at 0x{sfnt_off:x}")
    sfnt_hdr = struct.unpack_from("<H", data, sfnt_off + 4)[0]
    str_base = sfnt_off + sfnt_hdr
    if str_base > data_off or data_off > fsize:
        raise ValueError(f"Invalid SARC layout: str_base=0x{str_base:x}, data_off=0x{data_off:x}")

    members: list[SarcMember] = []
    prev_end = 0
    for i in range(node_cnt):
        nhash, attr, s_off, e_off = struct.unpack_from("<IIII", data, hdr_len + sfat_hdr + i * 16)
        if s_off < prev_end or e_off < s_off or data_off + e_off > fsize:
            raise ValueError(f"SARC member {i} invalid range [0x{s_off:x}..0x{e_off:x}]")
        if attr >> 24:
            nstart = str_base + (attr & 0xFFFFFF) * 4
            nend = data.index(0, nstart)
            name = data[nstart:nend].decode("utf-8")
        else:
            name = f"entry_{i:04d}"
        if any(data[data_off + prev_end : data_off + s_off]):
            raise ValueError(f"Non-zero inter-member SARC padding before {name!r}")
        members.append(
            SarcMember(
                index=i,
                name=name,
                nhash=nhash,
                attr=attr,
                start_off=s_off,
                end_off=e_off,
                data=data[data_off + s_off : data_off + e_off],
            )
        )
        prev_end = e_off

    tail_pad = fsize - (data_off + prev_end)
    if tail_pad < 0 or any(data[data_off + prev_end : fsize]):
        raise ValueError(f"Invalid/non-zero trailing SARC padding ({tail_pad} B)")

    return ParsedSarc(
        hdr_len=hdr_len,
        fsize=fsize,
        data_off=data_off,
        sfat_hdr=sfat_hdr,
        sfnt_off=sfnt_off,
        header_prefix=data[:data_off],
        members=members,
        tail_pad=tail_pad,
    )


def required_sarc_member_alignment(orig_abs: int, payload: bytes) -> int:
    low_bit = (orig_abs & -orig_abs) if orig_abs else MAX_PRESERVED_ALIGN
    req_align = min(MAX_PRESERVED_ALIGN, max(4, low_bit))
    magic = payload[:4]
    if magic in FRES_MAGICS_8K:
        req_align = max(req_align, 0x2000)
    elif magic in SHADER_MAGICS_4K:
        req_align = max(req_align, 0x1000)
    return req_align


def patch_sarc_inplace(raw_sarc: bytes, replacements: dict[str, bytes]) -> bytes:
    """Zero-delta in-place SARC splicer: overwrites ONLY each replaced member at its EXACT
    vanilla `data_off + member.start_off` offset.

    Invariants enforced:
      - Every replacement MUST have `len(new_data) == len(orig_data)` (0-byte delta!).
      - SARC header, SFAT, SFNT, inter-member alignment padding, trailing padding, and all
        non-replaced members are guaranteed 100.000% bit-identical to vanilla.
      - Output `len(out) == len(raw_sarc)` exactly.
    """
    parsed = parse_sarc_detailed(raw_sarc)
    by_name = parsed.by_name()
    unknown = set(replacements) - set(by_name)
    if unknown:
        raise KeyError(f"Unknown SARC member(s): {sorted(unknown)}")

    out = bytearray(raw_sarc)
    for mname, new_blob in replacements.items():
        m = by_name[mname]
        if len(new_blob) != len(m.data):
            raise ValueError(
                f"In-place SARC splice requires exact 0-byte delta for {mname!r}: "
                f"got {len(new_blob)} B != vanilla {len(m.data)} B"
            )
        abs_s = parsed.data_off + m.start_off
        abs_e = parsed.data_off + m.end_off
        out[abs_s:abs_e] = new_blob

    out_bytes = bytes(out)
    assert len(out_bytes) == len(raw_sarc)
    assert out_bytes[: parsed.data_off] == raw_sarc[: parsed.data_off], "SARC header/SFAT/SFNT mutated!"
    rt = parse_sarc_detailed(out_bytes)
    assert len(rt.members) == len(parsed.members) and rt.data_off == parsed.data_off
    for mo, mn in zip(parsed.members, rt.members):
        if mo.name in replacements:
            assert mn.data == replacements[mo.name], f"SARC splice mismatch on {mo.name!r}"
        else:
            assert mn.data == mo.data, f"SARC untouched member {mo.name!r} mutated!"
    return out_bytes


def rebuild_sarc_with_replacements(
    parsed: ParsedSarc,
    replacements: dict[str, bytes],
) -> bytes:
    """Rebuild SARC replacing ONLY `replacements`, preserving exact member alignments (up to 16 KiB)
    and verifying every untouched member is bit-exact identical.
    """
    unknown = set(replacements) - {m.name for m in parsed.members}
    if unknown:
        raise KeyError(f"Unknown SARC replacement member(s): {sorted(unknown)}")

    hdr = bytearray(parsed.header_prefix)
    body = bytearray()
    data_off = parsed.data_off
    sfat_nodes_off = parsed.hdr_len + parsed.sfat_hdr

    for m in parsed.members:
        payload = replacements.get(m.name, m.data)
        orig_abs = data_off + m.start_off
        req_align = required_sarc_member_alignment(orig_abs, payload)

        cur_abs = data_off + len(body)
        aligned_abs = align_up(cur_abs, req_align)
        if aligned_abs > cur_abs:
            body.extend(b"\x00" * (aligned_abs - cur_abs))

        new_s_off = len(body)
        body.extend(payload)
        new_e_off = len(body)
        struct.pack_into("<II", hdr, sfat_nodes_off + m.index * 16 + 8, new_s_off, new_e_off)

    if parsed.tail_pad > 0:
        body.extend(b"\x00" * parsed.tail_pad)

    new_fsize = data_off + len(body)
    struct.pack_into("<I", hdr, 0x08, new_fsize)
    out = bytes(hdr) + bytes(body)
    if len(out) != new_fsize:
        raise AssertionError(f"Rebuilt SARC size mismatch: {len(out)} != {new_fsize}")

    # Mandatory post-rebuild round-trip verification
    rt = parse_sarc_detailed(out)
    if len(rt.members) != len(parsed.members) or rt.data_off != parsed.data_off:
        raise AssertionError("Rebuilt SARC member count or data_off drifted")
    for orig_m, new_m in zip(parsed.members, rt.members):
        if (new_m.name, new_m.nhash, new_m.attr) != (orig_m.name, orig_m.nhash, orig_m.attr):
            raise AssertionError(f"Rebuilt SARC metadata drifted on {orig_m.name!r}")
        orig_abs = parsed.data_off + orig_m.start_off
        new_abs = rt.data_off + new_m.start_off
        req_a = required_sarc_member_alignment(orig_abs, new_m.data)
        if (new_abs % req_a) != 0:
            raise AssertionError(
                f"Rebuilt SARC member {new_m.name!r} at 0x{new_abs:x} lost 0x{req_a:x} alignment"
            )
        if orig_m.name in replacements:
            if new_m.data != replacements[orig_m.name]:
                raise AssertionError(f"Rebuilt SARC patched member {orig_m.name!r} mismatch")
        elif new_m.data != orig_m.data:
            raise AssertionError(f"Rebuilt SARC untouched member {orig_m.name!r} mutated!")
    return out


# =============================================================================
# ZsDic Manager (Pack/ZsDic.pack.zs -> dict_id 0/1/2/3)
# =============================================================================

class ZsDicManager:
    """Loads TotK's Zstd dictionaries (`Pack/ZsDic.pack.zs`) and enforces exact `dict_id` matching."""

    def __init__(self, zsdic_pack_zs: bytes | Path | None = None):
        if zsdic_pack_zs is None:
            zsdic_pack_zs = DEFAULT_ROMFS_META / "Pack" / "ZsDic.pack.zs"
        raw = Path(zsdic_pack_zs).read_bytes() if isinstance(zsdic_pack_zs, (str, Path)) else bytes(zsdic_pack_zs)
        if raw[:4] == ZSTD_MAGIC:
            sarc_bytes = zstd.ZstdDecompressor().decompress(raw)
        elif raw[:4] == b"SARC":
            sarc_bytes = raw
        else:
            raise ValueError(f"Unsupported ZsDic.pack.zs magic: {raw[:4]!r}")

        entries = parse_sarc_entries(sarc_bytes)
        self.raw_dicts: dict[int, bytes] = {}
        self.dict_names: dict[int, str] = {0: "<none>"}
        self.name_to_id: dict[str, int] = {}
        self.comp_dicts: dict[int, zstd.ZstdCompressionDict] = {}
        self._dctx_by_id: dict[int, zstd.ZstdDecompressor] = {0: zstd.ZstdDecompressor()}

        for name, blob in entries.items():
            if len(blob) < 8 or blob[:4] != ZSTD_DICT_MAGIC:
                raise ValueError(f"Invalid Zstd dictionary {name!r}: magic={blob[:4]!r}")
            did = struct.unpack_from("<I", blob, 4)[0]
            cdict = zstd.ZstdCompressionDict(blob)
            self.raw_dicts[did] = blob
            self.dict_names[did] = name
            self.name_to_id[name] = did
            self.comp_dicts[did] = cdict
            self._dctx_by_id[did] = zstd.ZstdDecompressor(dict_data=cdict)

        for req in ("zs.zsdic", "bcett.byml.zsdic", "pack.zsdic"):
            if req not in self.name_to_id:
                raise ValueError(f"ZsDic.pack.zs missing {req!r}")

    @staticmethod
    def is_zstd(data: bytes) -> bool:
        return len(data) >= 4 and data[:4] == ZSTD_MAGIC

    @staticmethod
    def get_frame_info(data: bytes) -> tuple[int, int, int]:
        """Return (dict_id, content_size, window_size)."""
        fp = zstd.get_frame_parameters(data)
        return int(fp.dict_id), int(fp.content_size), int(fp.window_size)

    def decompress_with_info(self, data: bytes) -> tuple[bytes, int]:
        if not self.is_zstd(data):
            return data, -1
        fp = zstd.get_frame_parameters(data)
        did = int(fp.dict_id)
        dctx = self._dctx_by_id[did]
        if fp.content_size >= 0:
            return dctx.decompress(data), did
        with dctx.stream_reader(data) as reader:
            return reader.read(), did

    def decompress(self, data: bytes) -> bytes:
        dec, _ = self.decompress_with_info(data)
        return dec

    def compress_matching_vanilla(
        self,
        data: bytes,
        dict_id: int,
        level: int = 15,
        max_window_log: int = 23,
    ) -> bytes:
        """Compress `data` with exact `dict_id`, explicit content_size, and capped window_log
        for 100% compatibility with Nintendo Switch `sead::ZstdDecompressor`.
        """
        params = zstd.ZstdCompressionParameters.from_level(
            level,
            window_log=max_window_log,
            write_content_size=True,
            write_dict_id=(dict_id != 0),
        )
        if dict_id == 0:
            cctx = zstd.ZstdCompressor(compression_params=params)
        else:
            cdict = zstd.ZstdCompressionDict(self.raw_dicts[dict_id])
            cctx = zstd.ZstdCompressor(compression_params=params, dict_data=cdict)
        comp = cctx.compress(data)
        # Mandatory round-trip + dict_id + content_size verification
        rt_did, rt_csz, rt_win = self.get_frame_info(comp)
        if rt_did != dict_id:
            raise AssertionError(f"Compressed Zstd dict_id {rt_did} != expected {dict_id}")
        if rt_csz != len(data):
            raise AssertionError(f"Compressed Zstd content_size {rt_csz} != {len(data)}")
        if rt_win > (1 << max_window_log):
            raise AssertionError(f"Compressed Zstd window_size {rt_win} > 1<<{max_window_log}")
        if self.decompress(comp) != data:
            raise AssertionError("Compressed Zstd round-trip byte mismatch!")
        return comp


# =============================================================================
# Typed BYML v2..v7 Parser & Serializer (LE 'YB' and BE 'BY')
# =============================================================================

BYML_STRING = 0xA0
BYML_BINARY = 0xA1
BYML_ARRAY = 0xC0
BYML_HASH = 0xC1
BYML_STRING_TABLE = 0xC2
BYML_BOOL = 0xD0
BYML_S32 = 0xD1
BYML_F32 = 0xD2
BYML_U32 = 0xD3
BYML_S64 = 0xD4
BYML_U64 = 0xD5
BYML_F64 = 0xD6
BYML_NULL = 0xFF


class BymlInt32(int):
    pass


class BymlUInt32(int):
    pass


class BymlInt64(int):
    pass


class BymlUInt64(int):
    pass


class BymlFloat32(float):
    pass


class BymlFloat64(float):
    pass


def byml_f32(v: float) -> BymlFloat32:
    return BymlFloat32(f32_quant(v))


def parse_byml_any(data: bytes) -> tuple[Any, int, str]:
    """Parse LE ('YB') or BE ('BY') BYML v2..v7. Returns (root_obj, version, endian)."""
    if len(data) < 16:
        raise ValueError(f"BYML too small ({len(data)} B)")
    magic = data[:2]
    if magic == b"YB":
        endian, bo = "<", "little"
    elif magic == b"BY":
        endian, bo = ">", "big"
    else:
        raise ValueError(f"Expected BYML magic b'YB' or b'BY', got {magic!r}")

    ver, hash_key_off, str_tab_off, root_off = struct.unpack_from(f"{endian}HIII", data, 2)

    def _read_str_table(off: int) -> list[str]:
        if off == 0:
            return []
        if data[off] != BYML_STRING_TABLE:
            raise ValueError(f"Expected 0xC2 string table at 0x{off:x}, got 0x{data[off]:02x}")
        cnt = int.from_bytes(data[off + 1 : off + 4], bo)
        out: list[str] = []
        for i in range(cnt):
            rel = struct.unpack_from(f"{endian}I", data, off + 4 + i * 4)[0]
            start = off + rel
            end = data.index(0, start)
            out.append(data[start:end].decode("utf-8"))
        return out

    keys = _read_str_table(hash_key_off)
    strs = _read_str_table(str_tab_off)

    def _read_node(ntype: int, val: int) -> Any:
        if ntype == BYML_STRING:
            return strs[val]
        if ntype == BYML_BINARY:
            sz = struct.unpack_from(f"{endian}I", data, val)[0]
            return data[val + 4 : val + 4 + sz]
        if ntype == BYML_ARRAY:
            cnt = int.from_bytes(data[val + 1 : val + 4], bo)
            types = data[val + 4 : val + 4 + cnt]
            voff = align_up(val + 4 + cnt, 4)
            return [
                _read_node(types[i], struct.unpack_from(f"{endian}I", data, voff + i * 4)[0])
                for i in range(cnt)
            ]
        if ntype == BYML_HASH:
            cnt = int.from_bytes(data[val + 1 : val + 4], bo)
            out: dict[str, Any] = {}
            for i in range(cnt):
                eoff = val + 4 + i * 8
                kidx = int.from_bytes(data[eoff : eoff + 3], bo)
                et = data[eoff + 3]
                ev = struct.unpack_from(f"{endian}I", data, eoff + 4)[0]
                out[keys[kidx]] = _read_node(et, ev)
            return out
        if ntype == BYML_BOOL:
            return bool(val)
        if ntype == BYML_S32:
            return BymlInt32(struct.unpack(f"{endian}i", struct.pack(f"{endian}I", val))[0])
        if ntype == BYML_F32:
            return BymlFloat32(struct.unpack(f"{endian}f", struct.pack(f"{endian}I", val))[0])
        if ntype == BYML_U32:
            return BymlUInt32(val)
        if ntype == BYML_S64:
            return BymlInt64(struct.unpack_from(f"{endian}q", data, val)[0])
        if ntype == BYML_U64:
            return BymlUInt64(struct.unpack_from(f"{endian}Q", data, val)[0])
        if ntype == BYML_F64:
            return BymlFloat64(struct.unpack_from(f"{endian}d", data, val)[0])
        if ntype == BYML_NULL:
            return None
        raise ValueError(f"Unsupported BYML node type 0x{ntype:02x}")

    if root_off == 0:
        return None, ver, endian
    return _read_node(data[root_off], root_off), ver, endian


def serialize_byml_any(root: Any, version: int = 7, endian: str = "<") -> bytes:
    """Serialize Python tree to spec-exact LE ('YB') or BE ('BY') BYML v2..v7."""
    if endian == "<":
        magic, bo = b"YB", "little"
    elif endian == ">":
        magic, bo = b"BY", "big"
    else:
        raise ValueError(f"Unsupported endianness {endian!r}")

    key_set: set[str] = set()
    str_set: set[str] = set()

    def _collect(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                key_set.add(k)
                _collect(v)
        elif isinstance(obj, list):
            for item in obj:
                _collect(item)
        elif isinstance(obj, str):
            str_set.add(obj)

    _collect(root)
    keys = sorted(key_set, key=lambda s: s.encode("utf-8"))
    strs = sorted(str_set, key=lambda s: s.encode("utf-8"))
    key_to_idx = {s: i for i, s in enumerate(keys)}
    str_to_idx = {s: i for i, s in enumerate(strs)}

    def _encode_str_table(items: list[str]) -> bytes:
        if not items:
            return b""
        cnt = len(items)
        encoded = [s.encode("utf-8") + b"\x00" for s in items]
        hdr_sz = 4 + (cnt + 1) * 4
        offs: list[int] = []
        cur = hdr_sz
        for b in encoded:
            offs.append(cur)
            cur += len(b)
        offs.append(cur)
        buf = bytearray()
        buf.append(BYML_STRING_TABLE)
        buf.extend(cnt.to_bytes(3, bo))
        for o in offs:
            buf.extend(struct.pack(f"{endian}I", o))
        for b in encoded:
            buf.extend(b)
        while len(buf) & 3:
            buf.append(0)
        return bytes(buf)

    def _node_type(val: Any) -> int:
        if val is None:
            return BYML_NULL
        if isinstance(val, bool):
            return BYML_BOOL
        if isinstance(val, BymlUInt32):
            return BYML_U32
        if isinstance(val, BymlInt64):
            return BYML_S64
        if isinstance(val, BymlUInt64):
            return BYML_U64
        if isinstance(val, int):
            if -0x80000000 <= val <= 0x7FFFFFFF:
                return BYML_S32
            if 0 <= val <= 0xFFFFFFFF:
                return BYML_U32
            return BYML_S64
        if isinstance(val, BymlFloat64):
            return BYML_F64
        if isinstance(val, float):
            return BYML_F32
        if isinstance(val, str):
            return BYML_STRING
        if isinstance(val, (bytes, bytearray)):
            return BYML_BINARY
        if isinstance(val, list):
            return BYML_ARRAY
        if isinstance(val, dict):
            return BYML_HASH
        raise TypeError(f"Unsupported BYML value type: {type(val)}")

    def _is_inline(nt: int) -> bool:
        return nt in (BYML_STRING, BYML_BOOL, BYML_S32, BYML_F32, BYML_U32, BYML_NULL)

    def _inline_u32(nt: int, val: Any) -> int:
        if nt == BYML_STRING:
            return str_to_idx[val]
        if nt == BYML_BOOL:
            return 1 if val else 0
        if nt == BYML_S32:
            return struct.unpack(f"{endian}I", struct.pack(f"{endian}i", int(val)))[0]
        if nt == BYML_F32:
            return struct.unpack(f"{endian}I", struct.pack(f"{endian}f", float(val)))[0]
        if nt == BYML_U32:
            return int(val) & 0xFFFFFFFF
        if nt == BYML_NULL:
            return 0
        raise ValueError(f"Not inline type 0x{nt:02x}")

    out = bytearray(16)
    hash_key_off = 0
    if keys:
        hash_key_off = len(out)
        out.extend(_encode_str_table(keys))

    str_tab_off = 0
    if strs:
        str_tab_off = len(out)
        out.extend(_encode_str_table(strs))

    def _write_node(val: Any) -> int:
        while len(out) & 3:
            out.append(0)
        start = len(out)
        nt = _node_type(val)
        if nt == BYML_HASH:
            sorted_items = sorted(val.items(), key=lambda kv: kv[0].encode("utf-8"))
            cnt = len(sorted_items)
            out.append(BYML_HASH)
            out.extend(cnt.to_bytes(3, bo))
            ent_base = len(out)
            out.extend(b"\x00" * (cnt * 8))
            children: list[tuple[int, Any]] = []
            for i, (k, v) in enumerate(sorted_items):
                ct = _node_type(v)
                eoff = ent_base + i * 8
                out[eoff : eoff + 3] = key_to_idx[k].to_bytes(3, bo)
                out[eoff + 3] = ct
                if _is_inline(ct):
                    struct.pack_into(f"{endian}I", out, eoff + 4, _inline_u32(ct, v))
                else:
                    children.append((eoff + 4, v))
            for patch_off, child_v in children:
                coff = _write_node(child_v)
                struct.pack_into(f"{endian}I", out, patch_off, coff)
            return start

        if nt == BYML_ARRAY:
            cnt = len(val)
            out.append(BYML_ARRAY)
            out.extend(cnt.to_bytes(3, bo))
            types = [_node_type(x) for x in val]
            out.extend(bytes(types))
            while len(out) & 3:
                out.append(0)
            vals_base = len(out)
            out.extend(b"\x00" * (cnt * 4))
            children = []
            for i, (ct, item) in enumerate(zip(types, val)):
                voff = vals_base + i * 4
                if _is_inline(ct):
                    struct.pack_into(f"{endian}I", out, voff, _inline_u32(ct, item))
                else:
                    children.append((voff, item))
            for patch_off, child_v in children:
                coff = _write_node(child_v)
                struct.pack_into(f"{endian}I", out, patch_off, coff)
            return start

        if nt == BYML_BINARY:
            b = bytes(val)
            out.extend(struct.pack(f"{endian}I", len(b)))
            out.extend(b)
            while len(out) & 3:
                out.append(0)
            return start

        if nt == BYML_S64:
            out.extend(struct.pack(f"{endian}q", int(val)))
            return start
        if nt == BYML_U64:
            out.extend(struct.pack(f"{endian}Q", int(val)))
            return start
        if nt == BYML_F64:
            out.extend(struct.pack(f"{endian}d", float(val)))
            return start
        raise ValueError(f"Cannot write root/value of type 0x{nt:02x}")

    root_off = _write_node(root) if root is not None else 0
    struct.pack_into(f"{endian}2sHIII", out, 0, magic, version, hash_key_off, str_tab_off, root_off)
    return bytes(out)


@dataclass(frozen=True)
class BymlInplaceEdit:
    """Surgical 0-byte in-place scalar/string-index edit for an existing BYML v2..v7 leaf."""

    path: tuple[str | int, ...]
    expected_type: int
    new_value: Any


def _byml_values_equal(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, BymlFloat32):
        return f32_bits(a) == f32_bits(b)
    if isinstance(a, BymlFloat64):
        return struct.pack("<d", float(a)) == struct.pack("<d", float(b))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_byml_values_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_byml_values_equal(x, y) for x, y in zip(a, b))
    return a == b


def _byml_trees_equal_except(
    orig: Any,
    new: Any,
    edited_paths: set[tuple[str | int, ...]],
    prefix: tuple[str | int, ...] = (),
) -> bool:
    if prefix in edited_paths:
        return True
    if type(orig) is not type(new):
        return False
    if isinstance(orig, dict):
        if orig.keys() != new.keys():
            return False
        return all(_byml_trees_equal_except(orig[k], new[k], edited_paths, prefix + (k,)) for k in orig)
    if isinstance(orig, list):
        if len(orig) != len(new):
            return False
        return all(_byml_trees_equal_except(orig[i], new[i], edited_paths, prefix + (i,)) for i in range(len(orig)))
    return _byml_values_equal(orig, new)


def _byml_get_path(tree: Any, path: tuple[str | int, ...]) -> Any:
    cur = tree
    for step in path:
        cur = cur[step]
    return cur


def patch_byml_inplace(
    raw: bytes,
    edits: list[BymlInplaceEdit],
) -> tuple[bytes, list[dict[str, Any]]]:
    """Surgical 0-byte in-place patcher for BYML v2..v7 (LE 'YB' and BE 'BY').

    Guarantees:
      - Zero length change (`len(out) == len(raw)`).
      - Zero string-table, hash-key-table, or container-layout mutations.
      - Verifies every ancestor container on each edited path has `refcount == 1` (no shared container aliasing).
      - Only inline 4-byte scalars (`0xD0` bool, `0xD1` s32, `0xD2` f32, `0xD3` u32) or existing
        string-table references (`0xA0` string already present in `str_tab`) may be edited.
      - Post-patch round-trip re-parse verifies every edited leaf matches target and EVERY other
        leaf in the entire BYML document is 100% unchanged!
    """
    if len(raw) < 16:
        raise ValueError(f"BYML too small ({len(raw)} B)")
    magic = raw[:2]
    if magic == b"YB":
        endian, bo = "<", "little"
    elif magic == b"BY":
        endian, bo = ">", "big"
    else:
        raise ValueError(f"Expected BYML magic b'YB' or b'BY', got {magic!r}")

    ver, hash_key_off, str_tab_off, root_off = struct.unpack_from(f"{endian}HIII", raw, 2)
    if root_off == 0:
        if edits:
            raise ValueError("Cannot apply in-place edits to empty BYML")
        return raw, []

    def _read_str_table(off: int) -> list[str]:
        if off == 0:
            return []
        if raw[off] != BYML_STRING_TABLE:
            raise ValueError(f"Expected 0xC2 string table at 0x{off:x}, got 0x{raw[off]:02x}")
        cnt = int.from_bytes(raw[off + 1 : off + 4], bo)
        res: list[str] = []
        for i in range(cnt):
            rel = struct.unpack_from(f"{endian}I", raw, off + 4 + i * 4)[0]
            start = off + rel
            end = raw.index(0, start)
            res.append(raw[start:end].decode("utf-8"))
        return res

    keys = _read_str_table(hash_key_off)
    strs = _read_str_table(str_tab_off)
    str_to_idx = {s: i for i, s in enumerate(strs)}

    # Count container references across the entire BYML DAG so shared containers are never silently aliased
    container_refs: dict[int, int] = {}

    def _count_containers(ntype: int, off: int) -> None:
        if ntype not in (BYML_ARRAY, BYML_HASH):
            return
        prev = container_refs.get(off, 0)
        container_refs[off] = prev + 1
        if prev > 0:
            return
        if ntype == BYML_ARRAY:
            cnt = int.from_bytes(raw[off + 1 : off + 4], bo)
            types = raw[off + 4 : off + 4 + cnt]
            voff = align_up(off + 4 + cnt, 4)
            for i in range(cnt):
                ct = types[i]
                if ct in (BYML_ARRAY, BYML_HASH):
                    cv = struct.unpack_from(f"{endian}I", raw, voff + i * 4)[0]
                    _count_containers(ct, cv)
        elif ntype == BYML_HASH:
            cnt = int.from_bytes(raw[off + 1 : off + 4], bo)
            for i in range(cnt):
                eoff = off + 4 + i * 8
                ct = raw[eoff + 3]
                if ct in (BYML_ARRAY, BYML_HASH):
                    cv = struct.unpack_from(f"{endian}I", raw, eoff + 4)[0]
                    _count_containers(ct, cv)

    _count_containers(raw[root_off], root_off)

    out = bytearray(raw)
    written_offs: set[int] = set()
    edit_log: list[dict[str, Any]] = []

    for ed in edits:
        if not ed.path:
            raise ValueError("BymlInplaceEdit path cannot be empty")
        if ed.expected_type not in (BYML_BOOL, BYML_S32, BYML_F32, BYML_U32, BYML_STRING):
            raise ValueError(f"Unsupported in-place BYML type 0x{ed.expected_type:02x}")

        cur_type = raw[root_off]
        cur_off = root_off
        if container_refs.get(cur_off, 0) != 1:
            raise RuntimeError(f"BYML root container at 0x{cur_off:x} is shared (refs={container_refs.get(cur_off)})")

        leaf_type: int | None = None
        leaf_val_off: int | None = None

        for idx_step, step in enumerate(ed.path):
            is_last = idx_step == len(ed.path) - 1
            if cur_type == BYML_HASH:
                if not isinstance(step, str):
                    raise TypeError(f"BYML path {ed.path}: expected str key for hash, got {step!r}")
                cnt = int.from_bytes(raw[cur_off + 1 : cur_off + 4], bo)
                found = False
                for i in range(cnt):
                    eoff = cur_off + 4 + i * 8
                    kidx = int.from_bytes(raw[eoff : eoff + 3], bo)
                    if keys[kidx] == step:
                        et = raw[eoff + 3]
                        ev_off = eoff + 4
                        found = True
                        if is_last:
                            leaf_type, leaf_val_off = et, ev_off
                        else:
                            if et not in (BYML_HASH, BYML_ARRAY):
                                raise TypeError(
                                    f"BYML path {ed.path}: step {step!r} is non-container type 0x{et:02x}"
                                )
                            child_off = struct.unpack_from(f"{endian}I", raw, ev_off)[0]
                            if container_refs.get(child_off, 0) != 1:
                                raise RuntimeError(
                                    f"BYML path {ed.path}: container at 0x{child_off:x} is shared "
                                    f"(refs={container_refs.get(child_off)})"
                                )
                            cur_type, cur_off = et, child_off
                        break
                if not found:
                    raise KeyError(f"BYML path {ed.path}: key {step!r} not found at hash 0x{cur_off:x}")
            elif cur_type == BYML_ARRAY:
                if not isinstance(step, int):
                    raise TypeError(f"BYML path {ed.path}: expected int index for array, got {step!r}")
                cnt = int.from_bytes(raw[cur_off + 1 : cur_off + 4], bo)
                if not (0 <= step < cnt):
                    raise IndexError(f"BYML path {ed.path}: index {step} out of range [0..{cnt})")
                et = raw[cur_off + 4 + step]
                vbase = align_up(cur_off + 4 + cnt, 4)
                ev_off = vbase + step * 4
                if is_last:
                    leaf_type, leaf_val_off = et, ev_off
                else:
                    if et not in (BYML_HASH, BYML_ARRAY):
                        raise TypeError(
                            f"BYML path {ed.path}: index {step} is non-container type 0x{et:02x}"
                        )
                    child_off = struct.unpack_from(f"{endian}I", raw, ev_off)[0]
                    if container_refs.get(child_off, 0) != 1:
                        raise RuntimeError(
                            f"BYML path {ed.path}: container at 0x{child_off:x} is shared "
                            f"(refs={container_refs.get(child_off)})"
                        )
                    cur_type, cur_off = et, child_off
            else:
                raise TypeError(f"BYML path {ed.path}: cannot descend into type 0x{cur_type:02x}")

        assert leaf_type is not None and leaf_val_off is not None
        if leaf_type != ed.expected_type:
            raise TypeError(
                f"BYML path {ed.path}: expected type 0x{ed.expected_type:02x}, got 0x{leaf_type:02x}"
            )
        if leaf_val_off in written_offs:
            raise ValueError(f"Duplicate BYML in-place write at offset 0x{leaf_val_off:x} ({ed.path})")
        written_offs.add(leaf_val_off)

        if ed.expected_type == BYML_BOOL:
            new_bytes = struct.pack(f"{endian}I", 1 if bool(ed.new_value) else 0)
        elif ed.expected_type == BYML_S32:
            new_bytes = struct.pack(f"{endian}i", int(ed.new_value))
        elif ed.expected_type == BYML_F32:
            new_bytes = struct.pack(f"{endian}f", float(ed.new_value))
        elif ed.expected_type == BYML_U32:
            new_bytes = struct.pack(f"{endian}I", int(ed.new_value) & 0xFFFFFFFF)
        elif ed.expected_type == BYML_STRING:
            if ed.new_value not in str_to_idx:
                raise KeyError(
                    f"BYML path {ed.path}: string {ed.new_value!r} not in vanilla string table (0-byte edit disallowed)"
                )
            new_bytes = struct.pack(f"{endian}I", str_to_idx[ed.new_value])
        else:
            raise AssertionError("unreachable")

        old_bytes = bytes(out[leaf_val_off : leaf_val_off + 4])
        changed = old_bytes != new_bytes
        if changed:
            out[leaf_val_off : leaf_val_off + 4] = new_bytes
        edit_log.append(
            {
                "path": [str(x) for x in ed.path],
                "offset": f"0x{leaf_val_off:x}",
                "type": f"0x{leaf_type:02x}",
                "old_hex": old_bytes.hex(),
                "new_hex": new_bytes.hex(),
                "changed": changed,
            }
        )

    out_bytes = bytes(out)
    assert len(out_bytes) == len(raw), f"BYML in-place size changed: {len(out_bytes)} != {len(raw)}"
    if not edits:
        assert out_bytes == raw, "BYML empty in-place patch produced non-zero diff!"
        return out_bytes, edit_log

    # Mandatory round-trip verification: edited paths match target AND every untouched path is 100% identical!
    orig_tree, ov, oe = parse_byml_any(raw)
    new_tree, nv, ne = parse_byml_any(out_bytes)
    assert (nv, ne) == (ov, oe), "BYML version/endian mutated"
    edited_paths = {ed.path for ed in edits}
    for ed in edits:
        got = _byml_get_path(new_tree, ed.path)
        if ed.expected_type == BYML_BOOL:
            assert got is bool(ed.new_value), f"BYML verify {ed.path}: {got!r} != {ed.new_value!r}"
        elif ed.expected_type == BYML_S32:
            assert type(got) is BymlInt32 and int(got) == int(ed.new_value), f"BYML verify {ed.path}"
        elif ed.expected_type == BYML_U32:
            assert type(got) is BymlUInt32 and int(got) == int(ed.new_value), f"BYML verify {ed.path}"
        elif ed.expected_type == BYML_F32:
            assert type(got) is BymlFloat32 and f32_equal(got, ed.new_value), f"BYML verify {ed.path}"
        elif ed.expected_type == BYML_STRING:
            assert got == ed.new_value, f"BYML verify {ed.path}: {got!r} != {ed.new_value!r}"
    assert _byml_trees_equal_except(orig_tree, new_tree, edited_paths), (
        "BYML in-place patch mutated an untouched path!"
    )
    return out_bytes, edit_log


# =============================================================================
# Binary AAMP v2 Parser, Serializer & Structural Verifier
# =============================================================================

AAMP_MAGIC = b"AAMP"
AAMP_TYPE_BOOL = 0
AAMP_TYPE_F32 = 1
AAMP_TYPE_I32 = 2
AAMP_TYPE_VEC2 = 3
AAMP_TYPE_VEC3 = 4
AAMP_TYPE_VEC4 = 5
AAMP_TYPE_COLOR4 = 6
AAMP_TYPE_STR32 = 7
AAMP_TYPE_STR64 = 8
AAMP_TYPE_CURVE1 = 9
AAMP_TYPE_CURVE2 = 10
AAMP_TYPE_CURVE3 = 11
AAMP_TYPE_CURVE4 = 12
AAMP_TYPE_BUF_INT = 13
AAMP_TYPE_BUF_F32 = 14
AAMP_TYPE_STR256 = 15
AAMP_TYPE_QUAT = 16
AAMP_TYPE_U32 = 17
AAMP_TYPE_BUF_U32 = 18
AAMP_TYPE_BUF_BIN = 19
AAMP_TYPE_STR_REF = 20

AAMP_STRING_TYPES = frozenset((AAMP_TYPE_STR32, AAMP_TYPE_STR64, AAMP_TYPE_STR256, AAMP_TYPE_STR_REF))


@dataclass
class AampParam:
    name_hash: int
    ptype: int
    value: Any


@dataclass
class AampObject:
    name_hash: int
    params: list[AampParam] = field(default_factory=list)

    def get_param(self, name_or_hash: str | int) -> AampParam:
        h = crc32_u32(name_or_hash) if isinstance(name_or_hash, str) else int(name_or_hash)
        for p in self.params:
            if p.name_hash == h:
                return p
        raise KeyError(f"AAMP param {name_or_hash!r} (0x{h:08x}) not found in obj 0x{self.name_hash:08x}")


@dataclass
class AampList:
    name_hash: int
    lists: list["AampList"] = field(default_factory=list)
    objects: list[AampObject] = field(default_factory=list)

    def get_object(self, name_or_hash: str | int) -> AampObject:
        h = crc32_u32(name_or_hash) if isinstance(name_or_hash, str) else int(name_or_hash)
        for o in self.objects:
            if o.name_hash == h:
                return o
        raise KeyError(f"AAMP object {name_or_hash!r} (0x{h:08x}) not found in list 0x{self.name_hash:08x}")

    def get_list(self, name_or_hash: str | int) -> "AampList":
        h = crc32_u32(name_or_hash) if isinstance(name_or_hash, str) else int(name_or_hash)
        for l in self.lists:
            if l.name_hash == h:
                return l
        raise KeyError(f"AAMP list {name_or_hash!r} (0x{h:08x}) not found in list 0x{self.name_hash:08x}")


@dataclass
class AampFile:
    version: int
    flags: int
    pio_version: int
    fmt_bytes: bytes
    unk: int
    root: AampList


def parse_aamp_v2(data: bytes) -> AampFile:
    if len(data) < 0x34 or data[:4] != AAMP_MAGIC:
        raise ValueError(f"Expected AAMP magic, got {data[:4]!r}")
    (
        _magic,
        ver,
        flags,
        fsize,
        pio_ver,
        pio_off,
        list_cnt,
        obj_cnt,
        param_cnt,
        data_sz,
        str_sz,
        unk,
    ) = struct.unpack_from("<4s11I", data, 0)
    if ver != 2 or (flags & 1) == 0:
        raise ValueError(f"Unsupported AAMP ver={ver} flags=0x{flags:x}")
    if fsize != len(data):
        raise ValueError(f"AAMP fsize {fsize} != len {len(data)}")
    expected_sz = 0x30 + pio_off + list_cnt * 12 + obj_cnt * 8 + param_cnt * 8 + data_sz + str_sz
    if expected_sz != fsize:
        raise ValueError(f"AAMP section sum {expected_sz} != fsize {fsize}")

    fmt_bytes = data[0x30 : 0x30 + pio_off]

    def _read_param(off: int) -> AampParam:
        nh, rel_and_type = struct.unpack_from("<II", data, off)
        doff = off + (rel_and_type & 0xFFFFFF) * 4
        ptype = (rel_and_type >> 24) & 0xFF
        if ptype == AAMP_TYPE_BOOL:
            val: Any = bool(struct.unpack_from("<I", data, doff)[0])
        elif ptype == AAMP_TYPE_F32:
            val = struct.unpack_from("<f", data, doff)[0]
        elif ptype == AAMP_TYPE_I32:
            val = struct.unpack_from("<i", data, doff)[0]
        elif ptype == AAMP_TYPE_U32:
            val = struct.unpack_from("<I", data, doff)[0]
        elif ptype == AAMP_TYPE_VEC2:
            val = struct.unpack_from("<2f", data, doff)
        elif ptype == AAMP_TYPE_VEC3:
            val = struct.unpack_from("<3f", data, doff)
        elif ptype in (AAMP_TYPE_VEC4, AAMP_TYPE_COLOR4, AAMP_TYPE_QUAT):
            val = struct.unpack_from("<4f", data, doff)
        elif ptype in AAMP_STRING_TYPES:
            end = data.index(0, doff)
            val = data[doff:end].decode("utf-8")
        elif ptype in (AAMP_TYPE_CURVE1, AAMP_TYPE_CURVE2, AAMP_TYPE_CURVE3, AAMP_TYPE_CURVE4):
            nc = ptype - AAMP_TYPE_CURVE1 + 1
            val = data[doff : doff + nc * 128]
        elif ptype == AAMP_TYPE_BUF_INT:
            cnt = struct.unpack_from("<I", data, doff - 4)[0]
            val = list(struct.unpack_from(f"<{cnt}i", data, doff))
        elif ptype == AAMP_TYPE_BUF_F32:
            cnt = struct.unpack_from("<I", data, doff - 4)[0]
            val = list(struct.unpack_from(f"<{cnt}f", data, doff))
        elif ptype == AAMP_TYPE_BUF_U32:
            cnt = struct.unpack_from("<I", data, doff - 4)[0]
            val = list(struct.unpack_from(f"<{cnt}I", data, doff))
        elif ptype == AAMP_TYPE_BUF_BIN:
            cnt = struct.unpack_from("<I", data, doff - 4)[0]
            val = data[doff : doff + cnt]
        else:
            raise ValueError(f"Unsupported AAMP type {ptype}")
        return AampParam(name_hash=nh, ptype=ptype, value=val)

    def _read_obj(off: int) -> AampObject:
        nh, prel, pcnt = struct.unpack_from("<IHH", data, off)
        pbase = off + prel * 4
        return AampObject(name_hash=nh, params=[_read_param(pbase + i * 8) for i in range(pcnt)])

    def _read_list(off: int) -> AampList:
        nh, lrel, lcnt, orel, ocnt = struct.unpack_from("<IHHHH", data, off)
        lbase = off + lrel * 4
        obase = off + orel * 4
        return AampList(
            name_hash=nh,
            lists=[_read_list(lbase + i * 12) for i in range(lcnt)],
            objects=[_read_obj(obase + i * 8) for i in range(ocnt)],
        )

    return AampFile(ver, flags, pio_ver, fmt_bytes, unk, _read_list(0x30 + pio_off))


def _encode_aamp_value_blob(p: AampParam) -> tuple[bool, bytes, int]:
    pt, v = p.ptype, p.value
    if pt == AAMP_TYPE_BOOL:
        return False, struct.pack("<I", 1 if v else 0), 0
    if pt == AAMP_TYPE_F32:
        return False, struct.pack("<f", float(v)), 0
    if pt == AAMP_TYPE_I32:
        return False, struct.pack("<i", int(v)), 0
    if pt == AAMP_TYPE_U32:
        return False, struct.pack("<I", int(v) & 0xFFFFFFFF), 0
    if pt == AAMP_TYPE_VEC2:
        return False, struct.pack("<2f", *v), 0
    if pt == AAMP_TYPE_VEC3:
        return False, struct.pack("<3f", *v), 0
    if pt in (AAMP_TYPE_VEC4, AAMP_TYPE_COLOR4, AAMP_TYPE_QUAT):
        return False, struct.pack("<4f", *v), 0
    if pt in AAMP_STRING_TYPES:
        raw = str(v).encode("utf-8") + b"\x00"
        return True, raw + (b"\x00" * ((-len(raw)) & 3)), 0
    if pt in (AAMP_TYPE_CURVE1, AAMP_TYPE_CURVE2, AAMP_TYPE_CURVE3, AAMP_TYPE_CURVE4):
        b = bytes(v)
        return False, b + (b"\x00" * ((-len(b)) & 3)), 0
    if pt == AAMP_TYPE_BUF_INT:
        return False, struct.pack(f"<I{len(v)}i", len(v), *v), 4
    if pt == AAMP_TYPE_BUF_F32:
        return False, struct.pack(f"<I{len(v)}f", len(v), *v), 4
    if pt == AAMP_TYPE_BUF_U32:
        return False, struct.pack(f"<I{len(v)}I", len(v), *v), 4
    if pt == AAMP_TYPE_BUF_BIN:
        b = bytes(v)
        return False, struct.pack("<I", len(b)) + b + (b"\x00" * ((-len(b)) & 3)), 4
    raise ValueError(f"Unsupported AAMP type {pt}")


def serialize_aamp_v2(aamp: AampFile) -> bytes:
    if len(aamp.fmt_bytes) & 3:
        raise ValueError(f"AAMP fmt_bytes len must be 4-byte aligned (got {len(aamp.fmt_bytes)})")

    flat_lists: list[AampList] = []
    list_child_start: dict[int, int] = {}

    def _collect_lists(lst: AampList) -> None:
        my_idx = flat_lists.index(lst)
        if lst.lists:
            list_child_start[my_idx] = len(flat_lists)
            flat_lists.extend(lst.lists)
            for child in lst.lists:
                _collect_lists(child)
        else:
            list_child_start[my_idx] = 0

    flat_lists.append(aamp.root)
    _collect_lists(aamp.root)

    flat_objs: list[AampObject] = []
    list_obj_start: dict[int, int] = {}
    for li, lst in enumerate(flat_lists):
        if lst.objects:
            list_obj_start[li] = len(flat_objs)
            flat_objs.extend(lst.objects)
        else:
            list_obj_start[li] = 0

    flat_params: list[AampParam] = []
    obj_param_start: dict[int, int] = {}
    for oi, obj in enumerate(flat_objs):
        if obj.params:
            obj_param_start[oi] = len(flat_params)
            flat_params.extend(obj.params)
        else:
            obj_param_start[oi] = 0

    pio_off = len(aamp.fmt_bytes)
    list_base = 0x30 + pio_off
    obj_base = list_base + len(flat_lists) * 12
    param_base = obj_base + len(flat_objs) * 8
    data_base = param_base + len(flat_params) * 8

    data_pool = bytearray()
    data_dedup: dict[tuple[bytes, int], int] = {}
    str_pool = bytearray()
    str_dedup: dict[bytes, int] = {}
    param_target_loc: list[tuple[bool, int]] = []

    for p in flat_params:
        is_str, blob, ptr_delta = _encode_aamp_value_blob(p)
        if is_str:
            if blob not in str_dedup:
                str_dedup[blob] = len(str_pool)
                str_pool.extend(blob)
            param_target_loc.append((True, str_dedup[blob]))
        else:
            dkey = (blob, ptr_delta)
            if dkey not in data_dedup:
                data_dedup[dkey] = len(data_pool) + ptr_delta
                data_pool.extend(blob)
            param_target_loc.append((False, data_dedup[dkey]))

    str_base = data_base + len(data_pool)
    total_size = str_base + len(str_pool)
    out = bytearray(total_size)
    struct.pack_into(
        "<4s11I",
        out,
        0,
        AAMP_MAGIC,
        aamp.version,
        aamp.flags,
        total_size,
        aamp.pio_version,
        pio_off,
        len(flat_lists),
        len(flat_objs),
        len(flat_params),
        len(data_pool),
        len(str_pool),
        aamp.unk,
    )
    out[0x30 : 0x30 + pio_off] = aamp.fmt_bytes

    for li, lst in enumerate(flat_lists):
        my_off = list_base + li * 12
        lrel = ((list_base + list_child_start[li] * 12) - my_off) // 4 if lst.lists else 0
        orel = ((obj_base + list_obj_start[li] * 8) - my_off) // 4 if lst.objects else 0
        struct.pack_into("<IHHHH", out, my_off, lst.name_hash, lrel, len(lst.lists), orel, len(lst.objects))

    for oi, obj in enumerate(flat_objs):
        my_off = obj_base + oi * 8
        prel = ((param_base + obj_param_start[oi] * 8) - my_off) // 4 if obj.params else 0
        struct.pack_into("<IHH", out, my_off, obj.name_hash, prel, len(obj.params))

    for pi, (p, (is_str, pool_off)) in enumerate(zip(flat_params, param_target_loc)):
        my_off = param_base + pi * 8
        abs_target = (str_base + pool_off) if is_str else (data_base + pool_off)
        delta_bytes = abs_target - my_off
        if delta_bytes < 0 or (delta_bytes & 3) != 0 or (delta_bytes >> 2) > 0xFFFFFF:
            raise OverflowError(f"AAMP relative offset overflow: {delta_bytes}")
        struct.pack_into("<II", out, my_off, p.name_hash, ((p.ptype & 0xFF) << 24) | (delta_bytes >> 2))

    out[data_base : data_base + len(data_pool)] = data_pool
    out[str_base : str_base + len(str_pool)] = str_pool
    return bytes(out)


def aamp_structurally_equal(a: AampFile, b: AampFile) -> bool:
    if (a.version, a.flags, a.pio_version, a.fmt_bytes, a.unk) != (
        b.version,
        b.flags,
        b.pio_version,
        b.fmt_bytes,
        b.unk,
    ):
        return False

    def _eq_param(p1: AampParam, p2: AampParam) -> bool:
        if p1.name_hash != p2.name_hash or p1.ptype != p2.ptype:
            return False
        if p1.ptype == AAMP_TYPE_F32:
            return f32_bits(p1.value) == f32_bits(p2.value)
        if p1.ptype in (AAMP_TYPE_VEC2, AAMP_TYPE_VEC3, AAMP_TYPE_VEC4, AAMP_TYPE_COLOR4, AAMP_TYPE_QUAT):
            return [f32_bits(x) for x in p1.value] == [f32_bits(x) for x in p2.value]
        return p1.value == p2.value

    def _eq_obj(o1: AampObject, o2: AampObject) -> bool:
        return (
            o1.name_hash == o2.name_hash
            and len(o1.params) == len(o2.params)
            and all(_eq_param(x, y) for x, y in zip(o1.params, o2.params))
        )

    def _eq_list(l1: AampList, l2: AampList) -> bool:
        return (
            l1.name_hash == l2.name_hash
            and len(l1.lists) == len(l2.lists)
            and len(l1.objects) == len(l2.objects)
            and all(_eq_list(x, y) for x, y in zip(l1.lists, l2.lists))
            and all(_eq_obj(x, y) for x, y in zip(l1.objects, l2.objects))
        )

    return _eq_list(a.root, b.root)


@dataclass(frozen=True)
class AampInplaceEdit:
    """Surgical 0-byte refcount-safe in-place edit for an existing fixed-size AAMP v2 param.

    - `list_path`: tuple of child list names/CRC32 hashes below `root` (`()` for objects directly in `root`).
    - `obj_selector`: object name (`str`), CRC32 hash (`int`), or `(obj_index, expected_name_param)` tuple
      for lists whose objects use hashed names (e.g. `SkyFog[0]` where `name == "fog_sky"`).
    - `param_name`: parameter name (`str`) or CRC32 hash (`int`).
    - `expected_type`: AAMP_TYPE_BOOL / F32 / I32 / U32 / VEC2 / VEC3 / VEC4 / COLOR4 / QUAT.
    - `new_value`: target value matching `expected_type`.
    """

    list_path: tuple[str | int, ...]
    obj_selector: str | int | tuple[int, str]
    param_name: str | int
    expected_type: int
    new_value: Any


_AAMP_FIXED_SIZES: dict[int, int] = {
    AAMP_TYPE_BOOL: 4,
    AAMP_TYPE_F32: 4,
    AAMP_TYPE_I32: 4,
    AAMP_TYPE_U32: 4,
    AAMP_TYPE_VEC2: 8,
    AAMP_TYPE_VEC3: 12,
    AAMP_TYPE_VEC4: 16,
    AAMP_TYPE_COLOR4: 16,
    AAMP_TYPE_QUAT: 16,
}


def _encode_aamp_fixed_scalar(ptype: int, val: Any) -> bytes:
    if ptype == AAMP_TYPE_BOOL:
        return struct.pack("<I", 1 if bool(val) else 0)
    if ptype == AAMP_TYPE_F32:
        return struct.pack("<f", float(val))
    if ptype == AAMP_TYPE_I32:
        return struct.pack("<i", int(val))
    if ptype == AAMP_TYPE_U32:
        return struct.pack("<I", int(val) & 0xFFFFFFFF)
    if ptype == AAMP_TYPE_VEC2:
        return struct.pack("<2f", *(float(x) for x in val))
    if ptype == AAMP_TYPE_VEC3:
        return struct.pack("<3f", *(float(x) for x in val))
    if ptype in (AAMP_TYPE_VEC4, AAMP_TYPE_COLOR4, AAMP_TYPE_QUAT):
        return struct.pack("<4f", *(float(x) for x in val))
    raise ValueError(f"AAMP type {ptype} is not a fixed-size in-place scalar/vector")


def _aamp_param_val_equal(ptype: int, actual: Any, expected: Any) -> bool:
    if ptype == AAMP_TYPE_BOOL:
        return actual is bool(expected)
    if ptype in (AAMP_TYPE_I32, AAMP_TYPE_U32):
        return int(actual) == int(expected)
    if ptype == AAMP_TYPE_F32:
        return f32_bits(actual) == f32_bits(expected)
    if ptype in (AAMP_TYPE_VEC2, AAMP_TYPE_VEC3, AAMP_TYPE_VEC4, AAMP_TYPE_COLOR4, AAMP_TYPE_QUAT):
        return len(actual) == len(expected) and all(f32_bits(x) == f32_bits(y) for x, y in zip(actual, expected))
    return actual == expected


def patch_aamp_v2_inplace(
    raw: bytes,
    edits: list[AampInplaceEdit],
) -> tuple[bytes, list[dict[str, Any]]]:
    """Surgical 0-byte refcount-safe in-place patcher for binary AAMP v2 files.

    Two-pass refcount-safe strategy:
      - Pass 1 (Exclusive data-pool overwrite): If ALL params across the entire AAMP whose byte span
        overlaps `[doff, doff + sz)` are in the edit set with the exact same `(doff, sz, new_bytes)`,
        overwrite ONLY those `sz` bytes directly in `data_pool`!
      - Pass 2 (Shared-slot pool repoint): If `doff` is shared with any untouched param (or conflicting
        edited sibling), search the post-Pass-1 `data_pool` at 4-byte alignment for an exact match of
        `new_bytes` reachable via `(cand - param_off) // 4` and overwrite ONLY that param entry's
        4-byte `rel_and_type` header word! Raises `RuntimeError` if no collision-free slot exists.

    Guarantees:
      - Exact 0-byte length delta (`len(out) == len(raw)`).
      - All AAMP headers, list/object tables, CRC hashes, string pool, and section offsets are
        100.000% bit-identical to Nintendo vanilla.
      - Post-patch full re-parse proves EVERY target param equals its new value AND EVERY untouched
        param in the entire AAMP file is 100% bit-identical to vanilla!
    """
    if len(raw) < 0x34 or raw[:4] != AAMP_MAGIC:
        raise ValueError(f"Expected AAMP magic, got {raw[:4]!r}")
    (
        _magic,
        ver,
        flags,
        fsize,
        _pio_ver,
        pio_off,
        list_cnt,
        obj_cnt,
        param_cnt,
        data_sz,
        str_sz,
        _unk,
    ) = struct.unpack_from("<4s11I", raw, 0)
    if ver != 2 or (flags & 1) == 0:
        raise ValueError(f"Unsupported AAMP ver={ver} flags=0x{flags:x}")
    if fsize != len(raw):
        raise ValueError(f"AAMP fsize {fsize} != len {len(raw)}")

    list_base = 0x30 + pio_off
    obj_base = list_base + list_cnt * 12
    param_base = obj_base + obj_cnt * 8
    data_base = param_base + param_cnt * 8
    str_base = data_base + data_sz
    if str_base + str_sz != fsize:
        raise ValueError(f"AAMP section sum {str_base + str_sz} != fsize {fsize}")

    # Index EVERY param in the entire AAMP file + compute exact 4-byte word ownership in data_pool!
    @dataclass
    class _ParamLoc:
        list_idx_path: tuple[int, ...]
        list_hash_path: tuple[int, ...]
        obj_idx: int
        obj_hash: int
        param_idx: int
        param_hash: int
        param_off: int
        ptype: int
        doff: int
        span_start: int
        span_end: int

    all_locs: list[_ParamLoc] = []
    word_owners: dict[int, set[int]] = {}
    # Also store tree structure for exact selector lookup
    list_children_map: dict[int, list[tuple[int, int]]] = {}  # list_off -> [(child_hash, child_off)]
    list_objects_map: dict[int, list[tuple[int, int, int]]] = {}  # list_off -> [(idx, obj_hash, obj_off)]
    obj_params_map: dict[int, list[_ParamLoc]] = {}

    def _param_data_span(ptype: int, doff: int) -> tuple[int, int]:
        if ptype in _AAMP_FIXED_SIZES:
            return doff, doff + _AAMP_FIXED_SIZES[ptype]
        if ptype in (AAMP_TYPE_CURVE1, AAMP_TYPE_CURVE2, AAMP_TYPE_CURVE3, AAMP_TYPE_CURVE4):
            nc = ptype - AAMP_TYPE_CURVE1 + 1
            return doff, doff + nc * 128
        if ptype in (AAMP_TYPE_BUF_INT, AAMP_TYPE_BUF_F32, AAMP_TYPE_BUF_U32):
            cnt = struct.unpack_from("<I", raw, doff - 4)[0]
            return doff - 4, doff + cnt * 4
        if ptype == AAMP_TYPE_BUF_BIN:
            cnt = struct.unpack_from("<I", raw, doff - 4)[0]
            return doff - 4, doff + align_up(cnt, 4)
        if ptype in AAMP_STRING_TYPES:
            end = raw.index(0, doff)
            return doff, align_up(end + 1, 4)
        raise ValueError(f"Unsupported AAMP type {ptype}")

    def _walk_list(loff: int, l_idx_path: tuple[int, ...], l_hash_path: tuple[int, ...]) -> None:
        _nh, lrel, lc, orel, oc = struct.unpack_from("<IHHHH", raw, loff)
        ch_lists: list[tuple[int, int]] = []
        for i in range(lc):
            coff = loff + lrel * 4 + i * 12
            cnh = struct.unpack_from("<I", raw, coff)[0]
            ch_lists.append((cnh, coff))
            _walk_list(coff, l_idx_path + (i,), l_hash_path + (cnh,))
        list_children_map[loff] = ch_lists

        ch_objs: list[tuple[int, int, int]] = []
        for oi in range(oc):
            ooff = loff + orel * 4 + oi * 8
            onh, prel, pc = struct.unpack_from("<IHH", raw, ooff)
            ch_objs.append((oi, onh, ooff))
            plocs: list[_ParamLoc] = []
            for pi in range(pc):
                poff = ooff + prel * 4 + pi * 8
                pnh, rt = struct.unpack_from("<II", raw, poff)
                pt = (rt >> 24) & 0xFF
                doff = poff + (rt & 0xFFFFFF) * 4
                s0, s1 = _param_data_span(pt, doff)
                loc = _ParamLoc(
                    list_idx_path=l_idx_path,
                    list_hash_path=l_hash_path,
                    obj_idx=oi,
                    obj_hash=onh,
                    param_idx=pi,
                    param_hash=pnh,
                    param_off=poff,
                    ptype=pt,
                    doff=doff,
                    span_start=s0,
                    span_end=s1,
                )
                plocs.append(loc)
                all_locs.append(loc)
                if pt not in AAMP_STRING_TYPES:
                    for w in range(s0, s1, 4):
                        word_owners.setdefault(w, set()).add(poff)
            obj_params_map[ooff] = plocs
        list_objects_map[loff] = ch_objs

    _walk_list(list_base, (), ())

    def _read_str_at(doff: int) -> str:
        end = raw.index(0, doff)
        return raw[doff:end].decode("utf-8")

    # Resolve every edit to its exact _ParamLoc
    resolved: list[tuple[AampInplaceEdit, _ParamLoc, bytes, bytes]] = []
    seen_poffs: set[int] = set()
    for ed in edits:
        if ed.expected_type not in _AAMP_FIXED_SIZES:
            raise ValueError(f"Unsupported in-place AAMP type {ed.expected_type}")
        cur_loff = list_base
        for step in ed.list_path:
            th = crc32_u32(step) if isinstance(step, str) else int(step)
            matches = [coff for cnh, coff in list_children_map[cur_loff] if cnh == th]
            if not matches:
                raise KeyError(f"AAMP list {step!r} (0x{th:08x}) not found under 0x{cur_loff:x}")
            cur_loff = matches[0]

        objs = list_objects_map[cur_loff]
        target_ooff: int | None = None
        if isinstance(ed.obj_selector, tuple):
            oidx, expected_name = ed.obj_selector
            if not (0 <= oidx < len(objs)):
                raise IndexError(f"AAMP obj index {oidx} out of range (len={len(objs)})")
            _, _, cand_ooff = objs[oidx]
            name_h = crc32_u32("name")
            name_locs = [pl for pl in obj_params_map[cand_ooff] if pl.param_hash == name_h]
            if not name_locs or name_locs[0].ptype not in AAMP_STRING_TYPES:
                raise KeyError(f"AAMP obj[{oidx}] missing string 'name' param")
            actual_name = _read_str_at(name_locs[0].doff)
            if actual_name != expected_name:
                raise ValueError(f"AAMP obj[{oidx}].name = {actual_name!r} != expected {expected_name!r}")
            target_ooff = cand_ooff
        else:
            oh = crc32_u32(ed.obj_selector) if isinstance(ed.obj_selector, str) else int(ed.obj_selector)
            matches_o = [ooff for _, onh, ooff in objs if onh == oh]
            if not matches_o:
                raise KeyError(f"AAMP object {ed.obj_selector!r} (0x{oh:08x}) not found")
            target_ooff = matches_o[0]

        ph = crc32_u32(ed.param_name) if isinstance(ed.param_name, str) else int(ed.param_name)
        matches_p = [pl for pl in obj_params_map[target_ooff] if pl.param_hash == ph]
        if not matches_p:
            raise KeyError(f"AAMP param {ed.param_name!r} (0x{ph:08x}) not found in {ed.obj_selector!r}")
        loc = matches_p[0]
        if loc.ptype != ed.expected_type:
            raise TypeError(f"AAMP param {ed.param_name!r}: expected type {ed.expected_type}, got {loc.ptype}")
        if loc.param_off in seen_poffs:
            raise ValueError(f"Duplicate AAMP in-place edit on param_off 0x{loc.param_off:x}")
        seen_poffs.add(loc.param_off)

        sz = _AAMP_FIXED_SIZES[ed.expected_type]
        orig_bytes = raw[loc.doff : loc.doff + sz]
        new_bytes = _encode_aamp_fixed_scalar(ed.expected_type, ed.new_value)
        assert len(new_bytes) == sz
        resolved.append((ed, loc, orig_bytes, new_bytes))

    out = bytearray(raw)
    edit_log: list[dict[str, Any]] = []
    active: list[tuple[AampInplaceEdit, _ParamLoc, bytes, bytes]] = []
    for item in resolved:
        ed, loc, orig_b, new_b = item
        if orig_b == new_b:
            edit_log.append(
                {
                    "param": str(ed.param_name),
                    "obj": str(ed.obj_selector),
                    "mode": "noop",
                    "param_off": f"0x{loc.param_off:x}",
                    "doff": f"0x{loc.doff:x}",
                    "bytes_changed": 0,
                }
            )
        else:
            active.append(item)

    # Pass 1: Exclusive in-place data-pool overwrites
    by_span: dict[tuple[int, int], list[tuple[AampInplaceEdit, _ParamLoc, bytes, bytes]]] = {}
    for item in active:
        _, loc, _, new_b = item
        by_span.setdefault((loc.doff, len(new_b)), []).append(item)

    pass2_queue: list[tuple[AampInplaceEdit, _ParamLoc, bytes, bytes]] = []
    for (doff, sz), group in by_span.items():
        covering_poffs: set[int] = set()
        for w in range(doff, doff + sz, 4):
            covering_poffs.update(word_owners.get(w, set()))
        group_poffs = {loc.param_off for _, loc, _, _ in group}
        unique_new_vals = {new_b for _, _, _, new_b in group}

        if covering_poffs == group_poffs and len(unique_new_vals) == 1:
            target_b = next(iter(unique_new_vals))
            out[doff : doff + sz] = target_b
            for ed, loc, orig_b, new_b in group:
                edit_log.append(
                    {
                        "param": str(ed.param_name),
                        "obj": str(ed.obj_selector),
                        "mode": "exclusive_data_overwrite",
                        "param_off": f"0x{loc.param_off:x}",
                        "doff": f"0x{doff:x}",
                        "old_hex": orig_b.hex(),
                        "new_hex": new_b.hex(),
                        "bytes_changed": sum(a != b for a, b in zip(orig_b, new_b)),
                    }
                )
        else:
            pass2_queue.extend(group)

    # Pass 2: Shared-slot refcount-safe pool repointing (modifies ONLY param's 24-bit rel_words!)
    for ed, loc, orig_b, new_b in pass2_queue:
        sz = len(new_b)
        chosen_cand: int | None = None
        for cand in range(data_base, str_base - sz + 1, 4):
            if bytes(out[cand : cand + sz]) != new_b:
                continue
            delta = cand - loc.param_off
            if delta >= 0 and (delta & 3) == 0 and (delta >> 2) <= 0xFFFFFF:
                chosen_cand = cand
                break
        if chosen_cand is None:
            raise RuntimeError(
                f"AAMP shared slot refcount guard FAILED for {ed.obj_selector!r}.{ed.param_name!r}: "
                f"doff=0x{loc.doff:x} is shared with untouched params and target value {new_b.hex()} "
                f"does not exist in data_pool [0x{data_base:x}..0x{str_base:x})"
            )
        old_rt = struct.unpack_from("<I", out, loc.param_off + 4)[0]
        new_rt = ((loc.ptype & 0xFF) << 24) | ((chosen_cand - loc.param_off) >> 2)
        struct.pack_into("<I", out, loc.param_off + 4, new_rt)
        edit_log.append(
            {
                "param": str(ed.param_name),
                "obj": str(ed.obj_selector),
                "mode": "pool_repoint",
                "param_off": f"0x{loc.param_off:x}",
                "old_doff": f"0x{loc.doff:x}",
                "new_doff": f"0x{chosen_cand:x}",
                "old_rt": f"0x{old_rt:08x}",
                "new_rt": f"0x{new_rt:08x}",
                "bytes_changed": sum(
                    a != b for a, b in zip(struct.pack("<I", old_rt), struct.pack("<I", new_rt))
                ),
            }
        )

    out_bytes = bytes(out)
    assert len(out_bytes) == len(raw), f"AAMP in-place size changed: {len(out_bytes)} != {len(raw)}"
    if not active:
        assert out_bytes == raw, "AAMP zero-edit in-place patch produced non-zero diff!"
        return out_bytes, edit_log

    # Mandatory full-tree round-trip verification:
    # 1. Every edited param equals target
    # 2. EVERY untouched param in the ENTIRE AAMP file is 100% bit-identical to vanilla!
    orig_aamp = parse_aamp_v2(raw)
    new_aamp = parse_aamp_v2(out_bytes)
    assert (
        orig_aamp.version,
        orig_aamp.flags,
        orig_aamp.pio_version,
        orig_aamp.fmt_bytes,
        orig_aamp.unk,
    ) == (
        new_aamp.version,
        new_aamp.flags,
        new_aamp.pio_version,
        new_aamp.fmt_bytes,
        new_aamp.unk,
    ), "AAMP header mutated!"

    edited_by_coord: dict[tuple[tuple[int, ...], int, int], AampInplaceEdit] = {
        (loc.list_idx_path, loc.obj_idx, loc.param_idx): ed for ed, loc, _, _ in resolved
    }

    def _verify_list(l1: AampList, l2: AampList, lpath: tuple[int, ...]) -> None:
        assert l1.name_hash == l2.name_hash and len(l1.lists) == len(l2.lists) and len(l1.objects) == len(l2.objects)
        for ci, (c1, c2) in enumerate(zip(l1.lists, l2.lists)):
            _verify_list(c1, c2, lpath + (ci,))
        for oi, (o1, o2) in enumerate(zip(l1.objects, l2.objects)):
            assert o1.name_hash == o2.name_hash and len(o1.params) == len(o2.params)
            for pi, (p1, p2) in enumerate(zip(o1.params, o2.params)):
                assert p1.name_hash == p2.name_hash and p1.ptype == p2.ptype
                coord = (lpath, oi, pi)
                if coord in edited_by_coord:
                    ed = edited_by_coord[coord]
                    assert _aamp_param_val_equal(p2.ptype, p2.value, ed.new_value), (
                        f"AAMP verify failed on {ed.obj_selector!r}.{ed.param_name!r}: "
                        f"got {p2.value!r} != {ed.new_value!r}"
                    )
                else:
                    assert _aamp_param_val_equal(p1.ptype, p2.value, p1.value), (
                        f"AAMP COLLATERAL MUTATION DETECTED at list={lpath} obj={oi} param={pi} "
                        f"(hash=0x{p1.name_hash:08x}): {p1.value!r} -> {p2.value!r}!"
                    )

    _verify_list(orig_aamp.root, new_aamp.root, ())
    return out_bytes, edit_log


# =============================================================================
# RESTBL v1 (ResourceSizeTable.Product.*.rsizetable.zs)
# =============================================================================

RESTBL_MAGIC = b"RESTBL"
RESTBL_HEADER_SIZE = 22


def normalize_restbl_key(path: str) -> str:
    s = path.replace("\\", "/").strip()
    for prefix in ("rom:/", "content:/", "romfs:/"):
        if s.startswith(prefix):
            s = s[len(prefix) :]
    while s.startswith("/"):
        s = s[1:]
    if s.endswith(".zs") or s.endswith(".mc"):
        s = s[:-3]
    return s


class RestblTable:
    """TotK RESTBL v1 table with conservative +16 KiB headroom updater and strict sorting check."""

    def __init__(
        self,
        version: int = 1,
        string_block_size: int = 160,
        crc_map: dict[int, int] | None = None,
        col_map: dict[str, int] | None = None,
    ):
        self.version = version
        self.string_block_size = string_block_size
        self.crc_map: dict[int, int] = dict(crc_map or {})
        self.col_map: dict[str, int] = dict(col_map or {})

    @classmethod
    def from_bytes(cls, raw: bytes) -> "RestblTable":
        data = zstd.ZstdDecompressor().decompress(raw) if raw[:4] == ZSTD_MAGIC else raw
        if len(data) < RESTBL_HEADER_SIZE or data[:6] != RESTBL_MAGIC:
            raise ValueError(f"Invalid RESTBL magic: {data[:6]!r}")
        _magic, ver, str_blk_sz, crc_cnt, col_cnt = struct.unpack_from("<6sIIII", data, 0)
        if ver != 1:
            raise ValueError(f"Unsupported RESTBL version {ver}")
        expected = RESTBL_HEADER_SIZE + crc_cnt * 8 + col_cnt * (str_blk_sz + 4)
        if len(data) != expected:
            raise ValueError(f"RESTBL size mismatch: {len(data)} != {expected}")

        crc_map: dict[int, int] = {}
        prev_h = -1
        for i in range(crc_cnt):
            h, sz = struct.unpack_from("<II", data, RESTBL_HEADER_SIZE + i * 8)
            if h <= prev_h:
                raise ValueError(f"RESTBL CRC table unsorted at {i}: 0x{h:08x} <= 0x{prev_h:08x}")
            prev_h = h
            crc_map[h] = sz

        col_map: dict[str, int] = {}
        col_off = RESTBL_HEADER_SIZE + crc_cnt * 8
        stride = str_blk_sz + 4
        for i in range(col_cnt):
            off = col_off + i * stride
            name = data[off : off + str_blk_sz].split(b"\x00", 1)[0].decode("utf-8")
            sz = struct.unpack_from("<I", data, off + str_blk_sz)[0]
            col_map[name] = sz

        return cls(version=ver, string_block_size=str_blk_sz, crc_map=crc_map, col_map=col_map)

    @classmethod
    def from_file(cls, path: Path) -> "RestblTable":
        return cls.from_bytes(path.read_bytes())

    def to_bytes(self) -> bytes:
        crc_items = sorted(self.crc_map.items(), key=lambda kv: kv[0])
        col_items = sorted(self.col_map.items(), key=lambda kv: kv[0].encode("utf-8"))
        str_sz = self.string_block_size
        stride = str_sz + 4
        total_len = RESTBL_HEADER_SIZE + len(crc_items) * 8 + len(col_items) * stride
        out = bytearray(total_len)
        struct.pack_into("<6sIIII", out, 0, RESTBL_MAGIC, self.version, str_sz, len(crc_items), len(col_items))
        pos = RESTBL_HEADER_SIZE
        for h, sz in crc_items:
            struct.pack_into("<II", out, pos, h & 0xFFFFFFFF, sz & 0xFFFFFFFF)
            pos += 8
        for name, sz in col_items:
            nb = name.encode("utf-8")
            if len(nb) >= str_sz:
                raise ValueError(f"RESTBL collision name too long: {name!r}")
            out[pos : pos + len(nb)] = nb
            struct.pack_into("<I", out, pos + str_sz, sz & 0xFFFFFFFF)
            pos += stride
        assert pos == total_len
        return bytes(out)

    def get(self, path: str) -> int | None:
        key = normalize_restbl_key(path)
        if key in self.col_map:
            return self.col_map[key]
        return self.crc_map.get(crc32_u32(key))

    def set_exact(self, path: str, size: int, insert_if_missing: bool = True) -> tuple[str, int | None, int]:
        key = normalize_restbl_key(path)
        new_sz = int(size)
        if new_sz <= 0 or new_sz > 0xFFFFFFFF:
            raise ValueError(f"Invalid RESTBL size {new_sz} for {key}")
        if key in self.col_map:
            old = self.col_map[key]
            self.col_map[key] = new_sz
            return "collision", old, new_sz
        h = crc32_u32(key)
        if h in self.crc_map:
            old = self.crc_map[h]
            self.crc_map[h] = new_sz
            return "crc", old, new_sz
        if insert_if_missing:
            if any(crc32_u32(ck) == h for ck in self.col_map):
                self.col_map[key] = new_sz
                return "collision_new", None, new_sz
            self.crc_map[h] = new_sz
            return "crc_new", None, new_sz
        return "missing", None, new_sz

    def ensure_headroom(
        self,
        path: str,
        new_uncomp_size: int,
        orig_uncomp_size: int | None = None,
        min_headroom: int = 16384,
        insert_if_missing: bool = True,
    ) -> dict[str, Any]:
        """Guarantee Switch-safe RESTBL allocation:
          - Never shrinks below vanilla `old_restbl`
          - Preserves vanilla runtime object overhead (`old_restbl - orig_uncomp_size`)
          - Adds at least `min_headroom` (+16 KiB default) over `new_uncomp_size`
          - 32-byte aligned
        """
        key = normalize_restbl_key(path)
        old_r = self.get(key)
        if old_r is None:
            if not insert_if_missing:
                return {"key": key, "kind": "missing", "old": None, "new": None}
            target = align_up(new_uncomp_size + min_headroom, 32)
        else:
            orig_oh = max(0, old_r - orig_uncomp_size) if orig_uncomp_size is not None else 0
            grow = max(0, new_uncomp_size - orig_uncomp_size) if orig_uncomp_size is not None else 0
            cand_overhead = new_uncomp_size + max(orig_oh, min_headroom)
            cand_grow = old_r + grow + min_headroom
            target = align_up(max(old_r, cand_overhead, cand_grow), 32)
        kind, prev, final = self.set_exact(key, target, insert_if_missing=insert_if_missing)
        return {
            "key": key,
            "crc32": f"0x{crc32_u32(key):08x}",
            "kind": kind,
            "orig_uncomp_size": orig_uncomp_size,
            "new_uncomp_size": new_uncomp_size,
            "old_restbl": prev,
            "new_restbl": final,
            "headroom_bytes": final - new_uncomp_size,
        }


# =============================================================================
# Read-Only Streaming Switch NSP / NCA3 / RomFS / BKTR (Base v1.0.0 + Update v1.4.3)
# =============================================================================

def load_keyset(path: Path) -> dict[str, bytes]:
    keys: dict[str, bytes] = {}
    if not path.is_file():
        return keys
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = [x.strip() for x in line.split("=", 1)]
        try:
            keys[k.lower()] = bytes.fromhex(v)
        except ValueError:
            pass
    return keys


def _aes_xts_decrypt(key: bytes, data: bytes, start_sector: int = 0, sector_size: int = 0x200) -> bytes:
    k1, k2 = key[:16], key[16:32]
    ecb_data = AES.new(k1, AES.MODE_ECB)
    ecb_tweak = AES.new(k2, AES.MODE_ECB)
    out = bytearray(len(data))
    for i in range(0, len(data), sector_size):
        sec = start_sector + (i // sector_size)
        tweak = bytearray(ecb_tweak.encrypt(sec.to_bytes(16, "big")))
        chunk = data[i : i + sector_size]
        for j in range(0, len(chunk), 16):
            blk = bytes(a ^ b for a, b in zip(chunk[j : j + 16], tweak))
            dec = ecb_data.decrypt(blk)
            out[i + j : i + j + 16] = bytes(a ^ b for a, b in zip(dec, tweak))
            carry = 0
            for k in range(16):
                nc = (tweak[k] >> 7) & 1
                tweak[k] = ((tweak[k] << 1) | carry) & 0xFF
                carry = nc
            if carry:
                tweak[0] ^= 0x87
    return bytes(out)


class _PFS0:
    def __init__(self, f: BinaryIO, base_off: int = 0):
        f.seek(base_off)
        magic, nfiles, strtab_sz, _ = struct.unpack("<4sIII", f.read(16))
        if magic != b"PFS0":
            raise ValueError(f"Expected PFS0, got {magic!r}")
        raw_ents = f.read(24 * nfiles)
        strtab = f.read(strtab_sz)
        data_base = base_off + 16 + 24 * nfiles + strtab_sz
        self.files: dict[str, tuple[int, int]] = {}
        for i in range(nfiles):
            off, sz, noff, _ = struct.unpack_from("<QQII", raw_ents, i * 24)
            end = strtab.index(b"\x00", noff)
            self.files[strtab[noff:end].decode("utf-8")] = (data_base + off, sz)


class _StreamingNCA:
    def __init__(
        self,
        f: BinaryIO,
        nca_off: int,
        nca_size: int,
        prod_keys: dict[str, bytes],
        ticket_bytes: bytes | None,
        title_keys: dict[str, bytes],
    ):
        self.f = f
        self.nca_off = nca_off
        f.seek(nca_off)
        self.hdr = _aes_xts_decrypt(prod_keys["header_key"], f.read(0xC00))
        if self.hdr[0x200:0x204] != b"NCA3":
            raise ValueError(f"Unsupported NCA magic {self.hdr[0x200:0x204]!r}")
        self.content_type = self.hdr[0x205]
        self.kidx = max(0, max(self.hdr[0x206], self.hdr[0x220]) - 1)
        self.kaek_idx = self.hdr[0x207]
        self.rights_id = self.hdr[0x230:0x240]

        if self.rights_id == b"\x00" * 16:
            kaek_prefix = {0: "application", 1: "ocean", 2: "system"}[self.kaek_idx]
            kaek = prod_keys[f"key_area_key_{kaek_prefix}_{self.kidx:02x}"]
            key_area = AES.new(kaek, AES.MODE_ECB).decrypt(self.hdr[0x300:0x340])
            self.ctr_key = key_area[0x20:0x30]
        else:
            enc_tk = None
            if ticket_bytes is not None:
                sig_type = struct.unpack_from("<I", ticket_bytes, 0)[0]
                sig_sz = {0x10000: 0x23C, 0x10001: 0x13C, 0x10003: 0x23C, 0x10004: 0x13C}.get(sig_type, 0x140)
                enc_tk = ticket_bytes[4 + sig_sz + 0x40 : 4 + sig_sz + 0x50]
            elif self.rights_id.hex() in title_keys:
                enc_tk = title_keys[self.rights_id.hex()]
            if enc_tk is None:
                raise KeyError(f"Missing title key for rights_id {self.rights_id.hex()}")
            tkek = prod_keys[f"titlekek_{self.kidx:02x}"]
            self.ctr_key = AES.new(tkek, AES.MODE_ECB).decrypt(enc_tk)

        self.sections: list[dict[str, Any]] = []
        for s in range(4):
            start_blk, end_blk, _, _ = struct.unpack_from("<IIII", self.hdr, 0x240 + s * 16)
            if start_blk == 0 and end_blk == 0:
                continue
            fs_hdr = self.hdr[0x400 + s * 0x200 : 0x400 + (s + 1) * 0x200]
            info: dict[str, Any] = {
                "index": s,
                "offset": start_blk * 0x200,
                "size": (end_blk - start_blk) * 0x200,
                "fs_type": fs_hdr[2],
                "hash_type": fs_hdr[3],
                "enc_type": fs_hdr[4],
                "ctr_upper": fs_hdr[0x140:0x148],
                "fs_hdr": fs_hdr,
            }
            if info["hash_type"] == 3:
                info["romfs_rel_off"] = struct.unpack_from("<Q", fs_hdr, 0x18 + 5 * 24)[0]
                info["romfs_size"] = struct.unpack_from("<Q", fs_hdr, 0x18 + 5 * 24 + 8)[0]
            self.sections.append(info)

    def read_section_ctr(self, sec: dict[str, Any], sec_rel_off: int, length: int, ctr_gen: int | None = None) -> bytes:
        nca_rel_off = sec["offset"] + sec_rel_off
        if sec["enc_type"] == 1:
            self.f.seek(self.nca_off + nca_rel_off)
            return self.f.read(length)
        aligned = nca_rel_off & ~0xF
        skip = nca_rel_off - aligned
        read_len = ((skip + length + 15) // 16) * 16
        self.f.seek(self.nca_off + aligned)
        enc = self.f.read(read_len)
        sec_ctr_top = int.from_bytes(sec["ctr_upper"][4:8][::-1], "big")
        gen_val = (
            ctr_gen
            if (ctr_gen is not None and ctr_gen != 0)
            else int.from_bytes(sec["ctr_upper"][0:4][::-1], "big")
        )
        iv_hi = (sec_ctr_top << 32) | (gen_val & 0xFFFFFFFF)
        ctr = CryptoCounter.new(128, initial_value=(iv_hi << 64) | (aligned >> 4))
        return AES.new(self.ctr_key, AES.MODE_CTR, counter=ctr).decrypt(enc)[skip : skip + length]


class _RomFSView:
    def __init__(self, read_fn, romfs_base: int):
        self._read = read_fn
        self.base = romfs_base
        hdr = self._read(self.base, 0x50)
        (
            self.hdr_sz,
            _dh_o,
            _dh_s,
            self.dmeta_off,
            self.dmeta_sz,
            _fh_o,
            _fh_s,
            self.fmeta_off,
            self.fmeta_sz,
            self.data_off,
        ) = struct.unpack("<10Q", hdr)
        if self.hdr_sz != 0x50:
            raise ValueError(f"Bad RomFS header size 0x{self.hdr_sz:x}")
        self.dir_meta = self._read(self.base + self.dmeta_off, self.dmeta_sz)
        self.file_meta = self._read(self.base + self.fmeta_off, self.fmeta_sz)

    def iter_files(self) -> Iterator[tuple[str, int, int]]:
        SENTINEL = 0xFFFFFFFF

        def _walk(doff: int, parent: str) -> Iterator[tuple[str, int, int]]:
            cur = doff
            while cur != SENTINEL:
                _, sib, cdir, cfile, _, nlen = struct.unpack_from("<6I", self.dir_meta, cur)
                name = self.dir_meta[cur + 0x18 : cur + 0x18 + nlen].decode("utf-8", "replace")
                cp = f"{parent}/{name}" if parent and name else (name or parent)
                fc = cfile
                while fc != SENTINEL:
                    _, fsib, foff, fsz, _, fnlen = struct.unpack_from("<IIQQII", self.file_meta, fc)
                    fn = self.file_meta[fc + 0x20 : fc + 0x20 + fnlen].decode("utf-8", "replace")
                    yield (f"{cp}/{fn}" if cp else fn, foff, fsz)
                    fc = fsib
                if cdir != SENTINEL:
                    yield from _walk(cdir, cp)
                cur = sib

        yield from _walk(0, "")

    def read_files(self, wanted: set[str]) -> dict[str, bytes]:
        out: dict[str, bytes] = {}
        for path, foff, fsz in self.iter_files():
            if path in wanted:
                out[path] = self._read(self.base + self.data_off + foff, fsz)
                if len(out) == len(wanted):
                    break
        return out


def _parse_bktr_entries(data: bytes, entry_size: int, fmt: str) -> tuple[list[tuple[Any, ...]], int]:
    _, bucket_count, total_end = struct.unpack_from("<IIQ", data, 0)
    out: list[tuple[Any, ...]] = []
    for b in range(bucket_count):
        off = (b + 1) * 0x4000
        _, cnt, _ = struct.unpack_from("<IIQ", data, off)
        for i in range(cnt):
            out.append(struct.unpack_from(fmt, data, off + 0x10 + i * entry_size))
    return out, total_end


def read_romfs_files_from_nsps(
    wanted_paths: set[str],
    *,
    version: str = "1.0.0",
    base_nsp: Path = DEFAULT_BASE_NSP,
    update_nsp: Path = DEFAULT_UPDATE_NSP,
    keys_dir: Path = DEFAULT_KEYS_DIR,
) -> dict[str, bytes]:
    """Read-only streaming extraction of `wanted_paths` from Base v1.0.0 NSP (or Update v1.4.3 BKTR overlay)."""
    prod = load_keyset(keys_dir / "prod.keys")
    tkeys = load_keyset(keys_dir / "title.keys")

    def _open_prog(f: BinaryIO) -> _StreamingNCA:
        pfs = _PFS0(f)
        tik = None
        for nm, (o, s) in pfs.files.items():
            if nm.endswith(".tik"):
                f.seek(o)
                tik = f.read(s)
        for nm, (o, s) in pfs.files.items():
            if nm.endswith(".nca") and not nm.endswith(".cnmt.nca"):
                nca = _StreamingNCA(f, o, s, prod, tik, tkeys)
                if nca.content_type == 0:
                    return nca
        raise RuntimeError("Program NCA not found in NSP")

    if version == "1.0.0":
        with base_nsp.open("rb") as fb:
            b_nca = _open_prog(fb)
            b_sec = next(s for s in b_nca.sections if s["fs_type"] == 0)
            view = _RomFSView(lambda off, ln: b_nca.read_section_ctr(b_sec, off, ln), b_sec["romfs_rel_off"])
            return view.read_files(wanted_paths)

    if version == "1.4.3":
        with base_nsp.open("rb") as fb, update_nsp.open("rb") as fu:
            b_nca = _open_prog(fb)
            u_nca = _open_prog(fu)
            b_sec = next(s for s in b_nca.sections if s["fs_type"] == 0)
            u_sec = next(s for s in u_nca.sections if s["fs_type"] == 0)
            fs_hdr = u_sec["fs_hdr"]
            rel_off, rel_sz, rel_mag = struct.unpack_from("<QQ4s", fs_hdr, 0x100)
            sub_off, sub_sz, sub_mag = struct.unpack_from("<QQ4s", fs_hdr, 0x120)
            if rel_mag != b"BKTR" or sub_mag != b"BKTR":
                raise ValueError(f"Expected BKTR patch section in update NCA, got {rel_mag!r}/{sub_mag!r}")
            rel_entries, rel_end = _parse_bktr_entries(u_nca.read_section_ctr(u_sec, rel_off, rel_sz, 0), 20, "<QQI")
            sub_entries, sub_end = _parse_bktr_entries(u_nca.read_section_ctr(u_sec, sub_off, sub_sz, 0), 16, "<QII")
            rel_voffs = [e[0] for e in rel_entries]
            sub_poffs = [e[0] for e in sub_entries]

            def _read_patch_phys(poff: int, length: int) -> bytes:
                out = bytearray()
                cur, rem = poff, length
                while rem > 0:
                    idx = bisect.bisect_right(sub_poffs, cur) - 1
                    _, _, s_ctr = sub_entries[idx]
                    nxt = sub_entries[idx + 1][0] if idx + 1 < len(sub_entries) else sub_end
                    take = min(rem, nxt - cur)
                    out.extend(u_nca.read_section_ctr(u_sec, cur, take, s_ctr))
                    cur += take
                    rem -= take
                return bytes(out)

            def _read_virtual(voff: int, length: int) -> bytes:
                out = bytearray()
                cur, rem = voff, length
                while rem > 0:
                    idx = bisect.bisect_right(rel_voffs, cur) - 1
                    ev, ep, is_patch = rel_entries[idx]
                    nxt = rel_entries[idx + 1][0] if idx + 1 < len(rel_entries) else rel_end
                    take = min(rem, nxt - cur)
                    delta = cur - ev
                    if is_patch == 0:
                        out.extend(b_nca.read_section_ctr(b_sec, ep + delta, take))
                    else:
                        out.extend(_read_patch_phys(ep + delta, take))
                    cur += take
                    rem -= take
                return bytes(out)

            view = _RomFSView(_read_virtual, u_sec["romfs_rel_off"])
            return view.read_files(wanted_paths)

    raise ValueError(f"Unsupported game version {version!r} (supported: '1.0.0', '1.4.3')")
