#!/usr/bin/env python3
"""
NSO0 loader, ELF/MOD0 dynamic parser, vectorized ARM64 XREF finder, and
annotated Capstone disassembler for Nintendo Switch TotK reverse engineering.

Strictly read-only on input NSO binaries.
"""
from __future__ import annotations

import bisect
import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import capstone
import lz4.block
import numpy as np

import os

V100_MAIN = Path(os.environ.get("TOTK_V100_MAIN", "dump/v100/exefs/main"))
V143_MAIN = Path(os.environ.get("TOTK_V143_MAIN", "dump/v143/exefs/main"))
V100_SDK = Path(os.environ.get("TOTK_V100_SDK", "dump/v100/exefs/sdk"))
V143_SDK = Path(os.environ.get("TOTK_V143_SDK", "dump/v143/exefs/sdk"))


@dataclass
class SegmentInfo:
    name: str
    file_off: int
    mem_off: int
    decomp_size: int
    comp_size: int
    compressed: bool
    sha256: bytes


@dataclass
class NsoBinary:
    path: Path
    label: str
    header_raw: bytes
    flags: int
    build_id_full: str
    build_id_short: str  # 20-byte (40 hex chars, uppercase) Atmosphere IPS name
    text: SegmentInfo
    rodata: SegmentInfo
    data: SegmentInfo
    bss_size: int
    image: bytearray  # Flat virtual image [0 .. data.mem_off + data.decomp_size]
    text_u32: np.ndarray = field(repr=False, default=None)
    # Resolved ELF metadata
    symbols_by_name: Dict[str, int] = field(default_factory=dict)
    symbols_by_idx: Dict[int, Tuple[str, int]] = field(default_factory=dict)
    plt_by_va: Dict[int, str] = field(default_factory=dict)
    plt_by_name: Dict[str, int] = field(default_factory=dict)
    got_relocs: Dict[int, int] = field(default_factory=dict)  # got_va -> resolved target_va (for R_AARCH64_RELATIVE)
    got_sym_relocs: Dict[int, str] = field(default_factory=dict)  # got_va -> symbol name
    nvn_procs_by_bss: Dict[int, str] = field(default_factory=dict)  # bss_va -> "nvn..."
    nvn_procs_by_name: Dict[str, int] = field(default_factory=dict)  # "nvn..." -> bss_va
    nvn_procs_by_got: Dict[int, str] = field(default_factory=dict)  # got_va -> "nvn..."
    fde_starts: List[int] = field(default_factory=list)
    fde_ends: List[int] = field(default_factory=list)
    _cs: capstone.Cs = field(repr=False, default=None)

    def __post_init__(self):
        self._cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        self._cs.detail = True
        self.text_u32 = np.frombuffer(
            self.image, dtype="<u4", count=self.text.decomp_size // 4, offset=self.text.mem_off
        )

    def read(self, va: int, size: int) -> bytes:
        if va < 0 or va + size > len(self.image):
            raise ValueError(f"VA 0x{va:x}..0x{va+size:x} out of image range 0x{len(self.image):x}")
        return bytes(self.image[va : va + size])

    def u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.image, va)[0]

    def s32(self, va: int) -> int:
        return struct.unpack_from("<i", self.image, va)[0]

    def u64(self, va: int) -> int:
        return struct.unpack_from("<Q", self.image, va)[0]

    def f32(self, va: int) -> float:
        return struct.unpack_from("<f", self.image, va)[0]

    def f64(self, va: int) -> float:
        return struct.unpack_from("<d", self.image, va)[0]

    def read_cstr(self, va: int, max_len: int = 256) -> Optional[str]:
        if not (self.rodata.mem_off <= va < self.rodata.mem_off + self.rodata.decomp_size or
                self.data.mem_off <= va < self.data.mem_off + self.data.decomp_size):
            return None
        end = self.image.find(b"\x00", va, min(va + max_len, len(self.image)))
        if end < 0 or end == va:
            return None
        raw = bytes(self.image[va:end])
        if all(0x20 <= b < 0x7F or b in (9, 10, 13) for b in raw):
            return raw.decode("ascii")
        return None

    def find_string(self, s: str, exact: bool = True) -> List[int]:
        """Find all virtual addresses of ASCII string in .rodata (and .data)."""
        needle = s.encode("ascii") + (b"\x00" if exact else b"")
        hits = []
        for seg in (self.rodata, self.data):
            start = seg.mem_off
            end = seg.mem_off + seg.decomp_size
            pos = start
            while True:
                idx = self.image.find(needle, pos, end)
                if idx < 0:
                    break
                if not exact or idx == start or self.image[idx - 1] == 0:
                    hits.append(idx)
                pos = idx + 1
        return hits

    def find_bytes(self, pat: bytes, seg_name: str = "text") -> List[int]:
        seg = getattr(self, seg_name)
        start = seg.mem_off
        end = start + seg.decomp_size
        hits = []
        pos = start
        while True:
            idx = self.image.find(pat, pos, end)
            if idx < 0:
                break
            hits.append(idx)
            pos = idx + 1
        return hits

    def find_adrp_refs(self, target_va: int, window: int = 12) -> List[Tuple[int, int, str]]:
        """
        Vectorized scan for ADRP pointing to target_va's page, followed within
        `window` instructions by ADD / LDR / STR referencing page offset.
        Returns list of (adrp_va, use_va, kind).
        """
        insns = self.text_u32
        n = len(insns)
        # ADRP: (insn & 0x9F000000) == 0x90000000
        is_adrp = (insns & 0x9F000000) == 0x90000000
        adrp_idxs = np.nonzero(is_adrp)[0]
        if len(adrp_idxs) == 0:
            return []
        adrp_words = insns[adrp_idxs].astype(np.int64)
        immlo = (adrp_words >> 29) & 0x3
        immhi = (adrp_words >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        # sign extend 21-bit imm
        imm = np.where(imm & (1 << 20), imm - (1 << 21), imm)
        pcs = (adrp_idxs.astype(np.int64) * 4) + self.text.mem_off
        pages = (pcs & ~0xFFF) + (imm << 12)

        target_page = target_va & ~0xFFF
        target_off = target_va & 0xFFF
        matching = adrp_idxs[pages == target_page]

        results = []
        for idx in matching.tolist():
            adrp_word = int(insns[idx])
            rd = adrp_word & 0x1F
            adrp_va = self.text.mem_off + idx * 4
            for d in range(1, min(window + 1, n - idx)):
                w = int(insns[idx + d])
                use_va = adrp_va + d * 4
                # ADD Xd, Xn, #imm12 (shift=0): (w & 0xFFC00000) == 0x91000000
                if (w & 0xFFC00000) == 0x91000000:
                    rn = (w >> 5) & 0x1F
                    imm12 = (w >> 10) & 0xFFF
                    if rn == rd and imm12 == target_off:
                        results.append((adrp_va, use_va, "ADD"))
                        break
                # Unsigned offset LDR/STR (64-bit, 32-bit, 16-bit, 8-bit, SIMD/FP 8/16/32/64/128)
                # Pattern: bit 29..24 = 111x01 -> (w & 0x3B000000) == 0x39000000
                elif (w & 0x3B000000) == 0x39000000:
                    rn = (w >> 5) & 0x1F
                    if rn == rd:
                        size = (w >> 30) & 3
                        v = (w >> 26) & 1
                        opc = (w >> 22) & 3
                        scale = size
                        if v == 1 and size == 0 and (opc & 2):
                            scale = 4  # 128-bit Q reg
                        imm12 = (w >> 10) & 0xFFF
                        off = imm12 << scale
                        if off == target_off:
                            kind = "LDR/STR"
                            results.append((adrp_va, use_va, kind))
                            break
                # Stop if rd overwritten by another ADRP/MOV/LDR to rd without using it
                # (conservative: only stop on another ADRP to same rd)
                if (w & 0x9F000000) == 0x90000000 and (w & 0x1F) == rd:
                    break
        return results

    def find_bl_callers(self, target_va: int) -> List[int]:
        """Find all BL (and B) instructions targeting target_va."""
        insns = self.text_u32
        # BL: (w & 0xFC000000) == 0x94000000; B: == 0x14000000
        is_br = ((insns & 0x7C000000) == 0x14000000)
        idxs = np.nonzero(is_br)[0]
        words = insns[idxs].astype(np.int64)
        imm26 = words & 0x03FFFFFF
        imm26 = np.where(imm26 & (1 << 25), imm26 - (1 << 26), imm26)
        pcs = idxs.astype(np.int64) * 4 + self.text.mem_off
        targets = pcs + (imm26 << 2)
        hits = pcs[targets == target_va]
        return [int(x) for x in hits.tolist()]

    def find_got_for_target(self, target_va: int) -> List[int]:
        """Find GOT slots whose R_AARCH64_RELATIVE resolved value == target_va."""
        return [g for g, v in self.got_relocs.items() if v == target_va]

    def find_func_bounds(self, va: int) -> Tuple[int, int]:
        """Find enclosing function (start, end) using .eh_frame FDE table."""
        if not self.fde_starts:
            return (va, va + 0x100)
        i = bisect.bisect_right(self.fde_starts, va) - 1
        if 0 <= i < len(self.fde_starts) and self.fde_starts[i] <= va < self.fde_ends[i]:
            return (self.fde_starts[i], self.fde_ends[i])
        return (va, va + 0x100)

    def disasm(self, start_va: int, count_or_end: int, is_end: bool = False) -> str:
        """Annotated ARM64 disassembly."""
        if is_end:
            end_va = count_or_end
            size = max(0, end_va - start_va)
        else:
            size = count_or_end * 4
        code = self.read(start_va, size)
        lines = []
        adrp_pages: Dict[str, int] = {}
        for insn in self._cs.disasm(code, start_va):
            va = insn.address
            raw = insn.bytes.hex()
            mn = insn.mnemonic
            ops = insn.op_str
            note = []

            # Track ADRP
            if mn == "adrp":
                parts = ops.split(",")
                if len(parts) == 2:
                    reg = parts[0].strip()
                    page = int(parts[1].strip().lstrip("#"), 16)
                    adrp_pages[reg] = page
            elif mn == "add" and len(insn.operands) == 3:
                parts = [p.strip() for p in ops.split(",")]
                if parts[1] in adrp_pages and parts[2].startswith("#"):
                    try:
                        off = int(parts[2][1:], 0)
                        addr = adrp_pages[parts[1]] + off
                        s = self.read_cstr(addr)
                        if s:
                            note.append(f'addr=0x{addr:x} "{s}"')
                        else:
                            note.append(f"addr=0x{addr:x}")
                        if parts[0] != parts[1]:
                            adrp_pages.pop(parts[0], None)
                    except ValueError:
                        pass
            elif mn in ("ldr", "str", "ldrb", "ldrh", "ldrsw", "ldur"):
                # Check [xN, #off]
                if "[" in ops and "]" in ops:
                    inner = ops[ops.index("[") + 1 : ops.index("]")]
                    iparts = [p.strip() for p in inner.split(",")]
                    base = iparts[0]
                    if base in adrp_pages:
                        off = 0
                        if len(iparts) > 1 and iparts[1].startswith("#"):
                            try:
                                off = int(iparts[1][1:], 0)
                            except ValueError:
                                off = -1
                        if off >= 0:
                            addr = adrp_pages[base] + off
                            extra = f"0x{addr:x}"
                            if addr in self.nvn_procs_by_got:
                                extra += f" GOT->{self.nvn_procs_by_got[addr]}"
                            elif addr in self.nvn_procs_by_bss:
                                extra += f" BSS:{self.nvn_procs_by_bss[addr]}"
                            elif addr in self.got_sym_relocs:
                                extra += f" GOT:{self.got_sym_relocs[addr]}"
                            elif addr in self.got_relocs:
                                tgt = self.got_relocs[addr]
                                s = self.read_cstr(tgt)
                                extra += f" GOT->0x{tgt:x}"
                                if tgt in self.nvn_procs_by_bss:
                                    extra += f" ({self.nvn_procs_by_bss[tgt]})"
                                elif s:
                                    extra += f' "{s}"'
                            elif self.rodata.mem_off <= addr < self.rodata.mem_off + self.rodata.decomp_size:
                                if ops.startswith("s"):
                                    extra += f" f32={self.f32(addr):.6g}"
                                elif ops.startswith("d"):
                                    extra += f" f64={self.f64(addr):.6g}"
                                elif ops.startswith("w"):
                                    extra += f" u32=0x{self.u32(addr):x}"
                                elif ops.startswith("x"):
                                    extra += f" u64=0x{self.u64(addr):x}"
                            elif self.data.mem_off <= addr < self.data.mem_off + self.data.decomp_size:
                                if ops.startswith("s"):
                                    extra += f" data f32={self.f32(addr):.6g}"
                                elif ops.startswith("w"):
                                    extra += f" data u32=0x{self.u32(addr):x}"
                            note.append(extra)
                # Literal pool LDR s/d/w/x, #target
                elif "#" in ops and "[" not in ops:
                    try:
                        addr = int(ops.split("#")[1].strip(), 16)
                        if 0 <= addr <= len(self.image) - 8:
                            if ops.startswith("s"):
                                note.append(f"lit f32={self.f32(addr):.6g} (0x{self.u32(addr):08x})")
                            elif ops.startswith("d"):
                                note.append(f"lit f64={self.f64(addr):.6g}")
                            elif ops.startswith("w"):
                                note.append(f"lit u32=0x{self.u32(addr):08x}")
                            elif ops.startswith("x"):
                                note.append(f"lit u64=0x{self.u64(addr):016x}")
                    except ValueError:
                        pass
            elif mn in ("bl", "b"):
                try:
                    tgt = int(ops.lstrip("#"), 16)
                    if tgt in self.plt_by_va:
                        note.append(f"PLT:{self.plt_by_va[tgt]}")
                except ValueError:
                    pass

            comment = f"  ; {' | '.join(note)}" if note else ""
            lines.append(f"0x{va:08x}: {raw}  {mn:<8s} {ops}{comment}")
        return "\n".join(lines)

    def disasm_func(self, va: int, max_insns: int = 300) -> str:
        s, e = self.find_func_bounds(va)
        if e - s > max_insns * 4:
            e = s + max_insns * 4
        hdr = f"=== {self.label} func 0x{s:08x}..0x{e:08x} (size 0x{e-s:x}) ==="
        return hdr + "\n" + self.disasm(s, e, is_end=True)


def load_nso(path: Path, label: str = "", parse_elf: bool = True) -> NsoBinary:
    raw = path.read_bytes()
    if raw[:4] != b"NSO0":
        raise ValueError(f"{path} is not NSO0")
    flags = struct.unpack_from("<I", raw, 0x0C)[0]
    t_foff, t_moff, t_size = struct.unpack_from("<III", raw, 0x10)
    r_foff, r_moff, r_size = struct.unpack_from("<III", raw, 0x20)
    d_foff, d_moff, d_size = struct.unpack_from("<III", raw, 0x30)
    bss_size = struct.unpack_from("<I", raw, 0x3C)[0]
    build_id = raw[0x40:0x60]
    t_csize, r_csize, d_csize = struct.unpack_from("<III", raw, 0x60)
    t_hash = raw[0xA0:0xC0]
    r_hash = raw[0xC0:0xE0]
    d_hash = raw[0xE0:0x100]

    segs = [
        SegmentInfo("text", t_foff, t_moff, t_size, t_csize, bool(flags & 1), t_hash),
        SegmentInfo("rodata", r_foff, r_moff, r_size, r_csize, bool(flags & 2), r_hash),
        SegmentInfo("data", d_foff, d_moff, d_size, d_csize, bool(flags & 4), d_hash),
    ]

    total_size = d_moff + d_size
    image = bytearray(total_size)
    for i, seg in enumerate(segs):
        chunk = raw[seg.file_off : seg.file_off + seg.comp_size]
        if seg.compressed:
            dec = lz4.block.decompress(chunk, uncompressed_size=seg.decomp_size)
        else:
            dec = chunk
        if len(dec) != seg.decomp_size:
            raise ValueError(f"{seg.name} size mismatch: {len(dec)} != {seg.decomp_size}")
        if flags & (1 << (3 + i)):
            h = hashlib.sha256(dec).digest()
            if h != seg.sha256:
                raise ValueError(f"{seg.name} SHA-256 mismatch!")
        image[seg.mem_off : seg.mem_off + seg.decomp_size] = dec

    nso = NsoBinary(
        path=path,
        label=label or path.name,
        header_raw=raw[:0x100],
        flags=flags,
        build_id_full=build_id.hex().upper(),
        build_id_short=build_id[:20].hex().upper(),
        text=segs[0],
        rodata=segs[1],
        data=segs[2],
        bss_size=bss_size,
        image=image,
    )
    if parse_elf:
        _parse_mod0_and_elf(nso)
        _parse_nvn_procs(nso)
    return nso


def _parse_mod0_and_elf(nso: NsoBinary) -> None:
    mod0_off = struct.unpack_from("<I", nso.image, 4)[0]
    if nso.image[mod0_off : mod0_off + 4] != b"MOD0":
        return
    dyn_rel, bss_s_rel, bss_e_rel, eh_s_rel, eh_e_rel = struct.unpack_from("<iiiii", nso.image, mod0_off + 4)
    dyn_va = mod0_off + dyn_rel
    eh_s_va = mod0_off + eh_s_rel

    # Parse .dynamic
    dyn: Dict[int, int] = {}
    pos = dyn_va
    while pos + 16 <= len(nso.image):
        tag, val = struct.unpack_from("<QQ", nso.image, pos)
        if tag == 0:
            break
        if tag not in dyn:
            dyn[tag] = val
        pos += 16

    symtab = dyn.get(6, 0)
    strtab = dyn.get(5, 0)
    strsz = dyn.get(10, 0)
    rela = dyn.get(7, 0)
    relasz = dyn.get(8, 0)
    relr = dyn.get(0x24, 0)      # DT_RELR
    relrsz = dyn.get(0x23, 0)    # DT_RELRSZ
    jmprel = dyn.get(23, 0)
    pltrelsz = dyn.get(2, 0)
    gnu_hash = dyn.get(0x6FFFFEF5, 0)
    sysv_hash = dyn.get(4, 0)

    # Determine dynsym count from sysv hash nchain if available
    nsyms = 0
    if sysv_hash and sysv_hash + 8 <= len(nso.image):
        _nbucket, nchain = struct.unpack_from("<II", nso.image, sysv_hash)
        nsyms = nchain
    elif symtab and strtab and strtab > symtab:
        nsyms = (strtab - symtab) // 24

    for idx in range(nsyms):
        off = symtab + idx * 24
        if off + 24 > len(nso.image):
            break
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", nso.image, off)
        if st_name < strsz:
            end = nso.image.find(b"\x00", strtab + st_name, strtab + strsz)
            name = bytes(nso.image[strtab + st_name : end]).decode("ascii", errors="replace")
        else:
            name = ""
        nso.symbols_by_idx[idx] = (name, st_value)
        if name and st_value:
            nso.symbols_by_name[name] = st_value

    # Parse DT_RELA
    if rela and relasz:
        for off in range(rela, rela + relasz, 24):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", nso.image, off)
            r_type = r_info & 0xFFFFFFFF
            r_sym = r_info >> 32
            if r_type == 1027:  # R_AARCH64_RELATIVE
                nso.got_relocs[r_offset] = r_addend
            elif r_type in (1025, 1026, 257):  # GLOB_DAT / JUMP_SLOT / ABS64
                if r_sym in nso.symbols_by_idx:
                    nso.got_sym_relocs[r_offset] = nso.symbols_by_idx[r_sym][0]

    # Parse DT_RELR (packed relative relocations; target VA is stored in-place at r_offset)
    if relr and relrsz:
        where = 0
        for off in range(relr, relr + relrsz, 8):
            entry = struct.unpack_from("<Q", nso.image, off)[0]
            if (entry & 1) == 0:
                where = entry
                if where + 8 <= len(nso.image):
                    nso.got_relocs[where] = struct.unpack_from("<Q", nso.image, where)[0]
                where += 8
            else:
                bitmap = entry >> 1
                for bit in range(63):
                    if bitmap & (1 << bit):
                        addr = where + bit * 8
                        if addr + 8 <= len(nso.image):
                            nso.got_relocs[addr] = struct.unpack_from("<Q", nso.image, addr)[0]
                where += 63 * 8

    # Parse DT_JMPREL -> map PLT stubs
    got_to_sym: Dict[int, str] = {}
    if jmprel and pltrelsz:
        for off in range(jmprel, jmprel + pltrelsz, 24):
            r_offset, r_info, _r_addend = struct.unpack_from("<QQq", nso.image, off)
            r_sym = r_info >> 32
            if r_sym in nso.symbols_by_idx:
                sname = nso.symbols_by_idx[r_sym][0]
                got_to_sym[r_offset] = sname
                nso.got_sym_relocs[r_offset] = sname

    # Scan tail of .text for PLT stubs: ADRP x16, page; LDR x17, [x16, #off]; ADD x16, x16, #off; BR x17
    if got_to_sym:
        # PLT is near end of .text; scan last 0x40000 bytes
        t_end = nso.text.mem_off + nso.text.decomp_size
        scan_start = max(nso.text.mem_off, t_end - 0x40000)
        for va in range(scan_start, t_end - 16, 4):
            w0, w1, w2, w3 = struct.unpack_from("<IIII", nso.image, va)
            # ADRP x16, ... ; LDR x17, [x16, #off] ; ADD x16, x16, #off ; BR x17
            if (w0 & 0x9F00001F) == 0x90000010 and (w1 & 0xFFC003FF) == 0xF9400211 and w3 == 0xD61F0220:
                immlo = (w0 >> 29) & 3
                immhi = (w0 >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (va & ~0xFFF) + (imm << 12)
                off = ((w1 >> 10) & 0xFFF) << 3
                got_va = page + off
                if got_va in got_to_sym:
                    sym = got_to_sym[got_va]
                    nso.plt_by_va[va] = sym
                    nso.plt_by_name[sym] = va

    # Parse .eh_frame_hdr binary search table
    if eh_s_va and eh_s_va + 12 <= len(nso.image):
        ver, eh_ptr_enc, fde_cnt_enc, tbl_enc = struct.unpack_from("<BBBB", nso.image, eh_s_va)
        if ver == 1 and tbl_enc == 0x3B:  # DW_EH_PE_datarel | DW_EH_PE_sdata4
            pos = eh_s_va + 4
            if eh_ptr_enc == 0x1B:
                pos += 4
            if fde_cnt_enc == 0x03:  # udata4
                fde_cnt = struct.unpack_from("<I", nso.image, pos)[0]
                pos += 4
            elif fde_cnt_enc == 0x0B:  # sdata4
                fde_cnt = struct.unpack_from("<i", nso.image, pos)[0]
                pos += 4
            else:
                fde_cnt = 0
            if 0 < fde_cnt < 1000000:
                starts = []
                ends = []
                for i in range(fde_cnt):
                    init_rel, fde_rel = struct.unpack_from("<ii", nso.image, pos + i * 8)
                    func_start = eh_s_va + init_rel
                    fde_va = eh_s_va + fde_rel
                    # FDE: length(4), cie_ptr(4), pc_begin(4 sdata4 pcrel), pc_range(4 udata4)
                    pc_range = struct.unpack_from("<I", nso.image, fde_va + 12)[0]
                    starts.append(func_start)
                    ends.append(func_start + pc_range)
                nso.fde_starts = starts
                nso.fde_ends = ends


def _parse_nvn_procs(nso: NsoBinary) -> None:
    """Locate nvnLoadCProcs via 'nvnWindowSetPresentInterval' string XREF and map all pfnc_nvn* BSS/GOT slots."""
    hits = nso.find_string("nvnWindowSetPresentInterval")
    if not hits:
        return
    refs = nso.find_adrp_refs(hits[0])
    if not refs:
        return
    f_start, f_end = nso.find_func_bounds(refs[0][0])
    # Walk nvnLoadCProcs carefully handling compiler pipelining:
    # `add x1, ...` prepares the NEXT proc name BEFORE `str x0, [x8]` stores the PREVIOUS blr result!
    code = nso.read(f_start, f_end - f_start)
    adrp_pages: Dict[str, int] = {}
    pending_x1_name: Optional[str] = None
    active_result_name: Optional[str] = None
    reg_got_target: Dict[str, Tuple[int, int]] = {}  # reg -> (got_va, bss_va)
    for insn in nso._cs.disasm(code, f_start):
        mn = insn.mnemonic
        ops = insn.op_str
        if mn == "adrp":
            r, p = [x.strip() for x in ops.split(",")]
            adrp_pages[r] = int(p.lstrip("#"), 16)
        elif mn == "add" and len(insn.operands) == 3:
            parts = [x.strip() for x in ops.split(",")]
            if parts[1] in adrp_pages and parts[2].startswith("#"):
                try:
                    addr = adrp_pages[parts[1]] + int(parts[2][1:], 0)
                    s = nso.read_cstr(addr)
                    if s and s.startswith("nvn") and parts[0] == "x1":
                        pending_x1_name = s
                except ValueError:
                    pass
        elif mn == "ldr" and "[" in ops:
            dst = ops.split(",")[0].strip()
            inner = ops[ops.index("[") + 1 : ops.index("]")]
            ip = [x.strip() for x in inner.split(",")]
            if ip[0] in adrp_pages:
                off = int(ip[1][1:], 0) if len(ip) > 1 and ip[1].startswith("#") else 0
                got_va = adrp_pages[ip[0]] + off
                if got_va in nso.got_relocs:
                    reg_got_target[dst] = (got_va, nso.got_relocs[got_va])
        elif mn == "blr":
            if pending_x1_name is not None:
                active_result_name = pending_x1_name
                pending_x1_name = None
        elif mn == "str" and ops.startswith("x0, [") and active_result_name:
            inner = ops[ops.index("[") + 1 : ops.index("]")]
            ip = [x.strip() for x in inner.split(",")]
            base = ip[0]
            off = int(ip[1][1:], 0) if len(ip) > 1 and ip[1].startswith("#") else 0
            if base in reg_got_target:
                got_va, bss_va = reg_got_target[base]
                bss_va += off
                nso.nvn_procs_by_bss[bss_va] = active_result_name
                nso.nvn_procs_by_name[active_result_name] = bss_va
                if off == 0:
                    nso.nvn_procs_by_got[got_va] = active_result_name
                active_result_name = None
            elif base in adrp_pages:
                bss_va = adrp_pages[base] + off
                nso.nvn_procs_by_bss[bss_va] = active_result_name
                nso.nvn_procs_by_name[active_result_name] = bss_va
                active_result_name = None


if __name__ == "__main__":
    for p, lbl in [(V100_MAIN, "v1.0.0"), (V143_MAIN, "v1.4.3(v121dir)")]:
        n = load_nso(p, lbl)
        print(
            f"[{lbl}] BuildID={n.build_id_short} "
            f".text=0x{n.text.mem_off:x}+0x{n.text.decomp_size:x} "
            f".rodata=0x{n.rodata.mem_off:x}+0x{n.rodata.decomp_size:x} "
            f".data=0x{n.data.mem_off:x}+0x{n.data.decomp_size:x} "
            f"FDEs={len(n.fde_starts)} PLT={len(n.plt_by_va)} NVNprocs={len(n.nvn_procs_by_name)}"
        )
