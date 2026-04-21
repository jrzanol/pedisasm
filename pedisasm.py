#!/usr/bin/env python3
"""
pedisasm.py — Disassembler x86 32-bit para PE files.

Recebe um ou mais Virtual Addresses (VA, ex: 0x048BBFB8 = ImageBase + RVA)
e imprime instruções desmontadas a partir de cada ponto.

Assume que o PE tem ASLR desativado, então o ImageBase do header
é o ImageBase real em runtime e VAs do Ghidra/debugger batem direto.
"""

import argparse
import os
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CsError


# ---------------------------------------------------------------------------
# PE loading & validation
# ---------------------------------------------------------------------------

IMAGE_FILE_MACHINE_I386 = 0x14C
IMAGE_SCN_MEM_EXECUTE = 0x20000000


def load_pe(path):
    """Abre o PE e valida que é x86-32. Aborta com mensagem clara em outros casos."""
    if not os.path.isfile(path):
        sys.exit(f"error: file not found: {path}")

    try:
        pe = pefile.PE(path, fast_load=True)
    except pefile.PEFormatError as e:
        sys.exit(f"error: not a valid PE file ({e})")

    machine = pe.FILE_HEADER.Machine
    if machine != IMAGE_FILE_MACHINE_I386:
        sys.exit(
            f"error: machine type {hex(machine)} is not i386 (0x14C). "
            f"This tool only supports x86-32."
        )

    pdb = os.path.splitext(path)[0] + ".pdb"
    if os.path.isfile(pdb):
        print(f"# note: {os.path.basename(pdb)} found but PDB symbols are not supported", file=sys.stderr)

    return pe


# ---------------------------------------------------------------------------
# Address translation: VA -> File Offset
# ---------------------------------------------------------------------------

def find_section(pe, rva):
    """Retorna a seção que contém o RVA, ou None."""
    for s in pe.sections:
        start = s.VirtualAddress
        end = start + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if start <= rva < end:
            return s
    return None


def va_to_file_offset(pe, va):
    """
    Converte VA para offset no arquivo. Retorna (file_offset, section, available_bytes).

    available_bytes = quantos bytes ainda existem no raw data desta seção
    a partir do offset (importante para não ler além da seção).

    Levanta ValueError se o VA cair fora de qualquer seção ou em região
    virtual-only (sem raw data, ex: .textbss/.bss).
    """
    image_base = pe.OPTIONAL_HEADER.ImageBase
    if va < image_base:
        raise ValueError(
            f"VA {hex(va)} is below ImageBase {hex(image_base)}. "
            f"Did you pass an RVA by mistake?"
        )

    rva = va - image_base
    section = find_section(pe, rva)
    if section is None:
        raise ValueError(f"VA {hex(va)} (RVA {hex(rva)}) is not in any section")

    if section.SizeOfRawData == 0:
        name = section.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
        raise ValueError(
            f"VA {hex(va)} is in section '{name}' which has no raw data "
            f"(virtual-only / uninitialized). Nothing to disassemble."
        )

    offset_in_section = rva - section.VirtualAddress
    if offset_in_section >= section.SizeOfRawData:
        name = section.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
        raise ValueError(
            f"VA {hex(va)} falls in the virtual-only tail of section '{name}' "
            f"(beyond SizeOfRawData). Nothing to disassemble."
        )

    file_offset = section.PointerToRawData + offset_in_section
    available = section.SizeOfRawData - offset_in_section
    return file_offset, section, available


# ---------------------------------------------------------------------------
# Disassembly
# ---------------------------------------------------------------------------

def disassemble(pe, va, count=None, num_bytes=None):
    """
    Desmonta a partir do VA. Use count OU num_bytes (count tem precedência).

    Retorna (instructions, section_name, is_exec) onde instructions é uma
    lista de tuplas: (address, size, bytes, mnemonic, op_str).
    """
    file_offset, section, available = va_to_file_offset(pe, va)

    if num_bytes is None:
        read_size = min(count * 16 if count else 256, available)
    else:
        read_size = min(num_bytes, available)

    code = pe.__data__[file_offset : file_offset + read_size]

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.skipdata = True

    instructions = []
    try:
        for insn in md.disasm(bytes(code), va):
            instructions.append(
                (insn.address, insn.size, bytes(insn.bytes), insn.mnemonic, insn.op_str)
            )
            if count is not None and len(instructions) >= count:
                break
    except CsError as e:
        sys.exit(f"error: capstone failed: {e}")

    is_exec = bool(section.Characteristics & IMAGE_SCN_MEM_EXECUTE)
    section_name = section.Name.rstrip(b"\x00").decode("latin-1", errors="replace")

    return instructions, section_name, is_exec


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

def format_instructions(instructions):
    """Formata como 'VA  bytes  mnemonic operands', colunas alinhadas."""
    if not instructions:
        return ""
    max_bytes = max(size for _, size, _, _, _ in instructions)
    bytes_col_width = max_bytes * 3 - 1

    lines = []
    for address, _size, raw, mnemonic, op_str in instructions:
        hex_bytes = " ".join(f"{b:02X}" for b in raw)
        op_part = f"{mnemonic} {op_str}".rstrip()
        lines.append(f"0x{address:08X}  {hex_bytes:<{bytes_col_width}}  {op_part}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_int(s):
    """Aceita '0x1234', '1234', '0X1234'."""
    return int(s, 0)


def main():
    p = argparse.ArgumentParser(
        description="Disassemble x86-32 instructions from a PE file at one or more VAs."
    )
    p.add_argument("--file", required=True, help="path to the PE file")
    p.add_argument("--va", required=True, action="append", type=parse_int,
                   help="virtual address (e.g. 0x048BBFB8). Repeat for multiple regions.")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--count", type=int, default=20,
                   help="number of instructions per VA (default: 20)")
    g.add_argument("--bytes", dest="num_bytes", type=parse_int,
                   help="disassemble until this many bytes are consumed (per VA)")
    args = p.parse_args()

    pe = load_pe(args.file)

    # Header global
    print(f"# file: {os.path.basename(args.file)}")
    print(f"# image base: 0x{pe.OPTIONAL_HEADER.ImageBase:08X}")
    print(f"# regions: {len(args.va)}")

    for i, va in enumerate(args.va):
        print()
        print(f"# === region {i + 1}/{len(args.va)}: VA 0x{va:08X} ===")
        try:
            instructions, section_name, is_exec = disassemble(
                pe, va,
                count=None if args.num_bytes else args.count,
                num_bytes=args.num_bytes,
            )
        except ValueError as e:
            print(f"# error: {e}")
            continue

        warn = "  (NOT executable)" if not is_exec else ""
        print(f"# section: {section_name}{warn} | instructions: {len(instructions)}")
        print()

        if not instructions:
            print("# (no instructions decoded)")
        else:
            print(format_instructions(instructions))


if __name__ == "__main__":
    main()
