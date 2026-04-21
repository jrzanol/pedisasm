# pe-disasm

A minimal x86 32-bit disassembler for Windows PE files (`.exe`, `.dll`), designed for quick inspection and LLM-assisted reverse engineering.

Takes a virtual address (e.g. `0x00486397`), translates it to a file offset, and prints aligned disassembly ready for analysis. Ships as both a standalone CLI and a [Claude skill](https://support.claude.com/en/articles/12111783-what-are-skills) so you can hand a binary to Claude and ask questions in plain language.

## Why

Existing tools (Ghidra, IDA, x64dbg) are great but heavyweight. For quick checks — *"what's at this VA?"*, *"does this function match what I expect?"*, *"let me show Claude these 50 instructions"* — you usually just want bytes in, mnemonics out. That's what this does.

The script wraps [`pefile`](https://github.com/erocarrera/pefile) for PE parsing and [Capstone](https://www.capstone-engine.org/) for disassembly. No symbol resolution, no control-flow reconstruction — just honest linear disassembly at the address you ask for.

## Example

```
$ python pedisasm.py --file YOUR_EXE_FILE.exe --va 0x00486397 --count 5
# file: YOUR_EXE_FILE.exe
# image base: 0x00400000
# regions: 1

# === region 1/1: VA 0x00486397 ===
# section: .text | instructions: 5

0x00486397  C7 05 B8 BF 8B 04 02 00 00 00  mov dword ptr [0x48bbfb8], 2
0x004863A1  E9 5B 01 00 00                 jmp 0x486501
0x004863A6  68 EC 01 00 00                 push 0x1ec
0x004863AB  6A 00                          push 0
0x004863AD  8D 85 4C D0 FF FF              lea eax, [ebp - 0x2fb4]
```

## Install

```bash
pip install pefile capstone
```

Python 3.8+ is enough. No other dependencies.

## Usage

### Single address (default: 20 instructions)

```bash
python pedisasm.py --file target.exe --va 0x00486397
```

### Custom instruction count

```bash
python pedisasm.py --file target.exe --va 0x00486397 --count 40
```

### Fixed byte budget

Useful when matching a known function size:

```bash
python pedisasm.py --file target.exe --va 0x00486397 --bytes 200
```

### Sweep mode (multiple addresses in one call)

Repeat `--va` for each region. All regions share the same `--count` or `--bytes` budget. Handy for comparing call sites, inspecting several handlers, or chasing a call chain:

```bash
python pedisasm.py --file target.exe \
  --va 0x00486397 \
  --va 0x00461E4B \
  --va 0x0061CB60 \
  --count 15
```

## Assumptions and limitations

**x86 32-bit only.** The script refuses anything that isn't `IMAGE_FILE_MACHINE_I386` (0x14C). Extending to x64 is a one-line change (`CS_MODE_32` → `CS_MODE_64`) but isn't done here to keep the tool honest about what it was tested on.

**ASLR assumed off.** Virtual addresses are interpreted as `ImageBase + RVA` using the ImageBase field from the PE optional header. If the target binary has ASLR enabled, addresses you pass must still be relative to the static ImageBase (not the runtime-chosen base) — which is usually what debuggers and Ghidra show when you open the file statically.

**No PDB support.** If a `.pdb` sits next to the `.exe`, the script emits a note but ignores it. Parsing PDBs robustly requires either `pdbparse` (fragile) or Microsoft's DIA SDK (Windows-only COM). Out of scope here.

**Linear disassembly only.** Starting at a mid-instruction byte will produce valid-looking garbage. The script catches obvious mistakes (VA below ImageBase, VA outside any section, VA in a virtual-only section like `.textbss`) but can't tell you that `0x00486398` is the middle of an instruction at `0x00486397`.

**Non-executable sections are flagged but not rejected.** If you point at `.data` or `.rdata`, you still get disassembly, but the output is marked `(NOT executable)` so you notice.

## Edge cases the script handles

- **Invalid bytes** — Capstone's `skipdata` mode emits `.byte 0xXX` for non-decodable bytes instead of silently dropping them, so the address stream stays aligned.
- **Truncated reads** — asking for more instructions than the section contains stops cleanly at the section boundary.
- **Virtual-only sections** — VAs that fall in `.textbss`, `.bss`-equivalent regions, or the virtual tail of a section (where `VirtualSize > SizeOfRawData`) return a clear error rather than reading garbage from elsewhere in the file.
- **Sweep mode failures** — if one VA in a multi-region call fails, the others still run; the failed region prints an error line and the script continues.

## Using with Claude (skill)

A packaged Claude skill lives in `skill/pe-disasm.skill`. Install it via **Settings → Capabilities → Skills** on claude.ai (Code Execution must also be enabled). Once installed, attach a PE file in any chat and ask natural-language questions:

- *"What's at 0x00486397 in this exe?"*
- *"Disassemble the function starting at 0x0061CB60 and explain it."*
- *"Compare the code at 0x00486397 and 0x00461E4B — are they similar?"*

Claude installs `pefile` + `capstone` in the sandbox on first use, runs the script, and analyzes the output inline. The skill triggers on reverse-engineering context, so you don't need to explicitly say *"disassemble"* — mentioning a hex address alongside an uploaded PE file is usually enough.

## Repository layout

```
pe-disasm/
├── pedisasm.py          # the CLI script
├── skill/
│   ├── SKILL.md         # skill definition (triggering + usage for Claude)
│   ├── scripts/
│   │   └── pedisasm.py  # same script, bundled inside the skill
│   └── pe-disasm.skill  # packaged skill, drop into claude.ai
└── README.md
```

## License

MIT.

## Contributing

Issues and PRs welcome. The design goal is "small and honest" — features that would pull in heavy dependencies (full PDB parsing, control-flow graphs, decompilation) are better served by Ghidra or IDA and probably don't belong here. Fixes to edge cases in address translation, more accurate section handling, and better error messages are all in scope.
