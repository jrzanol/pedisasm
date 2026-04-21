---
name: pe-disasm
description: Disassemble x86 32-bit Windows PE executables (.exe, .dll) at one or more virtual addresses and analyze the resulting assembly. Use this skill whenever the conversation involves reverse engineering, binary analysis, or low-level investigation of Windows binaries — including any mention of disassembling code, looking up what's at a specific address, analyzing a function, investigating crash dumps, tracing execution flow, examining packet handlers, or understanding compiled C/C++ behavior in a PE file. Trigger on any hex address (e.g. 0x00486397) referenced alongside a Windows binary, even if the user doesn't explicitly say "disassemble". Also trigger for questions like "what does this code do at X", "show me the function at Y", "analyze this binary", or any reverse-engineering workflow involving Ghidra, IDA, x64dbg, or OllyDbg output.
---

# PE Disassembler (x86-32)

A skill for disassembling x86 32-bit Windows PE files (`.exe`, `.dll`) and analyzing the resulting assembly. Wraps a Python script that uses `pefile` + `capstone` to translate virtual addresses to file offsets and disassemble the bytes there.

## When to use this skill

Use this skill whenever:
- The user uploads a Windows PE file and references a hex address
- The user asks what's at a specific virtual address (VA) like `0x00486397`
- The user wants to see/analyze the assembly of a function in a binary
- The user is investigating bugs, exploits, or behavior in a compiled Windows binary
- The user mentions tools like Ghidra, IDA, x64dbg, OllyDbg and wants confirmation/cross-check

Do **not** use this skill for:
- 64-bit binaries (the script will refuse — it's i386-only)
- Source code analysis or non-PE files
- PE files where the user asks about headers/imports/sections only (use `pefile` directly inline)

## Assumptions

The script assumes **ASLR is disabled** in the target binary (which is the common case for game servers, legacy software, and analysis-friendly builds). When ASLR is off, the `ImageBase` field in the PE optional header equals the runtime base address, so virtual addresses from Ghidra/debuggers map directly to the file. If ASLR is enabled, the addresses still work — they're just relative to the static ImageBase, not whatever the loader chose at runtime.

PDB symbols are **not** supported. If a `.pdb` sits next to the `.exe`, the script emits a note but ignores it.

## How to invoke

The script lives at `scripts/pedisasm.py` inside this skill folder. It depends on `pefile` and `capstone` — install both before the first run in a fresh sandbox:

```bash
pip install pefile capstone --break-system-packages --quiet
```

Then call the script. The PE file is normally in `/mnt/user-data/uploads/` after the user uploads it.

### Single address (default 20 instructions)

```bash
python3 <skill_path>/scripts/pedisasm.py \
  --file /mnt/user-data/uploads/TMSRV.exe \
  --va 0x00486397
```

### Single address, custom count

```bash
python3 <skill_path>/scripts/pedisasm.py \
  --file /mnt/user-data/uploads/TMSRV.exe \
  --va 0x00486397 \
  --count 40
```

### Single address, fixed byte budget (for matching a known size)

```bash
python3 <skill_path>/scripts/pedisasm.py \
  --file /mnt/user-data/uploads/TMSRV.exe \
  --va 0x00486397 \
  --bytes 200
```

### Multiple addresses in one call (sweep mode)

Repeat `--va` for each region. All regions share the same `--count` or `--bytes` budget. Use this when comparing call sites, looking at several handlers at once, or chasing a `call` chain across the binary:

```bash
python3 <skill_path>/scripts/pedisasm.py \
  --file /mnt/user-data/uploads/TMSRV.exe \
  --va 0x00486397 \
  --va 0x00461E4B \
  --va 0x0061CB60 \
  --count 15
```

## Output format

Each region is printed as a block with a header showing the section name and instruction count, followed by aligned columns of `VA  bytes  mnemonic operands`. Sections that aren't executable are flagged with `(NOT executable)` — a useful sanity check that the user pointed at code, not data.

```
# file: DB_GLOBAL_PROD.exe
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

When using sweep mode, regions are separated by `# === region N/M: VA ... ===` headers. If a single VA in the sweep fails (out of range, virtual-only section, etc.), that region prints an `# error:` line and the next region continues — partial failures don't abort the whole call.

## Workflow

1. **Confirm the file**. If the user mentions a binary by name, check that it's actually uploaded (look in `/mnt/user-data/uploads/`). If multiple PE files are present, confirm which one before running.

2. **Install deps if needed**. In a fresh sandbox, `pip install pefile capstone --break-system-packages --quiet` first. After installation, calls are essentially free.

3. **Run the script**. Default to `--count 20` unless the user asks for something different or context suggests otherwise (e.g. they pasted a long disassembly to compare against — then match their range).

4. **Analyze the output**. Don't just dump the disassembly — explain what's happening. Identify the function structure (prologue, locals, calls), interpret the operands (stack offsets relative to `ebp` typically map to local variables and parameters), name what each `call` likely does based on context, and flag anything suspicious or interesting given the user's question.

5. **Suggest follow-up addresses**. The most useful follow-up is usually one of the `call` targets visible in the output, or the destination of a `jmp` that branches out of the visible window. When the user is exploring a function, proactively offer to disassemble the called sub-functions in the next call (this is what sweep mode is for).

## Common pitfalls

**VA vs RVA confusion**. If the user gives a small number like `0x86397`, they probably meant the RVA (Relative Virtual Address) and forgot to add ImageBase. Ask before assuming — adding ImageBase silently can produce a valid-looking but wrong disassembly. The script catches the obvious case (VA below ImageBase) and errors out.

**Mid-instruction VAs**. x86 has variable-length instructions, so starting disassembly at a byte that's actually in the middle of an instruction produces garbage that *looks* valid. If the disassembly starts with weird single-byte instructions or instructions that don't form a coherent prologue, suspect an off-by-one or that the user pointed at the middle of something.

**Pointing at data**. The `(NOT executable)` warning catches VAs in `.data`, `.rdata`, etc. If you see this warning, the disassembly is meaningless — tell the user.

**Truncated last instruction with `--bytes`**. When using `--bytes`, the last instruction may be cut off and rendered as `.byte 0xXX` (a Capstone fallback for incomplete bytes). This is expected; ignore the trailing `.byte` lines or rerun with `--count` to get whole instructions.
