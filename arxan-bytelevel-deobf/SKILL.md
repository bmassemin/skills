---
name: arxan-bytelevel-deobf
description: Byte-level deobfuscation of Arxan-protected x64 functions in IDA Pro (batch IDAPython). Use when a function's Hex-Rays decompilation is broken by Arxan flow obfuscation (twin jnp/jp jumps into mid-instruction offsets, dead arithmetic junk, computed constants via nibble tables), and you need to linearize the flow and/or extract field-level dataflow (who writes [struct+0xNN] and from where) without a working decompiler.
---

# Arxan byte-level deobfuscation

Pipeline that takes an Arxan flow-obfuscated function from "Hex-Rays produces garbage /
nothing" to a linearized, explorable instruction stream, and answers field-level dataflow
questions (`record+0x50 <- msg+0x94`) via symbolic tag tracking — without needing full
decompilation.

Asset: `arxan_bytelevel.py` (this directory) — IDAPython batch script, data-driven by a JSON
config. Example config: `examples/d4_clienttrickle.config.json`.

## When to use it

Use it when the binary shows **Arxan flow obfuscation**:

- twin complementary conditional jumps (`jnp X` / `jp Y`) whose targets are **mid-instruction**
  (`+1`..`+4` into phantom instructions) and whose two branches **converge** a few instructions
  later — the pair behaves like a goto;
- dead arithmetic junk (`xchg reg,reg`, `sub/add/neg/shl` on immediately-overwritten registers,
  paired `push`/`pop`);
- opaque predicates (`stc`/`clc` + `jb`/`jnb`, `cmp esp, imm` + `ja`/`jnb`, constant junk math);
- constants computed at runtime (nibble tables, `ror/xor/add` chains) so interesting offsets
  never appear as greppable `[reg+50h]`.

Do **NOT** use it when:

- the function body is **encrypted** (this pipeline assumes decrypted code — e.g. run against a
  `_fixed`/dumped binary, not the protected on-disk one);
- the obfuscation is **virtualization** (VM handlers are out of scope);
- the function is not obfuscated — just use the decompiler.

## Absolute rules

1. **Always run on a FRESH scratch copy of the IDB** (`cp -f` from the curated DB before every
   run). The explorer mutates the analysis (`del_items`/`create_insn`) and the patcher mutates
   bytes; a dirty scratch IDB silently corrupts every later run. The curated DB is never touched
   by the pipeline.
2. **Findings go back into the curated IDB manually** (rename/comment via idalib-mcp or the GUI,
   then save) — never by editing the curated DB with this pipeline.
3. **Memory loads are never constants** in the abstract interpreter (globals are
   runtime-written; treating IDB bytes as values once collapsed the whole graph — do not
   "improve" this).
4. **rsp-derived values are tainted**: PF is always indeterminate on them (protects `jnp`/`jp`
   from wrong resolution); magnitude-derived flags (CF/SF/OF on `cmp` vs small constants) stay
   valid.

## How to run

1. Copy the curated IDB to a scratch path:

   ```bash
   cp -f "/c/dev/<curated>.i64" "/c/dev/<scratch>.i64"
   ```

2. Write a config JSON (see schema below, or copy `examples/d4_clienttrickle.config.json`).

3. Run IDA in batch (IDA 9.4):

   ```bash
   "C:\Program Files\IDA Professional 9.4\idat.exe" -A -L"C:\dev\bytelevel.log" \
       -S"C:\path\to\arxan_bytelevel.py" "C:\dev\<scratch>.i64"
   ```

   with the config path in env var `ARXAN_CONFIG` (or passed as `idc.ARGV[1]` via
   `-S"arxan_bytelevel.py C:\path\to\config.json"`). Script output goes to the `-L` logfile.

4. Read the results in `outdir`:
   - `tag_scan.txt` — the extraction report: `WRITE <tag>+0x50 <- msg+0x94 @ ...`,
     `READ msg+0x94 @ ...`, plus `STORE? [reg+0xNN] <- src @ ...` heuristic lines for writes
     through untagged bases (the primary deliverable);
   - `<name>_final.txt` — address-sorted listing of reachable instructions;
   - `<name>_flow.txt` — same in BFS flow order;
   - `<name>.c` — Hex-Rays output if the decompile attempt succeeded (best-effort).

## Config schema

All addresses hex strings or ints.

```jsonc
{
  "outdir": "C:/dev/bytelevel_out",        // required
  "text_lo": "0x7FF6E3000000",             // optional; default: segment of first target
  "text_hi": "0x7FF6E5000000",             // optional
  "data_hi": "0x7FF700000000",             // optional; default: max segment end
  "max_passes": 80,                        // optional
  "max_junk_between": 8,                   // optional (twin detector)
  "converge_cap": 100000,                  // optional (twin BFS cap)
  "watch_tags": ["record", "msg"],         // optional prefix filter; default: report all
  "store_watch": ["0x40", "0x60"],         // optional STORE? heuristic disp range
                                           // (default 0x40..0x60; false to disable)
  "rebuild_func": true,                    // optional func_t rebuild (default true)
  "decompile": true,                       // optional Hex-Rays attempt (default true)
  "d810_project": "hodur_deobfuscation.json", // optional; omit or "use_d810": false to skip d810
  "targets": {                             // required
    "SomeFunction": {
      "addr": "0x7FF6E3C49430",
      "entry_tags": {"rdx": ["msg", 0]},   // which arg register holds which object: reg -> [tag, offset]
      "call_hooks": {                      // semantics of known callees: call target -> effects
        "0x7FF6E3C48B50": [
          {"tag_reg": {"reg": "rax", "tag": ["record", 0]}},       // "rax = returned record"
          {"tag_mem_at_reg": {"reg": "rcx", "tag": ["record", 0]}} // "[rcx] out-param receives record"
        ]
      }
    }
  }
}
```

Designing the tags is the analyst's job: `entry_tags` seeds symbolic base pointers from the
function's arguments, `call_hooks` models what known callees return. Tags propagate through
`mov`/`lea`/`xchg` and spill/reload on rsp-derived stack slots. The scan then reports every
memory access through a tagged base — this directly answers "where is field F written, and from
which input field".

## The 5 stages (what the script does)

1. **Fresh scratch copy** — your job, before every run (rule 1 above).
2. **Both-branch explorer** — from each entry, follows both edges of every jcc and force-decodes
   mid-instruction targets. Robust `create_insn`: when an address is mid-item, iteratively
   deletes the covering item and following overlapping items until the instruction decodes (THE
   blocker — Arxan jumps into the middle of phantom instructions). Tail-call guard: a `jmp` to
   another known function start is not traversed (keeps foreign bodies out of the reachable set).
3. **Abstract interpreter** over the explored graph: 3-state registers (known/unknown +
   rsp-taint) and flags (CF/ZF/SF/OF/PF). Resolves opaque predicates and patches them to
   `jmp`/NOP. Fallback: complementary twin jcc whose branches converge (BFS) → patch to `jmp`.
   Iterates to fixpoint (`max_passes`).
4. **Tag-based dataflow scan** — the extraction engine (see above). This is the main reason full
   Hex-Rays decompilation is usually unnecessary.
5. **Reporting** — listings + scan report, and optionally `func_t` rebuild (`del_func`
   overlapping, `add_func` + `append_func_tail` per contiguous island) + d810 decompile attempt.
   Full Hex-Rays decompile of multi-island Arxan functions still fails in general; treat it as
   best-effort, not a goal.

## d810 batch dance (headless)

d810-ng works at microcode level (unflattener, MBA) — useful for cleanup *after* the byte-level
pass, never a substitute for it (the disasm-level desync is what this skill fixes).

In headless batch, d810's optimizers do **not** self-register: import all `d810.optimizers.*`
modules explicitly BEFORE `D810State()`, otherwise `KeyError('chainoptimizer')`. The script does
this for you when `d810_project` is set. Requires d810-ng (`%APPDATA%\Hex-Rays\IDA
Pro\plugins\d810ng`) + `z3-solver`. Start-up: `state.for_project(<project json>)` →
`state.start_d810()`.

## IDA 9.4 API gotchas (already hit, don't rediscover)

- `ida_funcs.del_func(ea)` takes a single argument (no more flags).
- `ida_hexrays.decompile(ea)` caches; use `decompile(ea, hf, DECOMP_NO_CACHE)` — the positional
  2nd arg is a `hexrays_failure_t*`, not the flags.
- `ida_funcs.get_func` deprecation warning (use `get_func_start` where possible).
- `idat -S`: script stdout goes to the console / `-L` logfile.
- `del_items` on a mid-item address fails silently — delete from the item head (the script's
  `redefine_code` handles this).
- `del_items`/`create_insn` mutate the IDB — hence the fresh-copy rule.

## Validation (golden reference)

Run the script with `examples/d4_clienttrickle.config.json` against a fresh copy of
`C:\dev\Diablo_IV-3.1.1.72836_dumper.exe_fixed.exe.i64` (Diablo IV build 3.1.1.72836,
imagebase `0x7ff6e3150000`). Expected:

- `ClientTrickle_HandleMessage` (`0x7FF6E3C49430`): ~5970 reachable instructions, ~28 jcc
  resolved + ~19 twins;
- `ClientTrickle_BuildRecord` (`0x7FF6E3C48B50`): ~6260 reachable instructions;
- `tag_scan.txt` contains the golden dataflow pair (InfoType = `msg+0x94`, Flags = `msg+0x98`,
  with `r15 = record+0x10` in the common tail — so `[r15+0x40]` = `record+0x50`,
  `[r15+0x44]` = `record+0x54`):
  - `READ msg+0x94   @ 0x7ff6e3c498a2` and `STORE? [r15+0x40] <- eax   @ 0x7ff6e3c498a9`
  - `READ msg+0x98   @ 0x7ff6e3c4994d` and `STORE? [r15+0x44] <- eax   @ 0x7ff6e3c49954`

Note: the writes surface through the `STORE?` heuristic, not as tagged `WRITE record+...`
lines — the `record` tag seeded by the call hook does not always survive state joins across
paths; the human correlates `STORE?` sites with adjacent `READ msg+...` lines. If these golden
lines disappear after an engine change, the change is wrong — revert it.
