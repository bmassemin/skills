r"""arxan_bytelevel.py - generic Arxan byte-level deobfuscation pipeline (IDA 9.x batch).

Engine:
  - both-branch explorer (follows both edges of every jcc, force-decodes
    mid-instruction targets; Arxan jumps into the middle of phantom instructions)
  - abstract interpreter: 3-state registers (known/unknown + rsp-taint) and flags
    (CF/ZF/SF/OF/PF). Resolves opaque predicates (stc/clc+jcc, cmp esp,imm+ja/jnb,
    constant junk arithmetic) and patches them to jmp/NOP. Fallback: complementary
    twin jcc (jnp/jp, ...) whose branches converge (BFS) -> patch to jmp.
    Iterates to fixpoint.
  - tag-based dataflow scan: symbolic tags on registers (e.g. "record", "msg")
    with a concrete offset, propagated through mov/lea/xchg/spill-reload; call-site
    hooks; reports every tagged memory access (WRITE tag+off <- src, READ tag+off).
  - reporting: address-sorted + BFS flow listings, scan report, optional func_t
    rebuild + Hex-Rays decompile attempt (best-effort; multi-island Arxan
    functions usually still refuse full decompilation).

Hard rules baked in:
  - memory loads are NEVER constants (globals are runtime-written)
  - rsp-derived values are tainted: PF is always indeterminate on them
    (protects jnp/jp from wrong resolution); magnitude-derived flags stay valid.

ALWAYS run on a FRESH scratch copy of the IDB - the explorer mutates the
analysis (del_items/create_insn) and the patcher mutates bytes. The curated DB
is never touched; report findings back manually (rename/comment via idalib-mcp).

Run (IDA 9.4):
  "C:\Program Files\IDA Professional 9.4\idat.exe" -A -L<logfile> -Sarxan_bytelevel.py <scratch.i64>

Config: JSON file, path from env var ARXAN_CONFIG, or from idc.ARGV[1]
  (-S"arxan_bytelevel.py path\to\config.json").

Config schema (all addresses hex strings or ints):
{
  "outdir": "C:/dev/bytelevel_out",        // required
  "text_lo": "0x7FF6E3000000",             // optional; default: segment of first target
  "text_hi": "0x7FF6E5000000",             // optional
  "data_hi": "0x7FF700000000",             // optional; default: max segment end
  "max_passes": 80,                        // optional
  "max_junk_between": 8,                   // optional (twin detector)
  "converge_cap": 100000,                  // optional (twin BFS cap)
  "watch_tags": ["record", "msg"],         // optional; default: report all tags
  "store_watch": ["0x40", "0x60"],         // optional STORE? heuristic disp range
                                           // (default 0x40..0x60; false to disable)
  "rebuild_func": true,                    // optional; default true
  "decompile": true,                       // optional; default true
  "d810_project": "hodur_deobfuscation.json", // optional; omit/"use_d810": false to skip d810
  "targets": {                             // required
    "SomeFunction": {
      "addr": "0x7FF6E3C49430",
      "entry_tags": {"rdx": ["msg", 0]},   // reg -> [tag_name, offset]
      "call_hooks": {                      // call target -> effects applied after the call
        "0x7FF6E3C48B50": [
          {"tag_reg": {"reg": "rax", "tag": ["record", 0]}},
          {"tag_mem_at_reg": {"reg": "rcx", "tag": ["record", 0]}}
        ]
      }
    }
  }
}
"""
import os, json, traceback, collections
import idaapi, idautils, idc, ida_auto, ida_bytes, ida_funcs, ida_hexrays, ida_ua, ida_idp, ida_segment


def _ea(v):
    return int(v, 0) if isinstance(v, str) else int(v)


def _load_config():
    path = os.environ.get("ARXAN_CONFIG")
    if not path and len(getattr(idc, "ARGV", [])) > 1:
        path = idc.ARGV[1]
    if not path:
        raise SystemExit("[bytelevel] no config: set ARXAN_CONFIG or pass the config path "
                         "via -S\"arxan_bytelevel.py path\\to\\config.json\"")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


CFG = _load_config()

OUTDIR = CFG["outdir"]
os.makedirs(OUTDIR, exist_ok=True)

TARGETS = {}
for _name, _t in CFG["targets"].items():
    hooks = {}
    for _ea_s, _acts in (_t.get("call_hooks") or {}).items():
        acts = []
        for _a in _acts:
            if "tag_reg" in _a:
                acts.append(("tag_reg", _a["tag_reg"]["reg"], tuple(_a["tag_reg"]["tag"])))
            elif "tag_mem_at_reg" in _a:
                acts.append(("tag_mem_at_reg", _a["tag_mem_at_reg"]["reg"], tuple(_a["tag_mem_at_reg"]["tag"])))
        hooks[_ea(_ea_s)] = acts
    TARGETS[_name] = {
        "addr": _ea(_t["addr"]),
        "entry_tags": {r: tuple(v) for r, v in (_t.get("entry_tags") or {}).items()},
        "call_hooks": hooks,
    }

_first_entry = next(iter(TARGETS.values()))["addr"]
_entry_seg = ida_segment.getseg(_first_entry)
TEXT_LO = _ea(CFG["text_lo"]) if "text_lo" in CFG else (_entry_seg.start_ea if _entry_seg else 0)
TEXT_HI = _ea(CFG["text_hi"]) if "text_hi" in CFG else (_entry_seg.end_ea if _entry_seg else idc.BADADDR)
if "data_hi" in CFG:
    DATA_HI = _ea(CFG["data_hi"])
else:
    DATA_HI = 0
    for _i in range(ida_segment.get_segm_qty()):
        _s = ida_segment.getnseg(_i)
        if _s is not None:
            DATA_HI = max(DATA_HI, _s.end_ea)

MAX_JUNK_BETWEEN = int(CFG.get("max_junk_between", 8))
CONVERGE_CAP = int(CFG.get("converge_cap", 100000))
MAX_PASSES = int(CFG.get("max_passes", 80))
WATCH_TAGS = tuple(CFG.get("watch_tags") or ())  # empty = report all
# STORE? heuristic: report writes through an untagged, non-stack base whose displacement
# falls in [lo, hi] - catches candidate field writes when the tag chain breaks.
# Disable with "store_watch": false.
_sw = CFG.get("store_watch", True)
STORE_WATCH = bool(_sw)
STORE_LO = _ea(_sw[0]) if isinstance(_sw, list) else 0x40
STORE_HI = _ea(_sw[1]) if isinstance(_sw, list) else 0x60
DO_REBUILD = bool(CFG.get("rebuild_func", True))
DO_DECOMPILE = bool(CFG.get("decompile", True))
D810_PROJECT = CFG.get("d810_project")
USE_D810 = bool(CFG.get("use_d810", True)) and bool(D810_PROJECT)
RSP_INIT = 0x7F00000000  # representative value (large, aligned, low byte 0)

COMPLEMENT = {
    "jo": "jno", "jno": "jo", "jb": "jnb", "jnb": "jb", "jc": "jnc", "jnc": "jc",
    "jnae": "jnb", "jae": "jbe", "jbe": "ja", "ja": "jbe",
    "jz": "jnz", "jnz": "jz", "je": "jne", "jne": "je",
    "js": "jns", "jns": "js", "jp": "jnp", "jnp": "jp", "jpe": "jpo", "jpo": "jpe",
    "jl": "jge", "jge": "jl", "jnge": "jl", "jnl": "jge",
    "jle": "jg", "jg": "jle", "jng": "jg", "jnle": "jle",
}


def log(s):
    print(f"[bytelevel] {s}", flush=True)


def mnem(ea):
    return idc.print_insn_mnem(ea).lower()


def is_code(ea):
    return ida_bytes.is_code(ida_bytes.get_full_flags(ea))


def redefine_code(ea, max_try=32):
    """Force an instruction at ea: kill the covering item, then the following
    items that overlap the future instruction."""
    for _ in range(max_try):
        if idc.create_insn(ea):
            ida_auto.auto_make_code(ea)
            return is_code(ea)
        f = ida_bytes.get_full_flags(ea)
        if ida_bytes.is_tail(f):
            # ea in the middle of an item: kill the item from its head
            head = idc.get_item_head(ea)
            if head == idc.BADADDR:
                return False
            ida_bytes.del_items(head, ida_bytes.DELIT_SIMPLE)
        elif ida_bytes.is_head(f):
            # item at ea: kill it
            ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE)
        else:
            # ea free but a FOLLOWING item overlaps: kill it
            nxt = idc.next_head(ea, ea + 32)
            if nxt == idc.BADADDR:
                return False
            ida_bytes.del_items(nxt, ida_bytes.DELIT_SIMPLE)
    return False


def explore(entry, max_insns=100000):
    """Both-branch explorer. Returns (visited, succ, pred, tailcalls)."""
    visited = set()
    succ = {}
    pred = collections.defaultdict(list)
    tailcalls = []
    work = collections.deque([entry])
    n = 0
    while work and n < max_insns:
        ea = work.popleft()
        while ea not in visited and n < max_insns:
            if not is_code(ea):
                if not redefine_code(ea):
                    log(f"  explore: redefine FAILED @ {ea:#x}")
                    break
            visited.add(ea)
            n += 1
            m = mnem(ea)
            nxt = ea + idc.get_item_size(ea)
            if m == "jmp":
                tgt = idc.get_operand_value(ea, 0)
                succ[ea] = []
                if TEXT_LO <= tgt < TEXT_HI:
                    f = ida_funcs.get_func(tgt)
                    if f is not None and f.start_ea == tgt and tgt != entry:
                        tailcalls.append((ea, tgt))  # tail-call guard: don't swallow foreign bodies
                    else:
                        succ[ea] = [tgt]
                        pred[tgt].append(ea)
                        if tgt not in visited:
                            work.append(tgt)
                break
            elif m.startswith("j"):
                tgt = idc.get_operand_value(ea, 0)
                succ[ea] = [nxt]
                pred[nxt].append(ea)
                if TEXT_LO <= tgt < TEXT_HI:
                    succ[ea].append(tgt)
                    pred[tgt].append(ea)
                    if tgt not in visited:
                        work.append(tgt)
                ea = nxt
            elif m in ("retn", "ret", "int3", "icebp", "ud2"):
                succ[ea] = []
                break
            else:
                succ[ea] = [nxt]
                pred[nxt].append(ea)
                ea = nxt
    return visited, succ, pred, tailcalls


# ---------------------------------------------------------------- emulator

REG64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
REGMAP = {}
for _i, _r in enumerate(REG64):
    REGMAP[_r] = (_i, 64, 0)
for _i, _r in enumerate(["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]):
    REGMAP[_r] = (_i, 32, 0)
for _i, _r in enumerate(["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]):
    REGMAP[_r] = (_i, 16, 0)
for _i, _r in enumerate(["al", "cl", "dl", "bl"]):
    REGMAP[_r] = (_i, 8, 0)
for _i, _r in enumerate(["ah", "ch", "dh", "bh"]):
    REGMAP[_r] = (_i, 8, 8)
for _i, _r in enumerate(["spl", "bpl", "sil", "dil"]):
    REGMAP[_r] = (4 + _i, 8, 0)
for _i in range(8, 16):
    REGMAP[f"r{_i}d"] = (_i, 32, 0)
    REGMAP[f"r{_i}w"] = (_i, 16, 0)
    REGMAP[f"r{_i}b"] = (_i, 8, 0)

FLAGS = ("CF", "ZF", "SF", "OF", "PF")


class State:
    """regs[i] = (value|None, taint) ; tags[i] = None | (name, off) : reg == name+off"""
    __slots__ = ("regs", "flags", "tags")

    def __init__(self):
        self.regs = [(None, False)] * 16
        self.tags = [None] * 16
        self.flags = {f: None for f in FLAGS}

    def copy(self):
        s = State()
        s.regs = list(self.regs)
        s.tags = list(self.tags)
        s.flags = dict(self.flags)
        return s

    def join(self, other):
        """self = join(self, other). Returns True if modified."""
        changed = False
        for i in range(16):
            if self.regs[i] != other.regs[i]:
                if self.regs[i] != (None, False):
                    self.regs[i] = (None, False)
                    changed = True
            if self.tags[i] != other.tags[i]:
                if self.tags[i] is not None:
                    self.tags[i] = None
                    changed = True
        for f in FLAGS:
            if self.flags[f] != other.flags[f]:
                if self.flags[f] is not None:
                    self.flags[f] = None
                    changed = True
        return changed


def parity_even(v):
    return (bin(v & 0xFF).count("1") & 1) == 0


def _mask(size):
    return (1 << size) - 1


def flags_add(a, b, size, st, tainted):
    m = _mask(size)
    full = a + b
    r = full & m
    st.flags["CF"] = full > m
    st.flags["SF"] = bool((r >> (size - 1)) & 1)
    st.flags["OF"] = bool(((~(a ^ b) & (a ^ r)) >> (size - 1)) & 1)
    st.flags["ZF"] = (r == 0)
    st.flags["PF"] = None if tainted else parity_even(r)
    return r


def flags_sub(a, b, size, st, tainted):
    m = _mask(size)
    r = (a - b) & m
    st.flags["CF"] = (a & m) < (b & m)
    st.flags["SF"] = bool((r >> (size - 1)) & 1)
    st.flags["OF"] = bool((((a ^ b) & (a ^ r)) >> (size - 1)) & 1)
    st.flags["ZF"] = (r == 0)
    st.flags["PF"] = None if tainted else parity_even(r)
    return r


def flags_logic(r, size, st, tainted):
    st.flags["CF"] = False
    st.flags["OF"] = False
    st.flags["SF"] = bool((r >> (size - 1)) & 1)
    st.flags["ZF"] = (r == 0)
    st.flags["PF"] = None if tainted else parity_even(r)


def reg_read(st, rname):
    info = REGMAP.get(rname)
    if info is None:
        return None, True
    idx, size, shift = info
    v, t = st.regs[idx]
    if v is None:
        return None, t
    return (v >> shift) & _mask(size), t


def reg_tag(st, rname):
    info = REGMAP.get(rname)
    if info is None:
        return None
    idx, size, shift = info
    return st.tags[idx] if shift == 0 else None


def reg_write(st, rname, val, taint, tag=None):
    info = REGMAP.get(rname)
    if info is None:
        return
    idx, size, shift = info
    old, ot = st.regs[idx]
    if val is None:
        st.regs[idx] = (None, taint or ot)
        st.tags[idx] = tag
        return
    st.tags[idx] = tag
    if size == 64:
        st.regs[idx] = (val & _mask(64), taint)
    elif size == 32 and shift == 0:
        st.regs[idx] = (val & _mask(32), taint)  # zero-extend
    else:
        if old is None:
            st.regs[idx] = (None, taint or ot)
        else:
            m = _mask(size) << shift
            st.regs[idx] = ((old & ~m) | ((val & _mask(size)) << shift), taint or ot)


DTYPE_BITS = {0: 8, 1: 16, 2: 32, 3: 64}  # dt_byte, dt_word, dt_dword, dt_qword


def get_reg_name(insn, opidx):
    op = insn.ops[opidx]
    bits = DTYPE_BITS.get(op.dtype, 64)
    return ida_idp.get_reg_name(op.reg, bits // 8).lower()


def op_value(insn, opidx, st, insn_ea):
    """Abstract value (val|None, taint, size_bits) of a reg/imm operand. None if memory."""
    op = insn.ops[opidx]
    if op.type == idc.o_imm:
        return op.value, False, None
    if op.type == idc.o_reg:
        rn = get_reg_name(insn, opidx)
        v, t = reg_read(st, rn)
        info = REGMAP.get(rn)
        return v, t, (info[1] if info else 64)
    return None, True, None


def insn_size_bits(insn):
    for op in insn.ops:
        if op.type != idc.o_void and op.dtype in DTYPE_BITS:
            return DTYPE_BITS[op.dtype]
    return 64


REPORT = []


def mem_base_reg(insn, opi):
    op = insn.ops[opi]
    if op.type in (idc.o_displ, idc.o_phrase):
        return ida_idp.get_reg_name(op.reg, 8).lower()
    return None


def mem_disp(insn, opi):
    op = insn.ops[opi]
    if op.type == idc.o_displ:
        return op.addr
    return 0


def mem_concrete_addr(insn, opi, st):
    op = insn.ops[opi]
    if op.type == idc.o_mem:
        return op.addr
    bn = mem_base_reg(insn, opi)
    if bn:
        v, _ = reg_read(st, bn)
        if v is not None:
            return (v + mem_disp(insn, opi)) & _mask(64)
    return None


def _watch(tag_name):
    return not WATCH_TAGS or any(tag_name.startswith(w) for w in WATCH_TAGS)


def scan_access(ea, insn, m, st, scanned):
    """Reports tagged memory accesses: writes [tag+X] <- src and reads from [tag+X]."""
    if ea in scanned:
        return
    scanned.add(ea)
    if m in ("cmp", "test", "nop", "lea"):
        return
    # memory write in op0?
    op0 = insn.ops[0]
    if op0.type in (idc.o_displ, idc.o_phrase):
        bn = mem_base_reg(insn, 0)
        disp = mem_disp(insn, 0)
        tg = reg_tag(st, bn) if bn else None
        if tg and _watch(tg[0]):
            eff = tg[1] + disp
            src = "?"
            if insn.ops[1].type == idc.o_reg:
                stg = reg_tag(st, get_reg_name(insn, 1))
                if stg:
                    src = f"{stg[0]}+{stg[1]:#x}"
                else:
                    sv, _ = reg_read(st, get_reg_name(insn, 1))
                    src = hex(sv) if sv is not None else "?"
            elif insn.ops[1].type == idc.o_imm:
                src = hex(insn.ops[1].value)
            REPORT.append(f"  WRITE {tg[0]}+{eff:#x} <- {src}   @ {ea:#x}  {idc.generate_disasm_line(ea, 0)}")
        elif (STORE_WATCH and bn and bn not in ("rsp", "rbp")
              and STORE_LO <= disp <= STORE_HI and m in ("mov", "movzx", "xchg")):
            sv2 = get_reg_name(insn, 1) if insn.ops[1].type == idc.o_reg else (
                hex(insn.ops[1].value) if insn.ops[1].type == idc.o_imm else "?")
            REPORT.append(f"  STORE? [{bn}+{disp:#x}] <- {sv2}   @ {ea:#x}  {idc.generate_disasm_line(ea, 0)}")
    # memory read from a tagged base?
    for opi in (0, 1):
        op = insn.ops[opi]
        if op.type in (idc.o_displ, idc.o_phrase):
            if opi == 0 and op0.type in (idc.o_displ, idc.o_phrase):
                continue  # already handled as a potential write
            bn = mem_base_reg(insn, opi)
            tg = reg_tag(st, bn) if bn else None
            if tg and _watch(tg[0]):
                eff = tg[1] + mem_disp(insn, opi)
                REPORT.append(f"  READ {tg[0]}+{eff:#x}   @ {ea:#x}  {idc.generate_disasm_line(ea, 0)}")


def emulate(visited, succ, entry, entry_tags=None, call_hooks=None):
    """Abstract interpretation. Returns states: dict ea -> State (IN)."""
    states = {}
    init = State()
    reg_write(init, "rsp", RSP_INIT, True)  # taint: PF indeterminate on rsp-derived values
    for rn, tg in (entry_tags or {}).items():
        reg_write(init, rn, None, True, tag=tg)
    mem_tags = {}
    scanned = set()
    work = collections.deque([entry])
    states[entry] = init
    visits = collections.Counter()
    while work:
        ea = work.popleft()
        st_in = states.get(ea)
        if st_in is None:
            continue
        visits[ea] += 1
        if visits[ea] > 6:
            continue
        st = st_in.copy()
        m = mnem(ea)
        insn = ida_ua.insn_t()
        if ida_ua.decode_insn(insn, ea) == 0:
            continue
        scan_access(ea, insn, m, st, scanned)
        # ---- transfer function
        if m in ("mov", "movzx", "movsx", "movsxd"):
            if insn.ops[0].type == idc.o_reg:
                v, t, _ = op_value(insn, 1, st, ea)
                tag = None
                if insn.ops[1].type in (idc.o_mem, idc.o_displ, idc.o_phrase):
                    v, t = None, True  # memory load: always unknown (runtime-written globals)
                    addr = mem_concrete_addr(insn, 1, st)
                    if addr is not None:
                        tag = mem_tags.get(addr)
                elif insn.ops[1].type == idc.o_reg:
                    tag = reg_tag(st, get_reg_name(insn, 1))
                reg_write(st, get_reg_name(insn, 0), v, t, tag=tag)
            elif insn.ops[0].type in (idc.o_mem, idc.o_displ, idc.o_phrase):
                # store: remember the tag if the address is concrete (rbp/rsp spills)
                addr = mem_concrete_addr(insn, 0, st)
                if addr is not None:
                    if insn.ops[1].type == idc.o_reg:
                        tg = reg_tag(st, get_reg_name(insn, 1))
                        if tg:
                            mem_tags[addr] = tg
                        else:
                            mem_tags.pop(addr, None)
                    else:
                        mem_tags.pop(addr, None)
        elif m == "xchg":
            if insn.ops[0].type == idc.o_reg and insn.ops[1].type == idc.o_reg:
                a, ta, _ = op_value(insn, 0, st, ea)
                b, tb, _ = op_value(insn, 1, st, ea)
                tga = reg_tag(st, get_reg_name(insn, 0))
                tgb = reg_tag(st, get_reg_name(insn, 1))
                reg_write(st, get_reg_name(insn, 0), b, tb, tag=tgb)
                reg_write(st, get_reg_name(insn, 1), a, ta, tag=tga)
        elif m == "lea":
            if insn.ops[0].type == idc.o_reg:
                bn = mem_base_reg(insn, 1)
                tg = reg_tag(st, bn) if bn else None
                if tg is not None:
                    reg_write(st, get_reg_name(insn, 0), None, True,
                              tag=(tg[0], tg[1] + mem_disp(insn, 1)))
                else:
                    v = idc.get_operand_value(ea, 1)
                    if TEXT_LO <= v < DATA_HI:  # rip-relative / abs into the image
                        reg_write(st, get_reg_name(insn, 0), v, False)
                    else:
                        reg_write(st, get_reg_name(insn, 0), None, True)
        elif m in ("add", "sub") and insn.ops[0].type == idc.o_reg \
                and insn.ops[1].type == idc.o_imm \
                and reg_tag(st, get_reg_name(insn, 0)) is not None:
            # adjustment of a tagged pointer: propagate the tag with the delta
            tg = reg_tag(st, get_reg_name(insn, 0))
            delta = insn.ops[1].value if m == "add" else -insn.ops[1].value
            for f in FLAGS:
                st.flags[f] = None
            reg_write(st, get_reg_name(insn, 0), None, True, tag=(tg[0], tg[1] + delta))
        elif m == "push":
            sp, t = reg_read(st, "rsp")
            if sp is not None:
                reg_write(st, "rsp", sp - 8, t)
        elif m == "pop":
            sp, t = reg_read(st, "rsp")
            if sp is not None:
                reg_write(st, "rsp", sp + 8, t)
            if insn.ops[0].type == idc.o_reg:
                reg_write(st, get_reg_name(insn, 0), None, True)
        elif m in ("add", "sub", "cmp", "and", "or", "xor", "test"):
            a, ta, _ = op_value(insn, 0, st, ea)
            b, tb, _ = op_value(insn, 1, st, ea)
            size = insn_size_bits(insn)
            tainted = ta or tb
            same_reg = (insn.ops[0].type == idc.o_reg and insn.ops[1].type == idc.o_reg
                        and get_reg_name(insn, 0) == get_reg_name(insn, 1))
            if m in ("xor", "sub") and same_reg:
                r = 0
                if m == "xor":
                    flags_logic(0, size, st, False)
                else:
                    flags_sub(0, 0, size, st, False)
                if insn.ops[0].type == idc.o_reg:
                    reg_write(st, get_reg_name(insn, 0), r, False)
            elif m == "test" and same_reg:
                if a is None or tainted:
                    st.flags["CF"] = st.flags["OF"] = False
                    st.flags["ZF"] = st.flags["SF"] = st.flags["PF"] = None
                else:
                    flags_logic(a & a, size, st, False)
            elif a is not None and b is not None:
                if m == "add":
                    r = flags_add(a, b, size, st, tainted)
                elif m in ("sub", "cmp"):
                    r = flags_sub(a, b, size, st, tainted)
                else:
                    # logic: low bits of a tainted (rsp) value are indeterminate
                    if tainted:
                        st.flags["CF"] = st.flags["OF"] = False
                        st.flags["ZF"] = st.flags["SF"] = st.flags["PF"] = None
                        r = None
                    else:
                        r = (a & b) if m in ("and", "test") else (a | b) if m == "or" else (a ^ b)
                        r &= _mask(size)
                        flags_logic(r, size, st, False)
                if m not in ("cmp", "test") and insn.ops[0].type == idc.o_reg:
                    reg_write(st, get_reg_name(insn, 0), r, tainted)
            else:
                for f in FLAGS:
                    st.flags[f] = None
                if m == "test":
                    st.flags["CF"] = st.flags["OF"] = False
                if m not in ("cmp", "test") and insn.ops[0].type == idc.o_reg:
                    reg_write(st, get_reg_name(insn, 0), None, tainted)
        elif m in ("inc", "dec"):
            a, ta, _ = op_value(insn, 0, st, ea)
            size = insn_size_bits(insn)
            cf = st.flags["CF"]
            if a is not None:
                r = flags_add(a, 1, size, st, ta) if m == "inc" else flags_sub(a, 1, size, st, ta)
                st.flags["CF"] = cf  # inc/dec preserve CF
                if insn.ops[0].type == idc.o_reg:
                    reg_write(st, get_reg_name(insn, 0), r, ta)
            else:
                for f in FLAGS:
                    st.flags[f] = None
                st.flags["CF"] = cf
                if insn.ops[0].type == idc.o_reg:
                    reg_write(st, get_reg_name(insn, 0), None, ta)
        elif m == "neg":
            a, ta, _ = op_value(insn, 0, st, ea)
            size = insn_size_bits(insn)
            if a is not None:
                r = flags_sub(0, a, size, st, ta)
                st.flags["CF"] = (a != 0)
                if insn.ops[0].type == idc.o_reg:
                    reg_write(st, get_reg_name(insn, 0), r, ta)
            else:
                for f in FLAGS:
                    st.flags[f] = None
                if insn.ops[0].type == idc.o_reg:
                    reg_write(st, get_reg_name(insn, 0), None, ta)
        elif m in ("shl", "sal", "shr", "sar", "rol", "ror"):
            a, ta, _ = op_value(insn, 0, st, ea)
            cnt = None
            if insn.ops[1].type == idc.o_imm:
                cnt = insn.ops[1].value & 0x3F
            elif insn.ops[1].type == idc.o_reg and get_reg_name(insn, 1) == "cl":
                cnt, _ = reg_read(st, "cl")
            size = insn_size_bits(insn)
            if ta:
                for f in FLAGS:
                    st.flags[f] = None
                if insn.ops[0].type == idc.o_reg:
                    reg_write(st, get_reg_name(insn, 0), None, True)
            elif a is not None and cnt is not None and cnt > 0:
                msk = _mask(size)
                if m in ("shl", "sal"):
                    r = (a << cnt) & msk
                    st.flags["CF"] = bool((a >> (size - cnt)) & 1) if cnt <= size else None
                elif m == "shr":
                    r = (a & msk) >> cnt
                    st.flags["CF"] = bool((a >> (cnt - 1)) & 1)
                elif m == "sar":
                    x = a & msk
                    if (x >> (size - 1)) & 1:
                        x -= (1 << size)
                    r = (x >> cnt) & msk
                    st.flags["CF"] = bool((a >> (cnt - 1)) & 1)
                else:
                    c = cnt % size
                    r = (((a << c) | (a >> (size - c))) & msk) if m == "rol" else (((a >> c) | (a << (size - c))) & msk)
                    st.flags["CF"] = bool(r & 1) if m == "ror" else bool((r >> (size - 1)) & 1)
                st.flags["ZF"] = st.flags["SF"] = st.flags["PF"] = st.flags["OF"] = None
                if insn.ops[0].type == idc.o_reg:
                    reg_write(st, get_reg_name(insn, 0), r, ta)
            else:
                for f in FLAGS:
                    st.flags[f] = None
                if insn.ops[0].type == idc.o_reg:
                    reg_write(st, get_reg_name(insn, 0), None, ta)
        elif m == "stc":
            st.flags["CF"] = True
        elif m == "clc":
            st.flags["CF"] = False
        elif m == "cmc":
            st.flags["CF"] = (not st.flags["CF"]) if st.flags["CF"] is not None else None
        elif m == "not":
            if insn.ops[0].type == idc.o_reg:
                a, ta, _ = op_value(insn, 0, st, ea)
                reg_write(st, get_reg_name(insn, 0),
                          (~a) & _mask(insn_size_bits(insn)) if a is not None else None, ta)
        elif m == "call":
            ctgt = idc.get_operand_value(ea, 0)
            # read hook source registers BEFORE clobbering volatile regs
            pending_mem = []
            pending_reg = []
            for act in (call_hooks or {}).get(ctgt, []):
                kind, rn, tg = act
                if kind == "tag_reg":
                    pending_reg.append((rn, tg))
                elif kind == "tag_mem_at_reg":
                    rv, _ = reg_read(st, rn)
                    if rv is not None:
                        pending_mem.append((rv, tg))
            sp, t = reg_read(st, "rsp")
            if sp is not None:
                reg_write(st, "rsp", sp - 8, t)
            for rn in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"):
                reg_write(st, rn, None, True)
            for f in FLAGS:
                st.flags[f] = None
            for rn, tg in pending_reg:
                reg_write(st, rn, None, True, tag=tg)
            for addr, tg in pending_mem:
                mem_tags[addr] = tg
        elif m in ("retn", "ret"):
            sp, t = reg_read(st, "rsp")
            if sp is not None:
                reg_write(st, "rsp", sp + 8, t)
        elif m in ("nop",) or m.startswith("j"):
            pass
        else:
            # unknown: dest reg unknown, flags unknown
            if insn.ops[0].type == idc.o_reg:
                reg_write(st, get_reg_name(insn, 0), None, True)
            for f in FLAGS:
                st.flags[f] = None
        # ---- propagate
        for s in succ.get(ea, []):
            tgt_state = states.get(s)
            if tgt_state is None:
                states[s] = st.copy()
                work.append(s)
            else:
                if tgt_state.join(st):
                    work.append(s)
    return states


def eval_jcc(m, fl):
    """True=taken, False=not-taken, None=indeterminate."""
    CF, ZF, SF, OF, PF = fl["CF"], fl["ZF"], fl["SF"], fl["OF"], fl["PF"]
    if m in ("jz", "je"):
        return ZF
    if m in ("jnz", "jne"):
        return (not ZF) if ZF is not None else None
    if m in ("jb", "jc", "jnae"):
        return CF
    if m in ("jnb", "jae", "jnc"):
        return (not CF) if CF is not None else None
    if m in ("jbe", "jna"):
        if CF is True or ZF is True:
            return True
        if CF is False and ZF is False:
            return False
        return None
    if m in ("ja", "jnbe"):
        if CF is False and ZF is False:
            return True
        if CF is True or ZF is True:
            return False
        return None
    if m == "js":
        return SF
    if m == "jns":
        return (not SF) if SF is not None else None
    if m == "jo":
        return OF
    if m in ("jno",):
        return (not OF) if OF is not None else None
    if m in ("jp", "jpe"):
        return PF
    if m in ("jnp", "jpo"):
        return (not PF) if PF is not None else None
    if m in ("jl", "jnge"):
        if SF is not None and OF is not None:
            return SF != OF
        return None
    if m in ("jge", "jnl"):
        if SF is not None and OF is not None:
            return SF == OF
        return None
    if m in ("jle", "jng"):
        if ZF is True:
            return True
        if SF is not None and OF is not None and ZF is False:
            return SF != OF
        return None
    if m in ("jg", "jnle"):
        if ZF is True:
            return False
        if SF is not None and OF is not None and ZF is False:
            return SF == OF
        return None
    return None


# ---------------------------------------------------------------- patching

def patch_jump(a, x, nop_instead=False):
    """Patch A (jcc) to jmp X (taken) or NOP (not-taken)."""
    asize = idc.get_item_size(a)
    if nop_instead:
        ida_bytes.patch_bytes(a, b"\x90" * asize)
    elif asize == 2:
        disp = x - (a + 2)
        if not -128 <= disp <= 127:
            return False
        ida_bytes.patch_bytes(a, bytes([0xEB, disp & 0xFF]))
    elif asize == 6:
        disp = x - (a + 5)
        ida_bytes.patch_bytes(a, bytes([0xE9]) + (disp & 0xFFFFFFFF).to_bytes(4, "little") + b"\x90")
    else:
        return False
    ida_bytes.del_items(a, ida_bytes.DELIT_SIMPLE, asize)
    return True


def is_flag_preserving_junk(ea):
    m = mnem(ea)
    if m in ("nop", "xchg"):
        return True
    if m == "mov":
        return idc.get_operand_type(ea, 0) == idc.o_reg and idc.get_operand_type(ea, 1) == idc.o_reg
    if m == "lea":
        return idc.get_operand_type(ea, 0) == idc.o_reg
    return False


def bfs_converge(succ, x, y, cap=CONVERGE_CAP):
    seen_x, seen_y = {x}, {y}
    fx, fy = collections.deque([x]), collections.deque([y])
    nx = ny = 0
    while (fx or fy) and nx + ny < cap:
        for _ in range(len(fx)):
            a = fx.popleft()
            nx += 1
            if a in seen_y:
                return a
            for s in succ.get(a, []):
                if s not in seen_x:
                    seen_x.add(s)
                    fx.append(s)
        for _ in range(len(fy)):
            a = fy.popleft()
            ny += 1
            if a in seen_x:
                return a
            for s in succ.get(a, []):
                if s not in seen_y:
                    seen_y.add(s)
                    fy.append(s)
    return None


def find_twins(visited, succ, pred):
    twins = []
    for ea in visited:
        m = mnem(ea)
        if m not in COMPLEMENT:
            continue
        s = succ.get(ea, [])
        if len(s) != 2:
            continue
        fall, target_x = s[0], s[1]
        skip = False
        for p in pred.get(ea, []):
            if mnem(p) in ("ucomiss", "comiss", "ucomisd", "comisd"):
                skip = True
                break
        if skip:
            continue
        comp = COMPLEMENT[m]
        span = []
        cur = fall
        ok = True
        while True:
            if cur not in visited:
                ok = False
                break
            cm = mnem(cur)
            if cm == comp:
                break
            if len(span) < MAX_JUNK_BETWEEN and is_flag_preserving_junk(cur):
                span.append(cur)
                cs = succ.get(cur, [])
                if len(cs) != 1:
                    ok = False
                    break
                cur = cs[0]
                continue
            ok = False
            break
        if not ok:
            continue
        b = cur
        bs = succ.get(b, [])
        if len(bs) != 2:
            continue
        target_y = bs[1]
        conv = bfs_converge(succ, target_x, target_y)
        if conv is None:
            continue
        twins.append((ea, b, span, target_x, target_y, conv))
    return twins


def patch_twin(a, b, span, x):
    if not patch_jump(a, x):
        return False
    for ea in span + [b]:
        ida_bytes.patch_bytes(ea, b"\x90" * idc.get_item_size(ea))
        ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE)
    return True


# ---------------------------------------------------------------- pipeline

def deobf(name, tcfg):
    entry = tcfg["addr"]
    log(f"=== {name} {entry:#x} ===")
    entry_tags = tcfg["entry_tags"]
    call_hooks = tcfg["call_hooks"]
    for p in range(1, MAX_PASSES + 1):
        visited, succ, pred, tailcalls = explore(entry)
        states = emulate(visited, succ, entry, entry_tags, call_hooks)
        n_res = 0
        for ea in sorted(visited):
            m = mnem(ea)
            if not m.startswith("j") or m == "jmp":
                continue
            s = succ.get(ea, [])
            if len(s) != 2:
                continue
            st = states.get(ea)
            if st is None:
                continue
            r = eval_jcc(m, st.flags)
            if r is True:
                if patch_jump(ea, s[1]):
                    n_res += 1
                    if n_res <= 80:
                        log(f"  res {ea:#x} {m} -> T {st.flags}")
            elif r is False:
                if patch_jump(ea, 0, nop_instead=True):
                    n_res += 1
                    if n_res <= 80:
                        log(f"  res {ea:#x} {m} -> F {st.flags}")
        n_tw = 0
        if n_res == 0:
            for (a, b, span, tx, ty, conv) in find_twins(visited, succ, pred):
                if patch_twin(a, b, span, tx):
                    n_tw += 1
        log(f"pass {p}: {len(visited)} insns, {n_res} jcc resolved, {n_tw} twins")
        if n_res == 0 and n_tw == 0:
            break
    visited, succ, pred, tailcalls = explore(entry)
    log(f"final: {len(visited)} reachable insns")
    REPORT.append(f"=== {name} {entry:#x} (final scan) ===")
    emulate(visited, succ, entry, entry_tags, call_hooks)  # tag scan on the final graph
    rpath = os.path.join(OUTDIR, "tag_scan.txt")
    seen_lines = set()
    with open(rpath, "a", encoding="utf-8") as f:
        for line in REPORT:
            if line not in seen_lines:
                seen_lines.add(line)
                f.write(line + "\n")
    REPORT.clear()
    for (src, tgt) in tailcalls:
        log(f"  tailcall: {src:#x} -> {tgt:#x} ({idc.get_name(tgt)})")
    # address-sorted listing + BFS flow order listing
    with open(os.path.join(OUTDIR, f"{name}_final.txt"), "w", encoding="utf-8") as f:
        for ea in sorted(visited):
            f.write(f"{ea:016X}  {idc.generate_disasm_line(ea, 0)}\n")
    with open(os.path.join(OUTDIR, f"{name}_flow.txt"), "w", encoding="utf-8") as f:
        seen = set()
        dq = collections.deque([entry])
        while dq:
            a = dq.popleft()
            while a not in seen and a in visited:
                seen.add(a)
                f.write(f"{a:016X}  {idc.generate_disasm_line(a, 0)}\n")
                ss = succ.get(a, [])
                if not ss:
                    break
                if len(ss) == 2:
                    dq.append(ss[1])
                a = ss[0]
    return visited


def islands_of(reachable):
    out = []
    addrs = sorted(reachable)
    start = prev = addrs[0]
    for ea in addrs[1:]:
        if ea == prev + idc.get_item_size(prev):
            prev = ea
        else:
            out.append((start, prev + idc.get_item_size(prev)))
            start = prev = ea
    out.append((start, prev + idc.get_item_size(prev)))
    return out


def rebuild_func(name, entry, reachable):
    isl = islands_of(reachable)
    log(f"{name}: {len(isl)} islands")
    lo = min(s for s, _ in isl)
    hi = max(e for _, e in isl)
    doomed = set()
    f = ida_funcs.get_func(lo)
    if f is not None:
        doomed.add(f.start_ea)
    for fs in idautils.Functions(lo, hi):
        doomed.add(fs)
    for fs in sorted(doomed):
        ida_funcs.del_func(fs)
    main = None
    for (s, e) in isl:
        if s <= entry < e:
            main = (s, e)
            break
    if main is None:
        log(f"{name}: entry outside islands?!")
        return
    ok = ida_funcs.add_func(entry, main[1])
    log(f"  add_func({entry:#x}, {main[1]:#x}) -> {ok}")
    pfn = ida_funcs.get_func(entry)
    if pfn is None:
        log(f"{name}: add_func failed")
        return
    nt = 0
    for (s, e) in isl:
        if (s, e) == main:
            continue
        if ida_funcs.append_func_tail(pfn, s, e):
            nt += 1
        else:
            log(f"  append_func_tail({s:#x}, {e:#x}) FAILED")
    log(f"  {nt} tails attached")
    ida_auto.plan_and_wait(lo, hi)


def decompile_to_file(name, ea):
    try:
        flags = getattr(ida_hexrays, "DECOMP_NO_CACHE", 0)
        hf = ida_hexrays.hexrays_failure_t()
        try:
            cfn = ida_hexrays.decompile(ea, hf, flags)
        except TypeError:
            cfn = ida_hexrays.decompile(ea)
        if cfn is None:
            log(f"{name}: decompile FAILED: {hf.str if hasattr(hf, 'str') else '?'} @ {hex(hf.errea) if hasattr(hf, 'errea') else '?'}")
            return
        text = str(cfn)
        path = os.path.join(OUTDIR, f"{name}.c")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        log(f"{name}: {len(text)} chars -> {path}")
    except Exception:
        log(f"{name}: EXCEPTION\n{traceback.format_exc()}")


def main():
    tgt_summary = ", ".join(f"{n}@{t['addr']:#x}" for n, t in TARGETS.items())
    log(f"targets: {tgt_summary}")
    log(f"text range: {TEXT_LO:#x}..{TEXT_HI:#x}, data_hi: {DATA_HI:#x}, outdir: {OUTDIR}")
    state = None
    if USE_D810:
        try:
            import pkgutil, importlib
            import d810.optimizers
            for mod in pkgutil.walk_packages(d810.optimizers.__path__, "d810.optimizers."):
                try:
                    importlib.import_module(mod.name)
                except Exception as e:
                    log(f"import {mod.name} failed: {e!r}")
            from d810.manager import D810State
            state = D810State()
            state.load(gui=False)
        except Exception:
            log(f"import d810 FAILED (continuing without it):\n{traceback.format_exc()}")
            state = None

    def run_all():
        reach = {}
        for name, tcfg in TARGETS.items():
            try:
                reach[name] = (tcfg["addr"], deobf(name, tcfg))
            except Exception:
                log(f"deobf {name} EXCEPTION:\n{traceback.format_exc()}")
        for name, (ea, visited) in reach.items():
            if DO_REBUILD:
                try:
                    rebuild_func(name, ea, visited)
                except Exception:
                    log(f"rebuild {name} EXCEPTION:\n{traceback.format_exc()}")
            if DO_DECOMPILE:
                decompile_to_file(name, ea)

    if state is not None:
        with state.for_project(D810_PROJECT):
            state.start_d810()
            run_all()
    else:
        run_all()
    log("done")


main()
