"""A small interpreter for the p-code Ghidra's PowerPC SLEIGH gives one word.

Used by check_bitflow.py. Ghidra decodes the word in the language
ghidra-import uses (PowerPC:BE:64:A2ALT-32addr) and this runs its p-code on
concrete values. Float operations and CALLOTHER give fresh random results, and
LOAD gives fresh random bytes, so nothing they produce can look like a copy."""
import os

LANGUAGE = "PowerPC:BE:64:A2ALT-32addr"
_ctx = {}

def start(ghidra):
    os.environ["GHIDRA_INSTALL_DIR"] = ghidra
    import pyghidra
    if not pyghidra.started():
        pyghidra.start()
    import jpype
    from ghidra.app.util import PseudoInstruction
    from ghidra.program.database import ProgramDB
    from ghidra.program.disassemble import DisassemblerContextImpl
    from ghidra.program.model.lang import LanguageID, UnknownInstructionException
    from ghidra.program.model.mem import ByteMemBufferImpl
    from ghidra.program.model.pcode import PcodeOp
    from ghidra.program.util import DefaultLanguageService
    from java.lang import Object
    lang = DefaultLanguageService.getLanguageService().getLanguage(LanguageID(LANGUAGE))
    prog = ProgramDB("oracle", lang, lang.getDefaultCompilerSpec(), Object())
    at = prog.getAddressFactory().getDefaultAddressSpace().getAddress(0x100000)
    regs = {str(r.getName()): (int(r.getOffset()), int(r.getMinimumByteSize())) for r in lang.getRegisters()}
    names = {int(getattr(PcodeOp, n)): n for n in dir(PcodeOp) if n.isupper() and isinstance(getattr(PcodeOp, n), int)}
    _ctx["const_space"] = int(prog.getAddressFactory().getConstantSpace().getSpaceID())
    _ctx.update(jpype=jpype, Pseudo=PseudoInstruction, Ctx=DisassemblerContextImpl, Unknown=UnknownInstructionException,
                Buf=ByteMemBufferImpl, prog=prog, lang=lang, at=at, regs=regs, names=names)
    return regs

def pcode(word):
    """(mnemonic, ops) or None. An op is (name, out, inputs, callother); a varnode is
    (space, offset, size) with space 'const', 'register', 'unique' or 'ram'."""
    c = _ctx
    raw = [b - 256 if b > 127 else b for b in word.to_bytes(4, "big")]
    mem = c["Buf"](c["at"], c["jpype"].JArray(c["jpype"].JByte)(raw), True)
    ctx = c["Ctx"](c["prog"].getProgramContext())
    try:
        ins = c["Pseudo"](c["at"], c["lang"].parse(mem, ctx, False), mem, ctx)
    except c["Unknown"]:
        return None
    except Exception:
        return None
    def vn(v):
        if v is None:
            return None
        if v.isConstant():
            sp = "const"
        elif v.isRegister():
            sp = "register"
        elif v.isUnique():
            sp = "unique"
        else:
            sp = "ram"
        return (sp, int(v.getOffset()), int(v.getSize()))
    ops = []
    for op in ins.getPcode():
        name = c["names"][int(op.getOpcode())]
        other = None
        if name == "CALLOTHER":
            other = str(c["lang"].getUserDefinedOpName(int(op.getInput(0).getOffset())))
        ops.append((name, vn(op.getOutput()), [vn(v) for v in op.getInputs()], other))
    return str(ins.getMnemonicString()), ops

def _signed(v, bits):
    return v - (1 << bits) if v >> (bits - 1) & 1 else v

class State:
    def __init__(self, rng, size=0x10100):
        self.reg = bytearray(rng.randbytes(size))
        self.uniq = {}
        self.rng = rng
        self.stores = []   # (address, size, value)
        self.others = []
        self.loads = []
        self.memory = None  # a function: address -> byte, for LOAD; None for random

    def get(self, v):
        sp, off, size = v
        if sp == "const":
            return off & ((1 << 8 * size) - 1)
        if sp == "register":
            return int.from_bytes(self.reg[off:off + size], "big")
        if sp == "unique":  # by the byte: an op may read a part of what another one wrote
            return int.from_bytes(bytes(self.uniq.get(off + k, 0) for k in range(size)), "big")
        return self.rng.getrandbits(8 * size)

    def put(self, v, value):
        sp, off, size = v
        value &= (1 << 8 * size) - 1
        if sp == "register":
            self.reg[off:off + size] = value.to_bytes(size, "big")
        elif sp == "unique":
            for k, b in enumerate(value.to_bytes(size, "big")):
                self.uniq[off + k] = b
        else:
            self.stores.append((off, size, value))

def run(ops, st):
    """Run the ops. Returns False if control leaves the instruction early."""
    i, steps = 0, 0
    while i < len(ops):
        steps += 1
        if steps > 10000:
            return False
        name, out, ins, other = ops[i]
        g = st.get
        if name in ("BRANCH", "CBRANCH"):
            dest = ins[0]
            take = name == "BRANCH" or g(ins[1]) != 0
            if take:
                if dest[0] != "const":
                    return True  # a real branch: the instruction is done
                i += _signed(dest[1], 64)
                continue
            i += 1
            continue
        if name in ("BRANCHIND", "CALL", "CALLIND", "RETURN"):
            return True
        bits = 8 * out[2] if out else 0
        if name == "COPY":
            r = g(ins[0])
        elif name == "LOAD":
            a = g(ins[1])
            if ins[0][1] == _ctx.get("const_space"):
                # A load from the constant space is the address itself: SLEIGH uses it
                # for the masks of rldic, rldimi and rldcr.
                r = a & ((1 << bits) - 1)
                st.put(out, r)
                i += 1
                continue
            st.loads.append((a, out[2]))
            if st.memory is None:
                r = st.rng.getrandbits(bits)
            else:
                r = int.from_bytes(bytes(st.memory(a + k) for k in range(out[2])), "big")
        elif name == "STORE":
            st.stores.append((g(ins[1]), ins[2][2], g(ins[2])))
            i += 1
            continue
        elif name == "CALLOTHER":
            st.others.append((other, [g(x) for x in ins[1:]]))
            if out is None:
                i += 1
                continue
            r = st.rng.getrandbits(bits)
        elif name.startswith("FLOAT") or name in ("TRUNC", "CEIL", "FLOOR", "ROUND", "NAN"):
            r = st.rng.getrandbits(bits)
        else:
            a = g(ins[0])
            b = g(ins[1]) if len(ins) > 1 else 0
            ib = 8 * ins[0][2]
            m = (1 << bits) - 1
            if name == "INT_ADD": r = a + b
            elif name == "INT_SUB": r = a - b
            elif name == "INT_MULT": r = a * b
            elif name == "INT_DIV": r = a // b if b else st.rng.getrandbits(bits)
            elif name == "INT_REM": r = a % b if b else st.rng.getrandbits(bits)
            elif name == "INT_SDIV":
                sa, sb = _signed(a, ib), _signed(b, ib)
                r = int(sa / sb) if sb else st.rng.getrandbits(bits)
            elif name == "INT_SREM":
                sa, sb = _signed(a, ib), _signed(b, ib)
                r = sa - int(sa / sb) * sb if sb else st.rng.getrandbits(bits)
            elif name == "INT_AND": r = a & b
            elif name == "INT_OR": r = a | b
            elif name == "INT_XOR": r = a ^ b
            elif name == "INT_LEFT": r = a << b if b < 256 else 0
            elif name == "INT_RIGHT": r = a >> b
            elif name == "INT_SRIGHT": r = _signed(a, ib) >> min(b, 256)
            elif name == "INT_NEGATE": r = ~a
            elif name == "INT_2COMP": r = -a
            elif name == "INT_ZEXT": r = a
            elif name == "INT_SEXT": r = _signed(a, ib)
            elif name == "INT_EQUAL": r = int(a == b)
            elif name == "INT_NOTEQUAL": r = int(a != b)
            elif name == "INT_LESS": r = int(a < b)
            elif name == "INT_LESSEQUAL": r = int(a <= b)
            elif name == "INT_SLESS": r = int(_signed(a, ib) < _signed(b, ib))
            elif name == "INT_SLESSEQUAL": r = int(_signed(a, ib) <= _signed(b, ib))
            elif name == "INT_CARRY": r = int(a + b > (1 << ib) - 1)
            elif name == "INT_SCARRY":
                s = _signed(a, ib) + _signed(b, ib); r = int(not -(1 << ib - 1) <= s < (1 << ib - 1))
            elif name == "INT_SBORROW":
                s = _signed(a, ib) - _signed(b, ib); r = int(not -(1 << ib - 1) <= s < (1 << ib - 1))
            elif name == "BOOL_NEGATE": r = int(not a)
            elif name == "BOOL_AND": r = int(bool(a) and bool(b))
            elif name == "BOOL_OR": r = int(bool(a) or bool(b))
            elif name == "BOOL_XOR": r = int(bool(a) != bool(b))
            elif name == "PIECE": r = (a << (8 * ins[1][2])) | b
            elif name == "SUBPIECE": r = a >> (8 * b)
            elif name == "POPCOUNT": r = bin(a).count("1")
            elif name == "LZCOUNT": r = ib - a.bit_length()
            else:
                raise ValueError(name)
            r &= m
        if out is not None:
            st.put(out, r)
        i += 1
    return True
