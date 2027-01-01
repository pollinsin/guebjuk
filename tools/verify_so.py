#!/usr/bin/env python3
"""
verify_so.py - dry-run of the ps5-payload-sdk shared-object loader (crt/rtld_so.c,
ps5-payload-dev/sdk) against a converted .so, on the host. Nothing is executed.

It re-implements exactly the parts of so_load()/pt_dynamic() that decide whether a
file loads: pointer math `image + phdr[0].p_offset + d_ptr`, dynsym_count() (ported
verbatim from the GNU-hash walk), SHT_RELA + DT_JMPREL relocation passes, and the
mapping of PT_LOADs. Imports are bound to fake unique addresses; afterwards every
GOT slot must be filled. Optionally compares code/data bytes with the original SELF.

Usage: verify_so.py OUT.so [--orig IN.sprx]
"""
import argparse, struct, sys
sys.path.insert(0, __file__.rsplit("/", 1)[0])
from sprx2so import read_self  # same SELF reader as the converter

R_GLOB_DAT, R_JMP_SLOT, R_RELATIVE, R_64 = 6, 7, 8, 1
fails = []


def check(cond, msg):
    print(("PASS  " if cond else "FAIL  ") + msg)
    if not cond:
        fails.append(msg)


def dynsym_count(img, gh_off):
    # verbatim port of rtld_so.c:dynsym_count()
    nb, symoff, bloom_size = struct.unpack_from("<III", img, gh_off)
    bloom_off = gh_off + 16
    buckets = bloom_off + 8 * bloom_size
    chain = buckets + 4 * nb
    mx = 0
    for i in range(nb):
        b = struct.unpack_from("<I", img, buckets + 4 * i)[0]
        if b == 0:
            continue
        idx = b
        while True:
            c = struct.unpack_from("<I", img, chain + 4 * (idx - symoff))[0]
            if c & 1:
                break
            idx += 1
        mx = max(mx, idx)
    return mx + 1


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("so"); ap.add_argument("--orig")
    a = ap.parse_args()
    img = open(a.so, "rb").read()

    (ident, etype, mach, _v, entry, phoff, shoff, _f, _eh, _phes, phnum, _shes, shnum, _si) = \
        struct.unpack_from("<16sHHIQQQIHHHHHH", img, 0)
    check(etype == 3, "e_type == ET_DYN (loader rejects anything else)")
    check(mach == 0x3E, "e_machine == x86-64")
    ph = [struct.unpack_from("<IIQQQQQQ", img, phoff + 56 * i) for i in range(phnum)]
    sh = [struct.unpack_from("<IIQQQQIIQQ", img, shoff + 64 * i) for i in range(shnum)]
    for p in ph:
        check(p[2] + p[5] <= len(img), "phdr type %#x file range inside file" % p[0])
    check(ph[0][0] == 1, "phdr[0] is PT_LOAD (loader uses phdr[0].p_offset as dyn base)")
    base = ph[0][2]

    # ---- mapping size like so_load()
    lo = min(p[3] for p in ph); hi = max(p[3] + p[6] for p in ph)
    PG = 0x4000
    lo = lo // PG * PG; hi = (hi + PG - 1) // PG * PG
    mem = bytearray(hi - lo)
    for p in ph:
        if p[0] == 1 and p[6] and p[5]:
            mem[p[3]:p[3] + p[5]] = img[p[2]:p[2] + p[5]]

    # ---- pt_dynamic()
    dy = next(p for p in ph if p[0] == 2)
    dyn = []
    for i in range(dy[5] // 16):
        t, v = struct.unpack_from("<qQ", img, dy[2] + 16 * i)
        dyn.append((t, v))
        if t == 0:
            break
    D = {}
    needed = []
    for t, v in dyn:
        if t == 1:
            needed.append(v)
        D.setdefault(t, v)
    for tag, nm in ((6, "DT_SYMTAB"), (5, "DT_STRTAB"), (0x6ffffef5, "DT_GNU_HASH"),
                    (23, "DT_JMPREL"), (2, "DT_PLTRELSZ")):
        check(tag in D, nm + " present")
    symtab = base + D[6]; strtab = base + D[5]; gh = base + D[0x6ffffef5]
    plt = base + D[23]; pltsz = D[2]
    nsym = dynsym_count(img, gh)
    check(nsym * 24 <= (len(img) - symtab), "dynsym_count() = %d (table inside file)" % nsym)

    def cstr(off):
        return img[off:img.index(b"\0", off)].decode()

    names = []
    for i in range(nsym):
        n, info, _o, shn, val, sz = struct.unpack_from("<IBBHQQ", img, symtab + 24 * i)
        names.append((cstr(strtab + n) if n else "", info, shn, val, sz))
    sonames = [cstr(strtab + v) for v in needed]
    check(all(s.endswith(".sprx") for s in sonames), "DT_NEEDED sonames end with .sprx: %s" % sonames)
    check(not any("#" in n[0] for n in names), "no SCE NID#lib#mod names left in .dynsym")

    # ---- relocation passes (SHT_RELA sections, then DT_JMPREL), as in so_load()
    bound = {}
    fake = {}

    def fake_addr(name):
        return fake.setdefault(name, 0x7F0000000000 + 0x100 * (len(fake) + 1))

    def reloc(ro, typ, sym, add):
        if not (0 <= ro and ro + 8 <= len(mem)):
            fails.append("reloc target %#x outside mapping" % ro); return
        if typ == R_RELATIVE:
            struct.pack_into("<Q", mem, ro, 0x10000000 + add)
        elif typ in (R_GLOB_DAT, R_JMP_SLOT):
            nm = names[sym][0]
            if not nm or names[sym][2] != 0:
                fails.append("reloc at %#x binds non-import symbol %r" % (ro, nm)); return
            struct.pack_into("<Q", mem, ro, fake_addr(nm)); bound[ro] = nm
        elif typ == R_64:
            struct.pack_into("<Q", mem, ro, fake_addr(names[sym][0]) + add)
        else:
            fails.append("unsupported reloc type %d (loader aborts)" % typ)

    nrel = 0
    for s in sh:
        if s[1] == 4:
            for j in range(s[5] // 24):
                ro, ri, ra = struct.unpack_from("<QQq", img, s[4] + 24 * j)
                reloc(ro, ri & 0xFFFFFFFF, ri >> 32, ra); nrel += 1
    for j in range(pltsz // 24):
        ro, ri, ra = struct.unpack_from("<QQq", img, plt + 24 * j)
        if (ri & 0xFFFFFFFF) != R_JMP_SLOT:
            fails.append("DT_JMPREL[%d] type %d is not R_X86_64_JUMP_SLOT" % (j, ri & 0xFFFFFFFF))
        reloc(ro, ri & 0xFFFFFFFF, ri >> 32, ra)
    check(nrel > 0, "SHT_RELA sections present (%d relocs)" % nrel)
    bad = [hex(ro) for ro, nm in bound.items() if struct.unpack_from("<Q", mem, ro)[0] != fake_addr(nm)]
    check(len(bound) > 0 and not bad, "%d GOT slots filled with the address of their named import" % len(bound))
    check(not [f for f in fails if "reloc" in f or "JMPREL" in f], "no reloc pass reported an error")
    imports = sorted({n[0] for n in names if n[2] == 0 and n[0]})
    check(set(bound.values()) == set(imports),
          "every import symbol (%d) is referenced by a bound reloc" % len(imports))

    # ---- entry points inside text, init_array slot resolved to text
    text = ph[0]
    for nm in ("module_start", "module_stop"):
        ent = [n for n in names if n[0] == nm]
        check(len(ent) == 1 and text[3] <= ent[0][3] < text[3] + text[6] and ent[0][4] > 0,
              "%s defined, sized, inside executable segment" % nm)
    if 25 in D:
        for k in range(D.get(27, 0) // 8):
            ptr = struct.unpack_from("<Q", mem, D[25] + 8 * k)[0] - 0x10000000
            check(text[3] <= ptr < text[3] + text[6], "init_array[%d] -> RVA %#x inside text" % (k, ptr))

    # ---- byte identity with the original SELF (code and initialised data untouched)
    if a.orig:
        flat, oph = read_self(open(a.orig, "rb").read())
        for op in oph:
            if op[0] in (1, 0x61000010):
                mine = next(p for p in ph if p[3] == op[3] and p[5] == op[5])
                check(img[mine[2]:mine[2] + mine[5]] == flat[op[2]:op[2] + op[5]],
                      "segment RVA %#x size %#x byte-identical to original" % (op[3], op[5]))

    print("\n%d check(s) failed" % len(fails) if fails else "\nALL CHECKS PASSED")
    for f in fails:
        print("  -", f)
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
