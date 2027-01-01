#!/usr/bin/env python3
"""
sprx2so.py - convert an UNENCRYPTED Sony SELF/PRX (x86-64, ET_SCE_DYNAMIC) into a
plain SysV ET_DYN shared object that the ps5-payload-sdk runtime (`dlopen`,
crt/rtld_so.c) can load by path.

Scope / honesty notes
---------------------
* Only a *format* conversion. No machine code is modified. The bytes of every
  PT_LOAD segment are copied verbatim (checked by verify_so.py).
* Refuses SELFs whose segments are encrypted or compressed (no keys here).
* Symbol names: SCE imports/exports are stored as NIDs ("<nid>#<lib>#<mod>").
  A NID is mapped to a name ONLY if sha1(name + SALT)[:8] (reversed, base64)
  reproduces that NID. Names that cannot be proven this way are left as
  "unresolved_nid_<NID>" - never guessed.
* Units used below: "file offset" = byte offset in a file; "RVA" = virtual
  address relative to the module load base (ELF p_vaddr / st_value / r_offset).

Usage: sprx2so.py IN.sprx OUT.so [--names extra_names.txt] [--report out.json]
"""
import argparse, base64, hashlib, json, struct, sys

# ---------------------------------------------------------------- NID hashing
NID_SALT = bytes.fromhex("518D64A635DED8C1E6B039B1C3E55230")
SCE_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-"


def nid_of(name: str) -> str:
    # sha1(name || salt), first 8 bytes, byte-reversed, base64 (no pad, '/'->'-').
    # Validated: sceKernelUsleep -> 1jfXLRVzisc (a NID present in the input module).
    d = hashlib.sha1(name.encode() + NID_SALT).digest()[:8][::-1]
    return base64.b64encode(d).decode().rstrip("=").replace("/", "-")


# Candidate names. Each one is only USED if its hash matches a NID found in the
# module, so a wrong entry here is harmless (it just never matches).
CANDIDATES = """
module_start module_stop
sceKernelMkdir sceKernelOpen sceKernelWrite sceKernelClose sceKernelRead
sceKernelFsync sceKernelRename sceKernelMprotect sceKernelVirtualQuery
sceKernelGetProcessTime sceKernelUsleep sceKernelGetModuleList
sceKernelGetModuleInfo scePthreadCreate scePthreadJoin
scePadReadState scePadGetHandle sceUserServiceGetInitialUser
""".split()

# SCE module name -> soname understood by the SDK rtld (rtld_sprx.c:
# sysmodtab has libScePad.sprx / libSceUserService.sprx; libkernel.sprx is an alias).
SONAME_FOR = {
    "libkernel": "libkernel.sprx",
    "libScePad": "libScePad.sprx",
    "libSceUserService": "libSceUserService.sprx",
}

# ------------------------------------------------------------- ELF constants
PT_LOAD, PT_DYNAMIC, PT_GNU_EH_FRAME, PT_GNU_STACK = 1, 2, 0x6474E550, 0x6474E551
PT_SCE_RELRO, PT_SCE_DYNLIBDATA = 0x61000010, 0x61000000
PF_X, PF_W, PF_R = 1, 2, 4
DT = dict(NULL=0, NEEDED=1, PLTRELSZ=2, PLTGOT=3, STRTAB=5, SYMTAB=6, RELA=7,
          RELASZ=8, RELAENT=9, STRSZ=10, SYMENT=11, SONAME=14, PLTREL=20,
          JMPREL=23, INIT_ARRAY=25, INIT_ARRAYSZ=27, GNU_HASH=0x6FFFFEF5)
SCE = dict(NEEDED_MODULE=0x6100000F, IMPORT_LIB=0x61000015, EXPORT_LIB=0x61000013,
           MODULE_INFO=0x6100000D, PLTGOT=0x61000027, JMPREL=0x61000029,
           PLTRELSZ=0x6100002D, RELA=0x6100002F, RELASZ=0x61000031,
           STRTAB=0x61000035, STRSIZE=0x61000037, SYMTAB=0x61000039,
           SYMTABSZ=0x6100003F)
R_X86_64_GLOB_DAT, R_X86_64_JMP_SLOT, R_X86_64_RELATIVE = 6, 7, 8
SHT = dict(NULL=0, PROGBITS=1, STRTAB=3, RELA=4, DYNAMIC=6, DYNSYM=11, GNU_HASH=0x6FFFFFF6)
PAGE = 0x4000  # alignment used by the input segments (p_align)


def die(msg):
    sys.exit("sprx2so: " + msg)


# --------------------------------------------------------------- SELF reader
def read_self(d: bytes):
    """Return (flat_elf_image, phdrs) reconstructed from an unencrypted SELF."""
    if d[:4] != b"\x4f\x15\x3d\x1d":
        die("not a PS4/PS5 SELF (magic 4F 15 3D 1D expected)")
    nent = struct.unpack_from("<H", d, 24)[0]
    eoff = 0x20 + nent * 32
    if d[eoff:eoff + 4] != b"\x7fELF":
        die("embedded ELF header not at expected position")
    ents = [struct.unpack_from("<QQQQ", d, 0x20 + i * 32) for i in range(nent)]
    phoff, = struct.unpack_from("<Q", d, eoff + 32)
    phnum, = struct.unpack_from("<H", d, eoff + 56)
    ph = [struct.unpack_from("<IIQQQQQQ", d, eoff + phoff + i * 56) for i in range(phnum)]
    size = max(p[2] + p[5] for p in ph)
    flat = bytearray(size)
    flat[:64] = d[eoff:eoff + 64]
    flat[phoff:phoff + phnum * 56] = d[eoff + phoff:eoff + phoff + phnum * 56]
    used = 0
    for props, off, fsz, msz in ents:
        if not (props >> 11) & 1:          # not a data segment (signature/meta entry)
            continue
        if (props >> 1) & 1:
            die("segment entry is ENCRYPTED - cannot convert without keys")
        if (props >> 3) & 1:
            die("segment entry is COMPRESSED - not supported")
        idx = (props >> 20) & 0xFFF
        po = ph[idx][2]
        flat[po:po + fsz] = d[off:off + fsz]
        used += 1
    if not used:
        die("no data segments found")
    return bytes(flat), ph


# ------------------------------------------------------------ SCE dyn parser
def parse_sce(flat, ph):
    dl = next((p for p in ph if p[0] == PT_SCE_DYNLIBDATA), None)
    dy = next((p for p in ph if p[0] == PT_DYNAMIC), None)
    if not dl or not dy:
        die("missing PT_SCE_DYNLIBDATA / PT_DYNAMIC")
    DL = dl[2]
    dyn = []
    for i in range(dy[5] // 16):
        t, v = struct.unpack_from("<qQ", flat, dy[2] + i * 16)
        dyn.append((t, v))
        if t == 0:
            break
    first = {}
    for t, v in dyn:
        first.setdefault(t, v)
    strtab = DL + first[SCE["STRTAB"]]

    def cstr(o):
        e = flat.index(b"\0", strtab + o)
        return flat[strtab + o:e].decode("latin1")

    needed = [cstr(v) for t, v in dyn if t == DT["NEEDED"]]
    imp_libs = {}                       # id -> module name
    for t, v in dyn:
        if t == SCE["IMPORT_LIB"]:
            imp_libs[v >> 48] = cstr(v & 0xFFFFFFFF)
    symoff = DL + first[SCE["SYMTAB"]]
    nsym = first[SCE["SYMTABSZ"]] // 24
    syms = []
    for i in range(nsym):
        n, info, oth, shn, val, sz = struct.unpack_from("<IBBHQQ", flat, symoff + i * 24)
        syms.append(dict(name=cstr(n) if n else "", info=info, shndx=shn, value=val, size=sz))

    def relocs(off, size):
        out = []
        for i in range(size // 24):
            ro, ri, ra = struct.unpack_from("<QQq", flat, DL + off + i * 24)
            out.append((ro, ri & 0xFFFFFFFF, ri >> 32, ra))
        return out

    rela = relocs(first[SCE["RELA"]], first[SCE["RELASZ"]])
    plt = relocs(first[SCE["JMPREL"]], first[SCE["PLTRELSZ"]])
    return dict(dyn=dyn, first=first, needed=needed, imp_libs=imp_libs,
                syms=syms, rela=rela, plt=plt)


def split_nid(symname):
    """'<nid>#<libid>#<modid>' -> (nid, libid)  (ids use the SCE base64 alphabet)."""
    parts = symname.split("#")
    if len(parts) != 3:
        return None
    return parts[0], SCE_B64.index(parts[1])


# --------------------------------------------------------------- GNU hash
def gnu_hash(name):
    h = 5381
    for c in name.encode():
        h = (h * 33 + c) & 0xFFFFFFFF
    return h


def build_gnu_hash(names_hashed):
    """names_hashed: list of names in symtab order starting at symoffset. 1 bucket."""
    hs = [gnu_hash(n) for n in names_hashed]
    bloom_size, shift = 1, 6
    bloom = 0
    for h in hs:
        bloom |= (1 << (h % 64)) | (1 << ((h >> shift) % 64))
    return hs, bloom_size, shift, bloom


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inp"); ap.add_argument("out")
    ap.add_argument("--names", help="extra candidate symbol names, one per line")
    ap.add_argument("--report")
    ap.add_argument("--soname", default="r6smenu.so")
    a = ap.parse_args()

    raw = open(a.inp, "rb").read()
    flat, ph = read_self(raw)
    m = parse_sce(flat, ph)

    # ---- layout sanity: one uniform (file_offset - vaddr) delta, as the SDK loader assumes
    loads = [p for p in ph if p[0] in (PT_LOAD, PT_SCE_RELRO)]
    deltas = {p[2] - p[3] for p in loads}
    if len(deltas) != 1:
        die("segments do not share a uniform file_offset-vaddr delta: %s" % deltas)
    delta = deltas.pop()
    if ph[0][0] != PT_LOAD or ph[0][2] != delta:
        die("phdr[0] must be the first PT_LOAD (SDK loader uses phdr[0].p_offset)")

    # ---- resolve NIDs by hash
    cands = list(CANDIDATES)
    if a.names:
        cands += [l.strip() for l in open(a.names) if l.strip()]
    by_nid = {nid_of(c): c for c in cands}
    libname = m["imp_libs"]

    imports, exports = [], []
    for i, s in enumerate(m["syms"]):
        if not s["name"] or "#" not in s["name"]:
            continue
        nid, lib = split_nid(s["name"])
        name = by_nid.get(nid)
        rec = dict(old=i, nid=nid, name=name or "unresolved_nid_" + nid, proven=bool(name),
                   lib=libname.get(lib, "?"), size=s["size"], value=s["value"], info=s["info"])
        (exports if s["shndx"] != 0 else imports).append(rec)
    for r in imports:
        if not r["proven"]:
            die("import NID %s (%s) has no hash-proven name; supply --names" % (r["nid"], r["lib"]))

    need_mods = []
    for r in imports:
        if r["lib"] not in need_mods:
            need_mods.append(r["lib"])
    for mod in need_mods:
        if mod not in SONAME_FOR:
            die("no soname mapping for imported module %r" % mod)

    # order exports: module_start, module_stop first (purely cosmetic)
    exports.sort(key=lambda r: (r["name"] not in ("module_start", "module_stop"), r["old"]))
    remap = {}
    newsyms = [dict(name="", info=0, shndx=0, value=0, size=0)]
    for r in imports:
        remap[r["old"]] = len(newsyms)
        newsyms.append(dict(name=r["name"], info=0x12, shndx=0, value=0, size=0))
    symoffset = len(newsyms)
    for r in exports:
        remap[r["old"]] = len(newsyms)
        newsyms.append(dict(name=r["name"], info=0x12, shndx=1, value=r["value"], size=r["size"]))

    # ---- .dynstr
    dynstr = bytearray(b"\0")
    stroff = {}

    def addstr(s):
        if s not in stroff:
            stroff[s] = len(dynstr)
            dynstr.extend(s.encode() + b"\0")
        return stroff[s]

    for s in newsyms:
        if s["name"]:
            addstr(s["name"])
    needed_sonames = [SONAME_FOR[x] for x in need_mods]
    for n in needed_sonames:
        addstr(n)
    addstr(a.soname)

    # ---- relocations (remap symbol indexes; RELATIVE gets sym 0)
    def conv(rel):
        out = []
        for ro, typ, sym, add in rel:
            if typ == R_X86_64_RELATIVE:
                out.append((ro, typ, 0, add))
            elif typ in (R_X86_64_GLOB_DAT, R_X86_64_JMP_SLOT):
                if sym not in remap:
                    die("reloc at RVA %#x references dropped symbol %d" % (ro, sym))
                out.append((ro, typ, remap[sym], 0))
            else:
                die("unsupported reloc type %d at RVA %#x" % (typ, ro))
        return out

    rela_dyn, rela_plt = conv(m["rela"]), conv(m["plt"])

    # ---- tail segment layout. RVA = file offset - delta (uniform delta, see above)
    max_va = max(p[3] + p[6] for p in loads)
    tail_va = (max_va + PAGE - 1) // PAGE * PAGE
    tail_off = tail_va + delta
    body = bytearray()

    def place(blob, align=8):
        while len(body) % align:
            body.append(0)
        o = len(body)
        body.extend(blob)
        return tail_va + o, len(blob)          # (RVA, size)

    dynsym_b = b"".join(struct.pack("<IBBHQQ", addstr(s["name"]) if s["name"] else 0,
                                    s["info"], 0, s["shndx"], s["value"], s["size"]) for s in newsyms)
    hs, bsz, shift, bloom = build_gnu_hash([s["name"] for s in newsyms[symoffset:]])
    gh = struct.pack("<IIII", 1, symoffset, bsz, shift) + struct.pack("<Q", bloom) + struct.pack("<I", symoffset)
    for i, h in enumerate(hs):
        gh += struct.pack("<I", (h & ~1) | (1 if i == len(hs) - 1 else 0))

    def relab(rel):
        return b"".join(struct.pack("<QQq", ro, (sym << 32) | typ, add) for ro, typ, sym, add in rel)

    dynsym_va, dynsym_sz = place(dynsym_b)
    dynstr_va, dynstr_sz = place(bytes(dynstr), 1)
    gh_va, gh_sz = place(gh)
    reld_va, reld_sz = place(relab(rela_dyn))
    relp_va, relp_sz = place(relab(rela_plt))

    f = m["first"]
    dyn = [(DT["NEEDED"], addstr(n)) for n in needed_sonames]
    dyn += [(DT["SONAME"], addstr(a.soname)),
            (DT["GNU_HASH"], gh_va), (DT["STRTAB"], dynstr_va), (DT["SYMTAB"], dynsym_va),
            (DT["STRSZ"], dynstr_sz), (DT["SYMENT"], 24),
            (DT["RELA"], reld_va), (DT["RELASZ"], reld_sz), (DT["RELAENT"], 24),
            (DT["JMPREL"], relp_va), (DT["PLTRELSZ"], relp_sz), (DT["PLTREL"], DT["RELA"]),
            (DT["PLTGOT"], f[SCE["PLTGOT"]])]
    if DT["INIT_ARRAY"] in f:
        dyn += [(DT["INIT_ARRAY"], f[DT["INIT_ARRAY"]]), (DT["INIT_ARRAYSZ"], f[DT["INIT_ARRAYSZ"]])]
    dyn.append((DT["NULL"], 0))
    # addstr() above may have grown dynstr after it was placed -> guard
    dynamic_va, dynamic_sz = place(b"".join(struct.pack("<qQ", t, v) for t, v in dyn), 16)
    if len(dynstr) != dynstr_sz:
        die("internal: dynstr grew after placement")
    tail_sz = len(body)

    # ---- file image: original bytes up to the end of the last loaded file range, then tail
    last_file_end = max(p[2] + p[5] for p in loads)
    if last_file_end > tail_off:
        die("internal: tail overlaps existing file data")
    img = bytearray(flat[:last_file_end])
    img.extend(b"\0" * (tail_off - len(img)))
    img.extend(body)

    # section headers (needed: SDK loader reads relocations from SHT_RELA sections)
    shstr = bytearray(b"\0"); shoff_names = {}

    def sname(s):
        shoff_names[s] = len(shstr); shstr.extend(s.encode() + b"\0")

    for s in (".text", ".dynsym", ".dynstr", ".gnu.hash", ".rela.dyn", ".rela.plt", ".dynamic", ".shstrtab"):
        sname(s)
    shstr_off = len(img); img.extend(shstr)
    while len(img) % 8:
        img.append(0)
    sh_off = len(img)
    t0 = ph[0]

    def sh(name, typ, flags, va, size, link=0, info=0, align=8, ent=0, off=None):
        return struct.pack("<IIQQQQIIQQ", shoff_names.get(name, 0) if name else 0, typ, flags, va,
                           (va + delta) if off is None else off, size, link, info, align, ent)

    shdrs = [b"\0" * 64,
             sh(".text", SHT["PROGBITS"], 6, t0[3], t0[5], align=16),
             sh(".dynsym", SHT["DYNSYM"], 2, dynsym_va, dynsym_sz, link=3, info=1, ent=24),
             sh(".dynstr", SHT["STRTAB"], 2, dynstr_va, dynstr_sz, align=1),
             sh(".gnu.hash", SHT["GNU_HASH"], 2, gh_va, gh_sz, link=2),
             sh(".rela.dyn", SHT["RELA"], 2, reld_va, reld_sz, link=2, ent=24),
             sh(".rela.plt", SHT["RELA"], 2, relp_va, relp_sz, link=2, ent=24),
             sh(".dynamic", SHT["DYNAMIC"], 3, dynamic_va, dynamic_sz, link=3, align=16, ent=16),
             sh(".shstrtab", SHT["STRTAB"], 0, 0, len(shstr), align=1, off=shstr_off)]
    # .text section spans LOAD0 : fix its file offset to phdr[0].p_offset
    shdrs[1] = struct.pack("<IIQQQQIIQQ", shoff_names[".text"], SHT["PROGBITS"], 6, t0[3], t0[2], t0[5], 0, 0, 16, 0)
    img.extend(b"".join(shdrs))

    # ---- program headers (order matters: phdr[0] = first PT_LOAD, see SDK rtld_so.c)
    def phdr(t, fl, o, va, fs, ms, al):
        return struct.pack("<IIQQQQQQ", t, fl, o, va, va, fs, ms, al)

    eh = next((p for p in ph if p[0] == PT_GNU_EH_FRAME), None)
    plist = []
    for p in ph:
        if p[0] == PT_LOAD:
            plist.append(phdr(PT_LOAD, p[1], p[2], p[3], p[5], p[6], PAGE))
        elif p[0] == PT_SCE_RELRO:
            plist.append(phdr(PT_LOAD, PF_R, p[2], p[3], p[5], p[6], PAGE))
    plist.append(phdr(PT_LOAD, PF_R, tail_off, tail_va, tail_sz, tail_sz, PAGE))
    plist.append(phdr(PT_DYNAMIC, PF_R | PF_W, dynamic_va + delta, dynamic_va, dynamic_sz, dynamic_sz, 8))
    if eh:
        plist.append(phdr(PT_GNU_EH_FRAME, PF_R, eh[2], eh[3], eh[5], eh[6], 4))
    plist.append(phdr(PT_GNU_STACK, PF_R | PF_W, 0, 0, 0, 0, 16))
    if 64 + 56 * len(plist) > PAGE:
        die("program headers overflow the header page")
    img[64:64 + 56 * len(plist)] = b"".join(plist)
    # zero anything left of the old phdr table
    old_end = 64 + 56 * len(ph)
    new_end = 64 + 56 * len(plist)
    if old_end > new_end:
        img[new_end:old_end] = b"\0" * (old_end - new_end)

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    img[:64] = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, 0x3E, 1, 0, 64, sh_off, 0, 64, 56,
                           len(plist), 64, len(shdrs), len(shdrs) - 1)
    open(a.out, "wb").write(img)

    rep = dict(
        input=dict(file=a.inp, size=len(raw)),
        units=dict(rva="virtual address relative to module base", file_offset="byte offset in file"),
        delta_file_offset_minus_rva=delta,
        tail=dict(rva=tail_va, file_offset=tail_off, size=tail_sz),
        imports=[dict(name=r["name"], nid=r["nid"], lib=r["lib"], hash_proven=r["proven"]) for r in imports],
        exports=[dict(name=r["name"], nid=r["nid"], rva=r["value"], size=r["size"], hash_proven=r["proven"]) for r in exports],
        needed=needed_sonames, relocs=dict(rela_dyn=len(rela_dyn), rela_plt=len(rela_plt)),
        unresolved=[r["nid"] for r in exports if not r["proven"]],
        output=dict(file=a.out, size=len(img)))
    if a.report:
        json.dump(rep, open(a.report, "w"), indent=2)
    print("wrote %s (%d bytes); imports=%d exports=%d unresolved exports=%d"
          % (a.out, len(img), len(imports), len(exports), len(rep["unresolved"])))
    for r in rep["exports"]:
        print("  export %-28s RVA %#x size %#x %s" % (r["name"], r["rva"], r["size"],
              "" if r["hash_proven"] else "(name UNKNOWN)"))


if __name__ == "__main__":
    main()
