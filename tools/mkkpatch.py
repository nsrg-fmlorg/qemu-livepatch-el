#!/usr/bin/env python3
#
# Link the replacement functions of a live patch into the ELF that
# libcare-ctl loads into a running process.
#
# LibcarePlus makes its patches from the difference between the assembly
# gcc writes for the original and for the patched source, and from a link of
# the whole program.  qemu-kvm on EL9 and EL10 is built by clang with LTO,
# where there is no assembly per source file and no way to link the same
# program again.  So this takes ordinary objects of the patched source files
# and keeps from them the functions to replace and what only they need; every
# other reference is bound to the address the symbol has in the distributed
# binary, read from its debuginfo.
#
# What libcare-ctl expects of the file is in kpatch_elf.c and arch_elf.c of
# LibcarePlus (9ce8b55): sections that are not SHT_NOBITS are copied into the
# process as they lie in the file, SHT_NOBITS sections stand for the original
# binary (sh_addr plus the load offset), a symbol is its st_value plus the
# sh_addr of its section, and an undefined global symbol is looked up in the
# shared libraries and reached through a jump table.
#

import argparse
import struct
import sys

# Section types, flags, symbol fields and relocation types: System V ABI,
# gABI chapter 4 and the x86-64 psABI table 4.9.
SHT_NULL, SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_RELA = 0, 1, 2, 3, 4
SHT_NOBITS = 8
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR, SHF_INFO_LINK = 1, 2, 4, 0x40
SHF_TLS = 0x400
SHN_UNDEF, SHN_ABS, SHN_COMMON = 0, 0xfff1, 0xfff2
STB_LOCAL, STB_GLOBAL, STB_WEAK = 0, 1, 2
STT_NOTYPE, STT_OBJECT, STT_FUNC, STT_SECTION, STT_FILE = 0, 1, 2, 3, 4
R_X86_64_64, R_X86_64_PC32, R_X86_64_PLT32 = 1, 2, 4
R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX = 9, 41, 42
GOT_RELOCS = (R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX)

EHDR = struct.Struct('<16sHHIQQQIHHHHHH')
SHDR = struct.Struct('<IIQQQQIIQQ')
SYM = struct.Struct('<IBBHQQ')
RELA = struct.Struct('<QQq')
KPATCH_INFO = struct.Struct('<QQIIQQI4x')	# struct kpatch_info

ORIG_BASE = 0x10		# sh_addr of .orig; it only has to be non-zero
JMP_LEN = 5			# HUNK_SIZE in arch/x86/arch_patch.c


class Fatal(Exception):
    pass


def cstr(table, off):
    return table[off:table.index(b'\0', off)].decode()


class Section:
    def __init__(self, idx, fields):
        self.idx = idx
        (self.name_off, self.type, self.flags, self.addr, self.offset,
         self.size, self.link, self.info, self.align, self.entsize) = fields
        self.name = None
        self.data = b''
        self.relocs = []


class Symbol:
    def __init__(self, fields):
        (self.name_off, info, self.other, self.shndx, self.value,
         self.size) = fields
        self.bind = info >> 4
        self.type = info & 0xf
        self.name = None


class Elf:
    """As much of a little-endian ELF64 file as is needed here."""

    def __init__(self, path):
        self.path = path
        with open(path, 'rb') as f:
            raw = f.read()
        if raw[:6] != b'\x7fELF\x02\x01':
            raise Fatal('%s: not a little-endian ELF64 file' % path)
        hdr = EHDR.unpack_from(raw, 0)
        shoff, shentsize, shnum, shstrndx = hdr[6], hdr[11], hdr[12], hdr[13]
        if shentsize != SHDR.size or shoff + shnum * SHDR.size > len(raw):
            raise Fatal('%s: bad section header table' % path)
        self.sections = [Section(i, SHDR.unpack_from(raw, shoff + i * SHDR.size))
                         for i in range(shnum)]
        for s in self.sections:
            if s.type != SHT_NOBITS:
                if s.offset + s.size > len(raw):
                    raise Fatal('%s: section %d runs past the file' %
                                (path, s.idx))
                s.data = raw[s.offset:s.offset + s.size]
        names = self.sections[shstrndx].data
        for s in self.sections:
            s.name = cstr(names, s.name_off)
        self.symbols = []
        for s in self.sections:
            if s.type == SHT_SYMTAB:
                strtab = self.sections[s.link].data
                for off in range(0, s.size, SYM.size):
                    sym = Symbol(SYM.unpack_from(s.data, off))
                    sym.name = cstr(strtab, sym.name_off)
                    self.symbols.append(sym)
        for s in self.sections:
            if s.type == SHT_RELA:
                target = self.sections[s.info]
                for off in range(0, s.size, RELA.size):
                    r_offset, r_info, r_addend = RELA.unpack_from(s.data, off)
                    target.relocs.append((r_offset, r_info >> 32,
                                          r_info & 0xffffffff, r_addend))

    def build_id(self):
        for s in self.sections:
            if s.name == '.note.gnu.build-id':
                namesz, descsz, _ = struct.unpack_from('<III', s.data, 0)
                start = 12 + ((namesz + 3) & ~3)
                return s.data[start:start + descsz].hex()
        raise Fatal('%s: no build id' % self.path)


class Original:
    """The symbols of the distributed binary, from its debuginfo."""

    def __init__(self, path):
        self.elf = Elf(path)
        self.by_name = {}
        for sym in self.elf.symbols:
            if sym.type not in (STT_FUNC, STT_OBJECT) or sym.shndx == SHN_UNDEF:
                continue
            self.by_name.setdefault(sym.name, []).append(sym)
            # ThinLTO renames a local symbol it had to make visible to
            # another module to "name.llvm.<hash>".
            base = sym.name.split('.llvm.')[0]
            if base != sym.name:
                self.by_name.setdefault(base, []).append(sym)

    def find(self, name, want_type):
        found = [s for s in self.by_name.get(name, []) if s.type == want_type]
        if len(found) > 1:
            raise Fatal('%s: %d symbols of this name in the original; '
                        'cannot tell which one is meant' % (name, len(found)))
        return found[0] if found else None


class Linker:
    def __init__(self, orig, objs, roots):
        self.orig = orig
        self.objs = objs
        self.roots = roots		# name of new function -> name in original
        self.placed = {}		# (obj, section index) -> offset in image
        self.order = []
        self.image = bytearray()
        self.relocs = []		# (offset, type, symbol key, addend)
        self.orig_syms = {}		# name -> original symbol
        self.lib_syms = {}		# name -> STT_*
        self.report = []
        self.globals = {}
        for obj in objs:
            for sym in obj.symbols:
                if sym.bind != STB_LOCAL and sym.shndx not in (SHN_UNDEF,
                                                               SHN_COMMON):
                    if sym.name in self.globals and sym.bind == STB_GLOBAL:
                        raise Fatal('%s: defined in two objects' % sym.name)
                    self.globals.setdefault(sym.name, (obj, sym))

    def note(self, fmt, *args):
        self.report.append(fmt % args)

    def place(self, obj, shndx):
        """Give a section of an object a place in the image."""
        key = (obj, shndx)
        if key in self.placed:
            return self.placed[key]
        sec = obj.sections[shndx]
        if sec.type != SHT_PROGBITS or not sec.flags & SHF_ALLOC:
            raise Fatal('%s: section %s cannot go into a patch' %
                        (obj.path, sec.name))
        if sec.flags & (SHF_WRITE | SHF_TLS):
            raise Fatal('%s: section %s is writable; the patch has no data '
                        'of its own' % (obj.path, sec.name))
        align = max(sec.align, 1)
        pad = -len(self.image) % align
        fill = b'\xcc' if sec.flags & SHF_EXECINSTR else b'\0'
        self.image += fill * pad
        self.placed[key] = off = len(self.image)
        self.image += sec.data
        self.order.append(key)
        self.note('take  %-40s %#7x +%#x', sec.name, off, sec.size)
        return off

    def only_symbol(self, obj, shndx):
        """The one variable a section holds, as -fdata-sections makes them."""
        found = [sym for sym in obj.symbols
                 if sym.shndx == shndx and sym.type == STT_OBJECT]
        sec = obj.sections[shndx]
        if len(found) != 1 or found[0].value != 0 or found[0].size != sec.size:
            raise Fatal('%s: cannot tell which variable a reference to '
                        'section %s means' % (obj.path, sec.name))
        return found[0]

    def bind_orig(self, name, want_type, size=None):
        sym = self.orig.find(name, want_type)
        if sym is None:
            return None
        if size is not None and sym.size != size:
            raise Fatal('%s: %d bytes here and %d in the original' %
                        (name, size, sym.size))
        if name not in self.orig_syms:
            self.orig_syms[name] = sym
            self.note('orig  %-40s %#9x +%#x%s', sym.name, sym.value, sym.size,
                      ' LOCAL FUNCTION, check how it is called'
                      if sym.bind == STB_LOCAL and sym.type == STT_FUNC else '')
        return ('orig', name)

    def resolve(self, obj, sym, addend, rtype):
        """Where a reference goes: (kind, key, addend to use)."""
        if sym.shndx == SHN_UNDEF:
            if sym.name in self.globals:
                obj, sym = self.globals[sym.name]
            else:
                for want in (STT_FUNC, STT_OBJECT):
                    target = self.bind_orig(sym.name, want)
                    if target:
                        return target + (addend,)
                kind = STT_OBJECT if rtype in GOT_RELOCS else STT_FUNC
                if sym.name not in self.lib_syms:
                    self.lib_syms[sym.name] = kind
                    self.note('lib   %s', sym.name)
                elif self.lib_syms[sym.name] != kind:
                    raise Fatal('%s: used both as a function and as data' %
                                sym.name)
                return ('lib', sym.name, addend)
        if sym.shndx in (SHN_ABS, SHN_COMMON):
            raise Fatal('%s: absolute and common symbols are not handled' %
                        sym.name)

        sec = obj.sections[sym.shndx]
        value = sym.value
        if sym.type == STT_SECTION and sec.flags & SHF_WRITE:
            # A reference to a static variable by way of its section.  The
            # addend of a PC-relative reference is not an offset into the
            # section, so the variable has to be the only one there.
            sym = self.only_symbol(obj, sym.shndx)
            value = 0

        if sec.flags & SHF_EXECINSTR:
            # Static functions are always taken anew: LTO may have changed
            # how the original one is called.  Global ones keep their
            # interface, so the original serves unless it is being replaced.
            if (sym.bind != STB_LOCAL and sym.type == STT_FUNC and
                    sym.name not in self.roots):
                target = self.bind_orig(sym.name, STT_FUNC)
                if target:
                    return target + (addend,)
        elif sec.flags & SHF_WRITE:
            # State belongs to the running process.
            target = self.bind_orig(sym.name, STT_OBJECT, sym.size)
            if target is None:
                raise Fatal('%s: writable, and not in the original' % sym.name)
            return target + (addend,)
        elif sym.type == STT_OBJECT and not sym.name.startswith('.L'):
            # A named constant: use the original when it is the same one,
            # in case something compares addresses.
            found = self.orig.find(sym.name, STT_OBJECT)
            if found is not None and found.size == sym.size:
                return self.bind_orig(sym.name, STT_OBJECT) + (addend,)

        return ('new', None, self.place(obj, sym.shndx) + value + addend)

    def link(self):
        entries = []
        for new_name, orig_name in self.roots.items():
            if new_name not in self.globals:
                found = [(o, s) for o in self.objs for s in o.symbols
                         if s.name == new_name and s.type == STT_FUNC and
                         s.shndx != SHN_UNDEF]
                if len(found) != 1:
                    raise Fatal('%s: defined %d times in the objects' %
                                (new_name, len(found)))
                obj, sym = found[0]
            else:
                obj, sym = self.globals[new_name]
            old = self.orig.find(orig_name, STT_FUNC)
            if old is None:
                raise Fatal('%s: not a function of the original' % orig_name)
            if old.size < JMP_LEN:
                raise Fatal('%s: too short to hold a jump' % orig_name)
            self.orig_syms[orig_name] = old
            off = self.place(obj, sym.shndx) + sym.value
            entries.append((orig_name, old, off, sym.size))
            self.note('patch %-40s %#9x +%#x -> %#x +%#x', old.name, old.value,
                      old.size, off, sym.size)

        # Sections are appended while their relocations are being read.
        done = 0
        while done < len(self.order):
            obj, shndx = self.order[done]
            done += 1
            base = self.placed[(obj, shndx)]
            for r_offset, symidx, rtype, addend in obj.sections[shndx].relocs:
                self.relocate(obj, base + r_offset, obj.symbols[symidx],
                              rtype, addend)
        return entries

    def relocate(self, obj, where, sym, rtype, addend):
        if rtype not in (R_X86_64_64, R_X86_64_PC32, R_X86_64_PLT32) + GOT_RELOCS:
            raise Fatal('%s: relocation type %d against %s is not handled' %
                        (obj.path, rtype, sym.name))
        kind, key, addend = self.resolve(obj, sym, addend, rtype)
        if rtype == R_X86_64_PLT32:
            rtype = R_X86_64_PC32
        if rtype in GOT_RELOCS and kind != 'lib':
            # There is no GOT entry for an address that is known when the
            # patch is loaded: turn "mov sym@GOTPCREL(%rip), reg" into
            # "lea sym(%rip), reg".
            if where < 2 or self.image[where - 2] != 0x8b:
                raise Fatal('%s: GOT reference to %s is not a mov' %
                            (obj.path, sym.name))
            self.image[where - 2] = 0x8d
            rtype = R_X86_64_PC32
        if kind == 'lib' and rtype == R_X86_64_PC32 and \
                self.lib_syms[key] != STT_FUNC:
            raise Fatal('%s: direct reference to data of a library' % key)
        self.relocs.append((where, rtype, (kind, key), addend))


def align_up(n, a):
    return (n + a - 1) & ~(a - 1)


def write_elf(path, linker, entries):
    """Lay the file out the way kpatch_resolve() will read it."""
    shstr = bytearray(b'\0')
    strtab = bytearray(b'\0')
    kstr = bytearray()

    def add(table, s):
        off = len(table)
        table.extend(s.encode() + b'\0')
        return off

    names = ['', '.kpatch.text', '.kpatch.info', '.kpatch.strtab', '.orig',
             '.rela.kpatch.text', '.rela.kpatch.info', '.symtab', '.strtab',
             '.shstrtab']
    TEXT, INFO, KSTR, ORIG, RELA_TEXT, RELA_INFO, SYMTAB, STRTAB, SHSTR = \
        range(1, 10)
    name_off = [add(shstr, n) if n else 0 for n in names]

    # Symbols: locals first (gABI: sh_info is the index of the first
    # non-local one).
    syms = [(0, 0, 0, 0, 0, 0)]
    index = {}
    for shndx, key in ((TEXT, 'text'), (KSTR, 'kstr')):
        index[key] = len(syms)
        syms.append((0, STT_SECTION, 0, shndx, 0, 0))
    for name, sym in sorted(linker.orig_syms.items()):
        index[('orig', name)] = len(syms)
        syms.append((add(strtab, sym.name), sym.type, 0, ORIG,
                     sym.value - ORIG_BASE, sym.size))
    first_global = len(syms)
    for name, stt in sorted(linker.lib_syms.items()):
        index[('lib', name)] = len(syms)
        syms.append((add(strtab, name), (STB_GLOBAL << 4) | stt, 0, SHN_UNDEF,
                     0, 0))

    def rela(where, rtype, target, addend):
        kind = target[0]
        symidx = index['text'] if kind == 'new' else index[target]
        return RELA.pack(where, (symidx << 32) | rtype, addend)

    rela_text = b''.join(rela(*r) for r in linker.relocs)

    info = bytearray()
    rela_info = bytearray()
    for name, old, off, size in entries:
        base = len(info)
        info += KPATCH_INFO.pack(0, 0, old.size, size, 0, 0, 0)
        rela_info += RELA.pack(base, (index[('orig', name)] << 32) |
                               R_X86_64_64, 0)
        rela_info += RELA.pack(base + 8, (index['text'] << 32) | R_X86_64_64,
                               off)
        rela_info += RELA.pack(base + 24, (index['kstr'] << 32) | R_X86_64_64,
                               add(kstr, name + '.kpatch'))

    # object_unapply_patch() reads the entries back from the process and
    # stops at one that is all zero (is_end_info() in kpatch_file.h).
    info += KPATCH_INFO.pack(0, 0, 0, 0, 0, 0, 0)

    symtab = b''.join(SYM.pack(*s) for s in syms)

    # name, type, flags, addr, data, link, info, align, entsize
    layout = [
        (TEXT, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0, bytes(linker.image),
         0, 0, 64, 0),
        (INFO, SHT_PROGBITS, SHF_ALLOC, 0, bytes(info), 0, 0, 8, 0),
        (KSTR, SHT_PROGBITS, SHF_ALLOC, 0, bytes(kstr), 0, 0, 1, 0),
        (ORIG, SHT_NOBITS, SHF_ALLOC, ORIG_BASE, b'', 0, 0, 1, 0),
        (RELA_TEXT, SHT_RELA, SHF_INFO_LINK, 0, rela_text, SYMTAB, TEXT, 8,
         RELA.size),
        (RELA_INFO, SHT_RELA, SHF_INFO_LINK, 0, bytes(rela_info), SYMTAB, INFO,
         8, RELA.size),
        (SYMTAB, SHT_SYMTAB, 0, 0, symtab, STRTAB, first_global, 8, SYM.size),
        (STRTAB, SHT_STRTAB, 0, 0, bytes(strtab), 0, 0, 1, 0),
        (SHSTR, SHT_STRTAB, 0, 0, bytes(shstr), 0, 0, 1, 0),
    ]

    out = bytearray(EHDR.size)
    shdrs = [SHDR.pack(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    for idx, stype, flags, addr, data, link, sinfo, align, entsize in layout:
        out += b'\0' * (align_up(len(out), align) - len(out))
        shdrs.append(SHDR.pack(name_off[idx], stype, flags, addr, len(out),
                               len(data), link, sinfo, align, entsize))
        out += data
    out += b'\0' * (align_up(len(out), 8) - len(out))
    shoff = len(out)
    out += b''.join(shdrs)
    ident = b'\x7fELF\x02\x01\x01' + b'\0' * 9
    # ET_REL (1), EM_X86_64 (62)
    EHDR.pack_into(out, 0, ident, 1, 62, 1, 0, 0, shoff, 0, EHDR.size, 0, 0,
                   SHDR.size, len(shdrs), SHSTR)
    with open(path, 'wb') as f:
        f.write(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--debuginfo', required=True,
                    help='debuginfo of the binary to patch')
    ap.add_argument('--replace', action='append', required=True,
                    metavar='FUNC[=ORIGINAL]',
                    help='function to replace, and its name in the original '
                    'when that differs')
    ap.add_argument('--report', help='write what was done to this file')
    ap.add_argument('-o', '--output', required=True)
    ap.add_argument('objects', nargs='+')
    args = ap.parse_args()

    try:
        roots = {}
        for spec in args.replace:
            new, _, old = spec.partition('=')
            roots[new] = old or new
        linker = Linker(Original(args.debuginfo),
                        [Elf(p) for p in args.objects], roots)
        entries = linker.link()
        write_elf(args.output, linker, entries)
    except Fatal as e:
        sys.exit('mkkpatch: %s' % e)
    if args.report:
        with open(args.report, 'w') as f:
            f.write('\n'.join(linker.report) + '\n')
    print('%s: %d functions, %d bytes of code and constants, %d relocations'
          % (args.output, len(entries), len(linker.image), len(linker.relocs)))


if __name__ == '__main__':
    main()
