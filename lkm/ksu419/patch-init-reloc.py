#!/usr/bin/env python3
"""Move the __this_module.init relocation from 0x170 to 0x178.

The device kernel's struct module places init at 0x178 (confirmed by the
.gnu.linkonce.this_module relocations in /vendor/lib/modules/*.ko: init at
0x178, exit at 0x310, sizeof 0x340). The bundled kheaders layout puts init
at 0x170 while keeping exit at 0x310.

With the relocation at 0x170 the kernel sees mod->init == NULL at its real
0x178 offset, skips module init completely, and marks the module live with
nothing initialised (no params beyond defaults, no hooks).
"""
import struct
import sys

if len(sys.argv) != 2:
    sys.exit("usage: patch-init-reloc.py <module.ko>")

path = sys.argv[1]
d = bytearray(open(path, "rb").read())

if d[:4] != b"\x7fELF" or d[4] != 2 or d[5] != 1:
    sys.exit("not a ELF64 little-endian file")

e_shoff = struct.unpack_from("<Q", d, 0x28)[0]
e_shentsize = struct.unpack_from("<H", d, 0x3A)[0]
e_shnum = struct.unpack_from("<H", d, 0x3C)[0]
e_shstrndx = struct.unpack_from("<H", d, 0x3E)[0]


def sh(i):
    return struct.unpack_from("<IIQQQQIIQQ", d, e_shoff + i * e_shentsize)


shstr = sh(e_shstrndx)
shstr_off = shstr[4]


def secname(off):
    end = d.index(b"\0", shstr_off + off)
    return d[shstr_off + off:end].decode()


symtab = None
rela = None
for i in range(e_shnum):
    s = sh(i)
    name = secname(s[0])
    if s[1] == 2 and symtab is None:
        symtab = s
    if name == ".rela.gnu.linkonce.this_module":
        rela = (i, s)

if symtab is None or rela is None:
    sys.exit("missing symtab or .rela.gnu.linkonce.this_module")

symstr = sh(symtab[6])
symstr_off = symstr[4]


def symname(idx):
    o = symtab[4] + idx * 24
    st_name = struct.unpack_from("<I", d, o)[0]
    end = d.index(b"\0", symstr_off + st_name)
    return d[symstr_off + st_name:end].decode()


idx, s = rela
off, size, entsize = s[4], s[5], s[9]
if entsize != 24:
    sys.exit(f"unexpected relocation entry size {entsize}")

found_init = False
found_exit = False
already_patched = False
for p in range(off, off + size, entsize):
    r_offset, r_info, r_addend = struct.unpack_from("<QQq", d, p)
    name = symname(r_info >> 32)
    if name == "init_module":
        if r_offset == 0x178:
            already_patched = True
        elif r_offset == 0x170:
            struct.pack_into("<Q", d, p, 0x178)
            found_init = True
        else:
            sys.exit(f"init_module relocation at unexpected offset {r_offset:#x}")
    elif name == "cleanup_module":
        if r_offset != 0x310:
            sys.exit(f"cleanup_module relocation at unexpected offset {r_offset:#x}")
        found_exit = True

if not (found_init or already_patched):
    sys.exit("init_module relocation not found")
if not found_exit:
    sys.exit("cleanup_module relocation not found")

if found_init:
    open(path, "wb").write(d)
print(f"patched __this_module.init relocation -> 0x178 ({'moved' if found_init else 'already ok'})")
