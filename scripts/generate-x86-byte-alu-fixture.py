#!/usr/bin/env python3
"""Observe x86 80 /0../7 imm8 instruction results with Unicorn's CPU model.

ISA-only evidence; this is not an original Windows API differential.
"""
from pathlib import Path
import unicorn as u
from unicorn import x86_const as x

ROOT = Path(__file__).resolve().parents[1]


def main():
    rows = ['# mode rex field operation left immediate carry result flags mask']
    for mode, rex in [('x86',False),('x64',False),('x64',True)]:
        cpu = u.Uc(u.UC_ARCH_X86,u.UC_MODE_64 if mode=='x64' else u.UC_MODE_32)
        cpu.mem_map(0x1000,4096)
        names=['RAX','RCX','RDX','RBX','RSP','RBP','RSI','RDI'] if mode=='x64' else ['EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI']
        for field in range(8):
            high = not rex and field>=4
            reg = getattr(x,'UC_X86_REG_'+names[field-4 if high else field])
            shift = 8 if high else 0
            for operation in range(8):
                instruction=(b'\x40' if rex else b'')+bytes([0x80,0xc0+(operation<<3)+field,0])
                for left, immediate in [(0,0),(0,255),(0x7f,1),(0x80,0xff),(0xff,1),(0x55,0xaa),(0x0f,1),(0x10,1)]:
                    cpu.mem_write(0x1000,instruction[:-1]+bytes([immediate]))
                    cpu.ctl_remove_cache(0x1000,0x1000+len(instruction))
                    for carry in [0,1]:
                        initial=0x123456789abcdef0 if mode=='x64' else 0x9abcdef0
                        initial=(initial & ~(255<<shift)) | (left<<shift)
                        cpu.reg_write(reg,initial)
                        cpu.reg_write(x.UC_X86_REG_EFLAGS,0x202+carry)
                        cpu.emu_start(0x1000,0x1000+len(instruction),count=1)
                        flags=cpu.reg_read(x.UC_X86_REG_EFLAGS)
                        mask=0x8c5 if operation in [1,4,6] else 0x8d5
                        rows.append(f'{mode}\t{int(rex)}\t{field}\t{operation}\t{left}\t{immediate}\t{carry}\t{cpu.reg_read(reg):x}\t{flags & mask:x}\t{mask:x}')
    (ROOT/'scripts/fixtures/x86-byte-alu.tsv').write_text('\n'.join(rows)+'\n')
    print(len(rows)-1,'ISA observations (not Windows API observations)')


if __name__=='__main__':
    main()
