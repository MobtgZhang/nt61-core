#!/usr/bin/env python3
"""Run original AMD64 SP1 RtlVirtualUnwind on source-generated metadata.

Leaf API observations only, not Windows exception dispatch or application tests.
Original instructions stay in memory; fixtures contain only our input/output.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

import pefile
import unicorn as u
from unicorn import x86_const as x
from sp1_reference import FOUNDATION, ROOT

BASE, DATA, STACK, STOP = 0x30000000, 0x2000000, 0x2010000, 0x203f000
CONTEXT, HANDLER, FRAME, POINTERS = DATA, DATA+0x1000, DATA+0x1010, DATA+0x1100
SP = STACK+0x1000


def inputs():
    cases = []
    def case(name, codes=b'', prolog=16, pc=32, frame=0, flags=0, kind=0, code=None):
        info = bytes([1+(flags<<3), prolog, len(codes)//2, frame])+codes
        info += bytes((-len(info)) % 4)
        if flags & 3:
            info += struct.pack('<II', 0x1800, 0x12345678)
        cases.append(dict(name=name, pc=pc, code=(code or bytes([0x90])*128).hex(),
                          info=info.hex(), kind=kind))
    for pc in [0,1,16,32]: case(f'empty-{pc}',pc=pc)
    for reg in [3,5,6,7,12,13,14,15]:
        for pc in [0,1,2,32]:
            case(f'push-{reg}-{pc}',bytes([1,reg<<4]),pc=pc)
    for n in [0,1,7,15]:
        for pc in [0,3,4,32]:
            case(f'alloc-small-{n}-{pc}',bytes([4,2+(n<<4)]),pc=pc)
    for amount in [0x80,0x1000,0x12340]:
        case(f'alloc-large0-{amount}',bytes([4,1])+struct.pack('<H',amount//8))
        case(f'alloc-large1-{amount}',bytes([7,0x11])+struct.pack('<I',amount))
    for reg in [3,5,6,7,12,13,14,15]:
        case(f'save-{reg}',bytes([4,4+(reg<<4)])+struct.pack('<H',12))
        case(f'save-far-{reg}',bytes([7,5+(reg<<4)])+struct.pack('<I',0x98))
    for reg in [6,7,8,15]:
        case(f'xmm-{reg}',bytes([4,8+(reg<<4)])+struct.pack('<H',10))
        case(f'xmm-far-{reg}',bytes([7,9+(reg<<4)])+struct.pack('<I',0xb0))
    # push rbp; sub rsp,32; lea rbp,[rsp+16]. Code offsets are post-instruction.
    codes=bytes([9,3,5,0x32,1,0x50])
    for pc in [0,1,4,5,8,9,16,32]:
        case(f'frame-{pc}',codes,frame=0x15,pc=pc)
    for flags in [1,2,3]:
        for kind in [0,1,2,3]:
            for pc in [0,32]:
                case(f'handler-{flags}-{kind}-{pc}',bytes([4,0x32]),flags=flags,kind=kind,pc=pc)
    for error in [0,1]: case(f'machine-{error}',bytes([1,10+(error<<4)]))
    for adjustment,asm in [(8,bytes.fromhex('4883c408')),(0x180,bytes.fromhex('4881c480010000'))]:
        for tail in [bytes.fromhex('c3'),bytes.fromhex('f3c3'),bytes.fromhex('5b415cc3')]:
            case(f'epilog-{adjustment}-{tail.hex()}',bytes([4,2+((adjustment//8-1)<<4)]) if adjustment<=128 else bytes([7,1])+struct.pack('<H',adjustment//8),
                 pc=32,code=bytes([0x90])*32+asm+tail+bytes([0x90])*16)
    case('epilog-frame',codes,frame=0x15,pc=32,
         code=bytes([0x90])*32+bytes.fromhex('488d65f05dc3')+bytes([0x90])*16)
    # Frame-register epilogs, including high registers, SIB and both displacements.
    for reg in [3,5,6,7,12,13,14,15]:
        for wide in [False,True]:
            rex=0x49 if reg>=8 else 0x48
            modrm=(0xa0 if wide else 0x60)+(reg&7)
            lea=bytes([rex,0x8d,modrm])
            if reg&7==4: lea+=bytes([0x24])
            lea+=struct.pack('<i' if wide else '<b',-16)
            pop=bytes([0x41,0x58+(reg&7)]) if reg>=8 else bytes([0x58+reg])
            body=bytes([0x90])*32+lea+pop+bytes([0xc3])+bytes([0x90])*16
            for pc in [32,32+len(lea),32+len(lea)+len(pop)]:
                case(f'epilog-fpreg-{reg}-{int(wide)}-{pc}',bytes([9,3,5,0x32,1,reg<<4]),
                     frame=0x10+reg,pc=pc,code=body)
                cases[-1]['registers']={str(reg):SP+0x100}
    # A sequence beginning like an epilog but followed by ordinary code is body.
    case('body-incomplete-epilog',bytes([4,0x32]),pc=32,
         code=bytes([0x90])*32+bytes.fromhex('4883c4205b90')+bytes([0x90])*32)
    # A secondary record chaining into a primary allocation and pushed RBX.
    case('chain',bytes([8,0x70]),flags=4)
    cases[-1]['info'] += struct.pack('<III',0x1000,0x1080,0x2200).hex()
    cases[-1]['extra_info'] = bytes([1,4,2,0,4,0x32,1,0x30]).hex()
    return cases


def context(pc):
    b=bytearray([0xa5])*1232
    struct.pack_into('<I',b,0x30,0x10000f)
    for reg in range(16): struct.pack_into('<Q',b,0x78+reg*8,0x100000000+reg*0x1000)
    struct.pack_into('<Q',b,0x98,SP)
    struct.pack_into('<Q',b,0xa0,SP+0x100)
    struct.pack_into('<Q',b,0xf8,BASE+0x1000+pc)
    return bytes(b)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=ROOT/'reports/sp1-unwind-reference.json')
    parser.add_argument('--fixture',type=Path,default=ROOT/'scripts/fixtures/sp1-unwind.json')
    args=parser.parse_args()
    baseline=json.loads((ROOT/'reports/sp1-foundation-reference.json').read_text())
    record=baseline['images']['x64']['ntdll.dll']
    raw=(FOUNDATION/record['path']).read_bytes()
    if hashlib.sha256(raw).hexdigest()!=record['sha256']: raise ValueError('NTDLL digest changed')
    pe=pefile.PE(data=raw)
    b=pe.OPTIONAL_HEADER.ImageBase
    mapped=pe.get_memory_mapped_image()
    entry=b+next(e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'RtlVirtualUnwind')
    results=[]
    for c in inputs():
        cpu=u.Uc(u.UC_ARCH_X86,u.UC_MODE_64)
        cpu.mem_map(b,(len(mapped)+4095)&~4095);cpu.mem_write(b,mapped)
        cpu.mem_map(BASE,0x10000);cpu.mem_map(DATA,0x40000)
        cpu.mem_write(BASE+0x1000,bytes.fromhex(c['code']))
        cpu.mem_write(BASE+0x2000,struct.pack('<III',0x1000,0x1080,0x2100))
        cpu.mem_write(BASE+0x2100,bytes.fromhex(c['info']))
        if 'extra_info' in c: cpu.mem_write(BASE+0x2200,bytes.fromhex(c['extra_info']))
        initial=bytearray(context(c['pc']))
        for reg,v in c.get('registers',{}).items(): struct.pack_into('<Q',initial,0x78+int(reg)*8,v)
        initial=bytes(initial)
        cpu.mem_write(CONTEXT,initial)
        cpu.mem_write(HANDLER,bytes([0xa5])*0x300)
        stack=b''.join(struct.pack('<Q',0x6100000000000000+i) for i in range(0x4000))
        cpu.mem_write(STACK,stack)
        # Use a distinct host call stack below the simulated caller stack.
        callsp=DATA+0xf008
        cpu.mem_write(callsp,struct.pack('<QQQQQQQQQ',STOP,0,0,0,0,CONTEXT,HANDLER,FRAME,POINTERS))
        for reg,value in [(x.UC_X86_REG_RSP,callsp),(x.UC_X86_REG_RCX,c['kind']),
                          (x.UC_X86_REG_RDX,BASE),(x.UC_X86_REG_R8,BASE+0x1000+c['pc']),
                          (x.UC_X86_REG_R9,BASE+0x2000)]: cpu.reg_write(reg,value)
        try: cpu.emu_start(entry,STOP,count=200000)
        except u.UcError as error: raise RuntimeError(c['name']+' '+str(error)+f' at {cpu.reg_read(x.UC_X86_REG_RIP):x}') from error
        if cpu.reg_read(x.UC_X86_REG_RIP)!=STOP: raise RuntimeError('did not return: '+c['name'])
        results.append(dict(c,initial=initial.hex(),result=cpu.reg_read(x.UC_X86_REG_RAX),
                            context=bytes(cpu.mem_read(CONTEXT,1232)).hex(),
                            handler=int.from_bytes(cpu.mem_read(HANDLER,8),'little'),
                            frame=int.from_bytes(cpu.mem_read(FRAME,8),'little'),
                            pointers=bytes(cpu.mem_read(POINTERS,256)).hex()))
    args.fixture.write_text(json.dumps(results,indent=2)+'\n')
    columns=['name','pc','kind','code','info','extra_info','initial','result','context','handler','frame','pointers']
    tsv=args.fixture.with_suffix('.tsv')
    tsv.write_text('# '+' '.join(columns)+'\n'+'\n'.join(
        '\t'.join(str(c.get(key,'-')) for key in columns) for c in results)+'\n')
    args.output.write_text(json.dumps(dict(scope=__doc__,iso_sha256=baseline['iso']['sha256'],
        ntdll_sha256=record['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        fixture_sha256=hashlib.sha256(args.fixture.read_bytes()).hexdigest(),cases=len(results),
        replay_sha256=hashlib.sha256(tsv.read_bytes()).hexdigest(),
        native_windows_dispatch_verified=False),indent=2)+'\n')
    print(len(results),'original SP1 AMD64 unwind leaf observations')


if __name__=='__main__': main()
