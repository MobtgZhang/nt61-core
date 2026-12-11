#!/usr/bin/env python3
"""Observe original SP1 RtlCaptureContext instructions under a fixed CPU state.

This is a leaf-function differential, not Windows exception dispatch. Segment
selectors in this isolated CPU are zero and are normalized by the guest replay.
Only observations and hashes are saved; no original machine code is emitted.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

import pefile
import unicorn as u
from unicorn import x86_const as x
from sp1_reference import FOUNDATION, ROOT

DATA, STACK, FRAME, STOP = 0x02000000, 0x02010000, 0x02010400, 0x0201f000


def capture(arch, baseline):
    x64 = arch == 'x64'
    record = baseline['images'][arch]['ntdll.dll']
    raw = (FOUNDATION / record['path']).read_bytes()
    if hashlib.sha256(raw).hexdigest() != record['sha256']:
        raise ValueError('original NTDLL digest mismatch')
    pe = pefile.PE(data=raw)
    base, mapped = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    entry = base + next(e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols
                        if e.name == b'RtlCaptureContext')
    results = []
    for seed in range(4):
        uc = u.Uc(u.UC_ARCH_X86, u.UC_MODE_64 if x64 else u.UC_MODE_32)
        uc.mem_map(base, (len(mapped) + 4095) & ~4095)
        uc.mem_write(base, mapped)
        uc.mem_map(DATA, 0x20000)
        names = ['RAX','RCX','RDX','RBX','RSP','RBP','RSI','RDI',
                 'R8','R9','R10','R11','R12','R13','R14','R15'] if x64 else [
                     'EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI']
        regs = [0x11110000 + seed * 0x100000 + i * 0x111 for i in range(len(names))]
        sp = STACK + (8 if x64 else 0)
        regs[4] = sp
        if x64:
            regs[1] = DATA
            uc.mem_write(sp, struct.pack('<Q', STOP) + bytes(64))
        else:
            regs[5] = FRAME
            uc.mem_write(sp, struct.pack('<II', STOP, DATA))
            uc.mem_write(FRAME, struct.pack('<II', 0x11223344, 0x55667788))
        for name, value in zip(names, regs):
            uc.reg_write(getattr(x, 'UC_X86_REG_' + name), value)
        flags = [0x202, 0x246, 0x603, 0x293][seed]
        mxcsr = [0x1f80, 0x3f80, 0x5f80, 0x7f80][seed]
        fpcw = [0x37f, 0x27f, 0xb7f, 0xf7f][seed]
        status = (seed * 2) << 11
        empty = 0xff if seed == 0 else 0xf0
        tag = sum((3 if empty & (1 << i) else 0) << (i*2) for i in range(8))
        fip, fdp, fop = 0x123456789 if seed else 0, 0x234567890 if seed else 0, 0x123 if seed else 0
        for reg, value in [(x.UC_X86_REG_EFLAGS, flags), (x.UC_X86_REG_MXCSR, mxcsr),
                           (x.UC_X86_REG_FPCW, fpcw), (x.UC_X86_REG_FPSW, status),
                           (x.UC_X86_REG_FPTAG, tag), (x.UC_X86_REG_FIP, fip),
                           (x.UC_X86_REG_FDP, fdp), (x.UC_X86_REG_FOP, fop)]:
            uc.reg_write(reg, value)
        for i in range(8):
            uc.reg_write(getattr(x, 'UC_X86_REG_FP'+str(i)), (0x8000000000000000+i, 0x3fff+i))
        for i in range(16 if x64 else 8):
            uc.reg_write(getattr(x, 'UC_X86_REG_XMM'+str(i)),
                         int.from_bytes(bytes([seed*16+i+1])*16, 'little'))
        uc.mem_write(DATA, b'\xa5'*1232)
        uc.emu_start(entry, STOP, count=10000)
        if uc.reg_read(x.UC_X86_REG_RIP if x64 else x.UC_X86_REG_EIP) != STOP:
            raise RuntimeError('capture did not return')
        results.append(dict(seed=seed, regs=regs, flags=flags, mxcsr=mxcsr,
                            fpcw=fpcw, status=status, empty=empty, fip=fip, fdp=fdp, fop=fop,
                            output=bytes(uc.mem_read(DATA, 1232 if x64 else 716)).hex(),
                            post_regs=[uc.reg_read(getattr(x,'UC_X86_REG_'+n)) for n in names]))
    return dict(ntdll_sha256=record['sha256'], cases=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT/'reports/sp1-context-reference.json')
    parser.add_argument('--fixture', type=Path, default=ROOT/'scripts/fixtures/sp1-context.tsv')
    parser.add_argument('--native-results', type=Path, required=True,
                        help='completed snapshot-only capture-sp1-memory.py results using sp1-context.cs')
    args = parser.parse_args()
    baseline = json.loads((ROOT/'reports/sp1-foundation-reference.json').read_text())
    captures = {arch:capture(arch,baseline) for arch in ('x86','x64')}
    native_dir=args.native_results.resolve(strict=True)
    provenance=json.loads((native_dir/'provenance.json').read_text())
    if not provenance['snapshot_only'] or provenance['network'] or provenance['iso_sha256']!=baseline['iso']['sha256']:
        raise ValueError('native capture is not from the isolated SP1 baseline')
    for key,path in [('fixture_sha256',ROOT/'scripts/fixtures/sp1-context.cs'),
                     ('script_sha256',ROOT/'scripts/capture-sp1-memory.py')]:
        if hashlib.sha256(path.read_bytes()).hexdigest()!=provenance[key]:
            raise ValueError('native capture source changed: '+str(path))
    native={}
    for arch,name in [('x86','memory32.tsv'),('x86laa','memory32laa.tsv'),('x64','memory64.tsv')]:
        raw=(native_dir/name).read_bytes()
        if hashlib.sha256(raw).hexdigest()!=provenance['results'][name]:
            raise ValueError('native result digest changed: '+name)
        lines=raw.decode().splitlines()
        if len(lines)!=3 or lines[-1]!='complete': raise ValueError('incomplete native context capture')
        cases=[]
        for variant,line in enumerate(lines[:2]):
            kind,seed,data,helper,context=line.split('\t')
            if kind!='context' or int(seed)!=variant: raise ValueError('unexpected native case')
            b=bytes.fromhex(context)
            if len(b)!=1232: raise ValueError('unexpected native CONTEXT size')
            offsets=[0x38,0x3a,0x3c,0x3e,0x40,0x42] if arch=='x64' else [0x8c,0x90,0x94,0x98,0xbc,0xc8]
            selectors=[int.from_bytes(b[o:o+2],'little') for o in offsets]
            if selectors!=([0x33,0x2b,0x2b,0x53,0x2b,0x2b] if arch=='x64' else [0x2b,0x53,0x2b,0x2b,0x23,0x2b]):
                raise ValueError('native selector model changed')
            if arch=='x64':
                if b[0x105:0x108]!=bytes(3) or b[0x110:0x118]!=bytes(8):
                    raise ValueError('native cleared FOP/FDP model changed')
                if any(b[0x12a+i*16:0x130+i*16]!=bytes(6) for i in range(8)):
                    raise ValueError('native FXSAVE padding model changed')
                if b[0x2a0:]!=b'\xa5'*(len(b)-0x2a0): raise ValueError('native software area was modified')
                fip=int.from_bytes(b[0x108:0x110],'little')
                if fip!=(int(helper,16)+6 if variant else 0): raise ValueError('native x87 FIP differs')
                if int.from_bytes(b[0x11c:0x120],'little')!=0xffff: raise ValueError('native MXCSR mask differs')
            elif b[4:0x8c]!=b'\xa5'*(0x8c-4) or b[0xcc:]!=b'\xa5'*(len(b)-0xcc):
                raise ValueError('native x86 capture unexpectedly modifies floating state')
            cases.append(dict(seed=variant,buffer=int(data,16),helper=int(helper,16),output=context))
        native[arch]=cases
    args.output.write_text(json.dumps(dict(scope=__doc__,iso_sha256=baseline['iso']['sha256'],
        script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), captures=captures,
        native_provenance=provenance,native_captures=native,
        limitations='Unicorn selectors and FXSAVE reserved/padding bytes differ from the native KVM CPU. Replay normalizes only these observed fields; native results and original leaf results remain separately preserved. Exception delivery and unwind not exercised.'),indent=2)+'\n')
    lines = ['# arch seed regs flags mxcsr fpcw status empty fip fdp fop output post_regs']
    for arch, capture_data in captures.items():
        for c in capture_data['cases']:
            values = [arch,c['seed'],','.join(map(str,c['regs']))]
            values += [c[k] for k in ('flags','mxcsr','fpcw','status','empty','fip','fdp','fop','output')]
            values += [','.join(map(str,c['post_regs']))]
            lines.append('\t'.join(map(str,values)))
    args.fixture.write_text('\n'.join(lines)+'\n')
    print('8 original SP1 RtlCaptureContext observations saved')


if __name__ == '__main__':
    main()
