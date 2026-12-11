"""Execute Win7's GreGetStringBitmapW, vInitSimple and monochrome compositor.

DC/font locking, glyph retrieval and allocation are synthetic hooks. No Windows
runtime, SFNT realization, font linking, SEH or complete syscall equivalence is
claimed. Layout and pixels are produced by original mapped image instructions.
"""
import argparse, hashlib, itertools, json, pathlib, struct
import pefile, unicorn
from unicorn.x86_const import *

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output', type=pathlib.Path,
                    default=pathlib.Path('build/win7-stringbitmap-emulation.json'))
parser.add_argument('--fixture', type=pathlib.Path,
                    help='also create the 320-case binary test fixture')
args = parser.parse_args()
for destination in (args.output, args.fixture):
    if destination is not None and destination.exists():
        parser.error(f'output already exists: {destination}; select a new path')
source = pathlib.Path('build/win7-sp1-x64-audit/original/4/Windows/System32/win32k.sys')
source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
if source_hash != '20ada396709e694b47976a269fe0c1c640192eed9e39ec288157aeffa8e9ad4b':
    parser.error('unexpected win32k.sys SHA256; instruction offsets are image-specific')
pe = pefile.PE(str(source)); base = 0x400000
u = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
u.mem_map(base, (pe.OPTIONAL_HEADER.SizeOfImage + 4095) & ~4095)
u.mem_write(base, pe.get_memory_mapped_image())
for address, length in [(0x1000, 4096), (0x100000, 65536), (0x200000, 0x40000)]:
    u.mem_map(address, length)
DC=0x200000; ATTR=0x202000; RFONT=0x204000; GDATA=0x206000; BITS=0x208000
GPOS=0x20a000; TEXT=0x20c000; OUTPUT=0x20e000
TEMP=0x220000
state={}

def put(address, fmt, *values): u.mem_write(address, struct.pack('<'+fmt, *values))
def ret(value=0):
    sp=u.reg_read(UC_X86_REG_RSP); dest=struct.unpack('<Q',u.mem_read(sp,8))[0]
    u.reg_write(UC_X86_REG_RAX,value); u.reg_write(UC_X86_REG_RSP,sp+8)
    u.reg_write(UC_X86_REG_RIP,dest)

def hook(_u, address, _size, _data):
    r=address-base
    if address==0x1010:
        state.setdefault('probes',[]).append([u.reg_read(reg) for reg in
            (UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8)])
        ret()
    elif r==0xc5d20:
        put(u.reg_read(UC_X86_REG_RCX),'Q',DC if state['valid'] else 0); ret()
    elif r==0x788a8:
        put(u.reg_read(UC_X86_REG_RCX),'Q',RFONT); ret(1)
    elif r==0x86278:
        caller=struct.unpack('<Q',u.mem_read(u.reg_read(UC_X86_REG_RSP),8))[0]
        ret(TEMP if caller==base+0x21bea7 else GPOS)
    elif r==0x5bae0:
        gp=u.reg_read(UC_X86_REG_R8); put(gp,'QQii',0,GDATA,0,0)
        sp=u.reg_read(UC_X86_REG_RSP)
        complete=struct.unpack('<Q',u.mem_read(sp+0x28,8))[0]; put(complete,'I',1)
        ret(1)
    elif r==0x1f02a8: ret(RFONT)
    elif r==0xc3e20:
        dst=u.reg_read(UC_X86_REG_RCX); size=u.reg_read(UC_X86_REG_R8)
        u.mem_write(dst, bytes([u.reg_read(UC_X86_REG_RDX)&255])*size); ret(dst)
    elif r==0xc3ad0:
        dst=u.reg_read(UC_X86_REG_RCX); size=u.reg_read(UC_X86_REG_R8)
        u.mem_write(dst,bytes(u.mem_read(u.reg_read(UC_X86_REG_RDX),size))); ret(dst)
    elif r in (0x186de8,0x1978c0,0x862b0,0xc5e50): ret()
    elif r==0xa2c64: state['error']=u.reg_read(UC_X86_REG_RCX); ret()
u.hook_add(unicorn.UC_HOOK_CODE,hook)

records=[]
for fixed, cleartype_x, a, b, c, height in itertools.product((False,True), (False,True), (0,1,3,7), (1,5,8,9,17), (0,2), (1,4)):
    ascent=height+2; advance=a+b+c
    pixels=bytes(((row*71+column*37+0x96)&255) for row in range(height) for column in range((b+7)//8))
    width=advance+(a+c if fixed else 0)+(2 if cleartype_x else 0)
    size=8+((width+7)//8)*(height+4)
    for capacity in (0,1,7,size-1,size,size+1):
        u.mem_write(0x100000,bytes(65536)); u.mem_write(0x200000,bytes(0x40000))
        u.mem_write(OUTPUT,b'\xa5'*4096)
        put(DC+0x50,'Q',ATTR); put(DC+0x150+0x20,'I',0x43)
        put(RFONT+0x130,'I',advance if fixed else 0)
        put(RFONT+0xc,'I',0x10000000 if cleartype_x else 0)
        put(RFONT+0x154,'ii',ascent,height+4)
        put(GDATA,'Q',BITS); put(GDATA+0xc,'iii',advance*16,a*16,(a+b)*16)
        put(BITS,'iiii',a,-ascent+1,b,height); u.mem_write(BITS+16,pixels)
        sp=0x10fe08;put(sp,'Q',0x1000);put(sp+0x28,'I',capacity)
        for reg,value in zip((UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9),(1,TEXT,1,OUTPUT)):
            u.reg_write(reg,value)
        u.reg_write(UC_X86_REG_RSP,sp); state.clear();state['valid']=True
        u.emu_start(base+0x21ab90,0x1000,count=100000)
        actual=u.reg_read(UC_X86_REG_RAX)&0xffffffff
        assert actual==size,(fixed,a,b,c,height,capacity,actual,size)
        output=bytes(u.mem_read(OUTPUT,size))
        if capacity<size: assert output==b'\xa5'*size
        else:
            expected=bytearray(struct.pack('<II',width,height+4)+bytes(size-8))
            stride=(width+7)//8; source_stride=(b+7)//8
            left=(0 if fixed else a)-(1 if cleartype_x else 0)
            destination_x=a-min(left,0)
            for y in range(height):
                for x in range(b):
                    if pixels[y*source_stride+x//8] & (0x80>>(x%8)):
                        expected[8+(y+1)*stride+(destination_x+x)//8] |= 0x80>>((destination_x+x)%8)
            assert output==expected,(fixed,a,b,c,height,capacity,output.hex(),expected.hex())
            assert bytes(u.mem_read(OUTPUT+size,16))==b'\xa5'*16
        records.append(dict(fixed=fixed,cleartype_x=cleartype_x,a=a,b=b,c=c,height=height,capacity=capacity,
                            required=size,width=width,output=output.hex()))

entry_records=[]
put(base+0x2e1c98,'Q',0x800000000000)
put(base+0x2a1088,'Q',0x1010)
reference=next(case for case in records if not case['fixed'] and not case['cleartype_x']
               and (case['a'],case['b'],case['c'],case['height'])==(1,9,2,4)
               and case['capacity']==case['required'])
size=reference['required']; pixels=bytes.fromhex(reference['output'])
for count, capacity in itertools.product((0,1,2,0x100000001,0x100000000),
        (0,1,7,size-1,size,size+1,0x2710001,0xffffffff,0x100000000)):
    u.mem_write(0x100000,bytes(65536)); u.mem_write(0x200000,bytes(0x40000))
    u.mem_write(OUTPUT,b'\xa5'*4096)
    put(DC+0x50,'Q',ATTR); put(DC+0x170,'I',0x43)
    put(RFONT+0x154,'ii',6,8); put(GDATA,'Q',BITS)
    put(GDATA+0xc,'iii',12*16,16,10*16)
    put(BITS,'iiii',1,-5,9,4)
    u.mem_write(BITS+16,bytes(((row*71+column*37+0x96)&255)
                           for row in range(4) for column in range(2)))
    put(TEXT,'H',0x41)
    sp=0x10fe08;put(sp,'Q',0x1000);put(sp+0x28,'Q',OUTPUT)
    for reg,value in zip((UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9),
                         (1,TEXT,count,capacity)):
        u.reg_write(reg,value)
    u.reg_write(UC_X86_REG_RSP,sp); state.clear();state['valid']=True
    u.emu_start(base+0x21be60,0x1000,count=100000)
    actual=u.reg_read(UC_X86_REG_RAX)&0xffffffff
    valid=(count&0xffffffff)==1 and (capacity&0xffffffff)<=0x2710000
    assert actual==(size if valid else 0),(count,capacity,actual)
    full=valid and (capacity&0xffffffff)>=size
    assert bytes(u.mem_read(OUTPUT,size))==(pixels if full else b'\xa5'*size)
    assert bytes(u.mem_read(OUTPUT+size,16))==b'\xa5'*16
    assert state.get('probes',[])==([[OUTPUT,size,1]] if full else [])
    entry_records.append(dict(count=count,capacity=capacity,result=actual,
                              probes=state.get('probes',[])))

with args.output.open('x') as report:
    report.write(json.dumps(dict(source_sha256=source_hash,
        engine='Unicorn '+unicorn.__version__,scope=__doc__,cases=records,
        entrypoint_cases=entry_records),indent=2)+'\n')
if args.fixture is not None:
    fixture = bytearray()
    for case in records:
        if case['capacity'] == case['required']:
            output = bytes.fromhex(case['output'])
            flags = int(case['fixed']) | (int(case['cleartype_x']) << 1)
            fixture.extend(struct.pack('<6i', flags, case['a'], case['b'],
                                       case['c'], case['height'], len(output)))
            fixture.extend(output)
    with args.fixture.open('xb') as binary:
        binary.write(fixture)
print(len(records),'original layout/compositor instruction cases PASS')
print(len(entry_records),'original syscall entrypoint instruction cases PASS')
