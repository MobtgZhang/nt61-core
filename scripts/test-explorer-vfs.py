#!/usr/bin/env python3
"""Drive real guest Explorer and compare filenames/icons with staged DLL pixels.

The boot harness uses a snapshot. These operations never alter the host image.
"""
import json
import os
import pathlib
import struct
import subprocess
import time
ROOT=pathlib.Path(__file__).resolve().parents[1]


def image_volume_space(path):
    """Independent disk oracle: count allocated bits in the image's $Bitmap."""
    with path.open('rb') as disk:
        def read(offset, length):
            disk.seek(offset)
            data = disk.read(length)
            if len(data) != length:
                raise RuntimeError('Truncated NTFS oracle')
            return data

        gpt = read(512, 512)
        entries, count, size = struct.unpack_from('<QII', gpt, 72)
        for index in range(count):
            entry = read(entries * 512 + index * size, size)
            base = struct.unpack_from('<Q', entry, 32)[0] * 512
            boot = read(base, 512)
            if boot[3:11] == b'NTFS    ':
                break
        else:
            raise RuntimeError('No NTFS system volume in oracle image')
        sector = struct.unpack_from('<H', boot, 11)[0]
        cluster = sector * boot[13]
        clusters = struct.unpack_from('<Q', boot, 40)[0] // boot[13]
        mft = base + struct.unpack_from('<Q', boot, 48)[0] * cluster
        exponent = struct.unpack_from('<b', boot, 64)[0]
        record_size = (1 << -exponent) if exponent < 0 else exponent * cluster
        record = read(mft + 6 * record_size, record_size)
        at = struct.unpack_from('<H', record, 20)[0]
        while struct.unpack_from('<I', record, at)[0] != 0x80:
            length = struct.unpack_from('<I', record, at + 4)[0]
            if length < 24:
                raise RuntimeError('Missing $Bitmap data')
            at += length
        if not record[at + 8]:
            length, offset = struct.unpack_from('<IH', record, at + 16)
            bitmap = record[at + offset:at + offset + length]
        else:
            cursor = at + struct.unpack_from('<H', record, at + 32)[0]
            bitmap = bytearray()
            lcn = 0
            while len(bitmap) < (clusters + 7) // 8 and record[cursor]:
                header = record[cursor]
                cursor += 1
                length_bytes, offset_bytes = header & 15, header >> 4
                length = int.from_bytes(record[cursor:cursor + length_bytes], 'little')
                cursor += length_bytes
                lcn += int.from_bytes(record[cursor:cursor + offset_bytes], 'little', signed=True)
                cursor += offset_bytes
                bitmap.extend(read(base + lcn * cluster, length * cluster))
        whole, tail = divmod(clusters, 8)
        allocated = sum(byte.bit_count() for byte in bitmap[:whole])
        if tail:
            allocated += (bitmap[whole] & ((1 << tail) - 1)).bit_count()
        return clusters * cluster, (clusters - allocated) * cluster


def check(qmp,out,screen):
    width,height=screen['width'],screen['height']
    records=[]
    def key(value):
        qmp.call('human-monitor-command',**{'command-line':'sendkey '+value})
        time.sleep(.1)
    def text(value):
        for c in value:
            key({ '"':'shift-apostrophe',' ':'spc','\\':'backslash',':':'shift-semicolon','.':'dot','-':'minus','>':'shift-dot'}.get(c,c))
    def move(x,y):
        qmp.call('input-send-event',events=[{'type':'abs','data':{'axis':'x','value':x*32767//(width-1)}},{'type':'abs','data':{'axis':'y','value':y*32767//(height-1)}}])
    def click(x,y,button='left'):
        move(x,y)
        for down in [True,False]:
            qmp.call('input-send-event',events=[{'type':'btn','data':{'button':button,'down':down}}]);time.sleep(.15)
    def capture(name):
        move(width-40,40)
        path=out/('vfs-'+name+'.ppm');old=None;stable=0
        time.sleep(.7)
        for _ in range(80):
            qmp.call('screendump',filename=str(path));data=path.read_bytes()[-width*height*3:]
            stable=stable+1 if data==old else 0
            if stable>=2:return data
            old=data;time.sleep(.3)
        raise RuntimeError('Explorer did not finish painting '+name)
    def record(name,passed):
        records.append({'name':name,'passed':bool(passed)})
        (out/'explorer-vfs-checks.json').write_text(json.dumps(records,indent=2))
        if not passed:raise RuntimeError('Explorer VFS check failed: '+name)
    def remove(name):
        key('delete');capture(name+'-confirmation');key('left');key('ret');time.sleep(1)
        return capture(name)
    def check_contents(path,expected,name):
        text('cls');key('ret')
        text('type '+path);key('ret');actual=capture(name+'-readback')
        text('cls');key('ret')
        text('echo '+expected);key('ret');oracle=capture(name+'-expected')
        record(name,region(actual,98,143,500,20)==region(oracle,98,143,500,20))
    def region(data,x,y,w,h,stride=width):
        return b''.join(data[((y+dy)*stride+x)*3:((y+dy)*stride+x+w)*3]for dy in range(h))
    def launch(name):
        click(26,height-20);time.sleep(.8);text(name);time.sleep(.8);key('ret');capture('launched-'+name)
    def navigate(path):
        key('ctrl-l');key('ctrl-a');text(path);key('ret');return capture('navigate-'+path.rsplit('\\',1)[-1])
    def query(value):
        key('ctrl-f');key('ctrl-a');text(value);key('ret');return capture('search-'+(value or 'clear'))
    oracle=out/'explorer-system32-oracle.ppm'
    subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen','--bin','explorer-preview','--','708','464','C:\\Windows\\System32',str(oracle)],cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
    expected=oracle.read_bytes()[-708*464*3:]
    key('esc');launch('explorer')
    # Computer shows actual allocation, checked against an independent on-disk
    # bitmap count rather than hard-coded capacity text or a decorative bar.
    click(66 + 65, 90 + 66 + 6 + 8 * 24 + 12)
    computer = capture('computer-capacity')
    total, free = image_volume_space(ROOT / 'build/x86_64/ntfs/images/disk.img')
    env = dict(os.environ, NT61_PREVIEW_VOLUME_TOTAL=str(total), NT61_PREVIEW_VOLUME_FREE=str(free))
    subprocess.run(['cargo', 'run', '-q', '-p', 'nt61-desktop', '--features', 'resource-gen',
                    '--bin', 'explorer-preview', '--', '708', '464', 'Computer', str(oracle)],
                   cwd=ROOT, env=env, check=True, stdout=subprocess.DEVNULL)
    drive = oracle.read_bytes()[-708*464*3:]
    record('Computer capacity bar and free/total bytes match NTFS bitmap',
           region(computer, 66+230, 90+131, 230, 35) == region(drive, 230, 131, 230, 35, 708))
    system32=navigate('c:\\windows\\system32')
    # Actual rows include resource DLLs and executables; exact name pixels and
    # resource icons rule out a synthetic nonempty directory or blank repaint.
    record('System32 filenames and DLL icon pixels match staged system files',
           region(system32,226,180,520,240)==region(expected,160,90,520,240,708))
    def wheel(direction):
        move(450, 260)
        for down in (True, False):
            qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'wheel-'+direction, 'down': down}}])
        time.sleep(.4)
    wheel('down')
    scrolled = capture('wheel-down')
    record('VirtIO wheel scrolls three actual directory rows',
           region(scrolled, 226, 180, 520, 168) == region(system32, 226, 252, 520, 168))
    wheel('up')
    restored = capture('wheel-up')
    record('Wheel up restores the first directory rows',
           region(restored, 226, 180, 520, 240) == region(system32, 226, 180, 520, 240))
    # Grab the thumb, move outside the window and release. It must retain
    # capture while dragging, then allow a fresh grab to restore the top.
    def drag(x, y, target_x, target_y):
        move(x, y)
        qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': True}}])
        time.sleep(.2)
        move(target_x, target_y)
        time.sleep(.4)
        qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': False}}])
        time.sleep(.2)
    drag(766, 202, 850, 600)
    bottom = capture('thumb-drag-bottom')
    record('Scrollbar drag retains capture outside the Explorer window',
           region(bottom, 226, 180, 520, 240) != region(system32, 226, 180, 520, 240))
    drag(766, 456, 850, 160)
    restored = capture('thumb-drag-top')
    record('Scrollbar thumb can be grabbed again after release',
           region(restored, 226, 180, 520, 240) == region(system32, 226, 180, 520, 240))
    for name in ['ntdll.dll','imageres.dll','shell32.dll']:
        data=query(name)
        subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen','--bin','explorer-preview','--','708','464','C:\\Windows\\System32',str(oracle),name],cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
        filtered=oracle.read_bytes()[-708*464*3:]
        record('System32 dynamically enumerates '+name,region(data,226,180,520,24)==region(filtered,160,90,520,24,708))
    query('');navigate('c:\\users\\administrator\\documents')
    # Create an empty folder through Explorer's command bar; rename with F2.
    click(66+200,90+50);capture('new-folder');key('f2');key('ctrl-a');text('vfs-folder');key('ret');capture('renamed-folder')
    key('ret');empty=capture('entered-folder')
    # New Text Document is the eighth actual context-menu command.
    click(420,230,'right');capture('new-file-menu');click(470,230+7*26+12);capture('new-file');key('ctrl-a');text('vfs-note.txt');key('ret');created=capture('renamed-file')
    record('Explorer creates and renames a file on the mounted volume',region(created,226,180,400,24)!=region(empty,226,180,400,24))
    key('ret');capture('opened-note');text('saved-vfs-data');key('ctrl-s');capture('saved-note')
    click(700,95);capture('closed-note');launch('cmd')
    text('cd c:\\users\\administrator\\documents\\vfs-folder');key('ret')
    check_contents('vfs-note.txt','saved-vfs-data','Notepad saves bytes readable by CMD')
    text('exit');key('ret');capture('returned-to-explorer');click(300,192)
    deleted=remove('deleted-file')
    record('Explorer removes the created file and updates the directory',region(deleted,226,180,400,24)==region(empty,226,180,400,24))
    # Close and reopen so file caches cannot explain the result.
    click(758,77);capture('closed-explorer');launch('explorer')
    reopened=navigate('c:\\users\\administrator\\documents\\vfs-folder')
    record('Renamed folder survives closing and reopening Explorer',region(reopened,226,180,400,24)==region(empty,226,180,400,24))
    # Open CMD while the folder stays open; global generation is shared across
    # app sessions. The background Explorer must discover CMD's new file.
    launch('cmd')
    text('cd c:\\users\\administrator\\documents\\vfs-folder');key('ret');capture('cmd-cd-folder')
    text('echo live-data > external.txt');key('ret');capture('cmd-created-external')
    text('ren external.txt "external renamed.txt"');key('ret');capture('cmd-renamed-external')
    text('dir');key('ret');capture('cmd-dir-external')
    check_contents('"external renamed.txt"','live-data','CMD rename preserves file bytes')
    text('exit');key('ret');time.sleep(1)
    external=capture('external-file-auto-refresh')
    if region(external,226,180,400,24)==region(empty,226,180,400,24):
        key('f5');capture('external-file-manual-refresh')
    record('Explorer automatically observes a file created by CMD',region(external,226,180,400,24)!=region(empty,226,180,400,24))
    click(300,192);remove('deleted-external')
    launch('cmd')
    text('cd c:\\users\\administrator\\documents\\vfs-folder');key('ret')
    text('md nested');key('ret')
    text('echo child-data > nested\\child.txt');key('ret')
    text('exit');key('ret');time.sleep(1)
    nested=navigate('c:\\users\\administrator\\documents\\vfs-folder\\nested')
    record('CMD creates a populated subtree readable by Explorer',region(nested,226,180,400,24)!=region(empty,226,180,400,24))
    navigate('c:\\users\\administrator\\documents');absent=query('vfs-no-matching-item');query('vfs-folder');click(300,192)
    removed=remove('deleted-populated-folder')
    record('Explorer recursively deletes a populated folder from the mounted volume',region(removed,226,180,400,24)==region(absent,226,180,400,24))
    query('')
    click(758,77);capture('final')
    launch('notepad')
    key('ctrl-o');capture('common-open-dialog')
    click(300, 143);key('ctrl-a');text('c:\\windows\\system32');key('ret')
    click(350, 440)  # Switch Text Documents to All Files.
    dialog_top = capture('common-dialog-system32')
    wheel('down')
    dialog_down = capture('common-dialog-wheel-down')
    record('Common Open dialog receives the same three-row wheel events',
           region(dialog_down, 221, 210, 440, 72) == region(dialog_top, 221, 282, 440, 72))
    wheel('up')
    dialog_restored = capture('common-dialog-wheel-up')
    record('Common Open dialog wheel restores filenames',
           region(dialog_restored, 221, 210, 440, 144) == region(dialog_top, 221, 210, 440, 144))
    drag(680, 232, 850, 760)
    dialog_bottom = capture('common-dialog-drag-bottom')
    record('Common dialog thumb retains capture over the taskbar',
           region(dialog_bottom, 221, 210, 440, 144) != region(dialog_top, 221, 210, 440, 144))
    drag(680, 360, 850, 180)
    dialog_restored = capture('common-dialog-drag-top')
    record('Common dialog thumb releases and can restore the first filenames',
           region(dialog_restored, 221, 210, 440, 144) == region(dialog_top, 221, 210, 440, 144))
    key('esc');click(678,77);capture('common-dialog-closed')
    return {'passed':all(r['passed']for r in records),'checks':records}
