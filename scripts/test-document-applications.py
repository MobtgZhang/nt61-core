#!/usr/bin/env python3
"""QMP checks for document dialogs, editor/bitmap VFS round trips and console tools."""
import json
import pathlib
import subprocess
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]


def check(qmp, out, screen):
    width, height = screen['width'], screen['height']
    records = []

    def key(name):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + name + ' 30'})
        time.sleep(.10)

    def type_text(text):
        for char in text:
            key('shift-' + char.lower() if char.isupper() else
                {' ': 'spc', '\\': 'backslash', ':': 'shift-semicolon', '.': 'dot',
                 '-': 'minus', '=': 'equal', '/': 'slash', '"': 'shift-apostrophe', '>': 'shift-dot',
                 '{': 'shift-bracket_left', '}': 'shift-bracket_right'}.get(char, char))

    def move(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // (width - 1)}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // (height - 1)}}])

    def click(x, y):
        move(x, y)
        for down in (True, False):
            qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': down}}])
            time.sleep(.18)

    def capture(name):
        move(900, 600)
        path = out / ('documents-' + name + '.ppm')
        previous = None
        stable = 0
        time.sleep(.6)
        for _ in range(80):
            qmp.call('screendump', filename=str(path))
            data = path.read_bytes()[-width * height * 3:]
            stable = stable + 1 if data == previous else 0
            if stable >= 2:
                return data
            previous = data
            time.sleep(.3)
        raise RuntimeError('Document UI did not settle: ' + name)

    def region(data, x, y, w, h, stride=width):
        return b''.join(data[((y + row) * stride + x) * 3:((y + row) * stride + x + w) * 3] for row in range(h))

    def pixel(data, x, y):
        return tuple(data[(y * width + x) * 3:(y * width + x) * 3 + 3])

    def require(name, passed):
        records.append({'name': name, 'passed': bool(passed)})
        (out / 'document-checks.json').write_text(json.dumps(records, indent=2))
        if not passed:
            raise RuntimeError('Document check failed: ' + name)

    def launch(name):
        click(26, height - 20)
        capture('start-' + name)
        type_text(name)
        capture('search-' + name)
        key('ret')
        return capture('launch-' + name)

    def close(window_width=640):
        click(60 + window_width - 22, 77)
        return capture('closed')

    def oracle(mode, text):
        path = out / 'document-oracle.ppm'
        subprocess.run(['cargo', 'run', '-q', '-p', 'nt61-desktop', '--features', 'resource-gen',
                        '--bin', 'application-preview', '--', mode, text, str(path)],
                       cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
        return path.read_bytes()[-640 * 460 * 3:]

    key('esc')
    capture('desktop')
    launch('notepad')
    type_text('hello-file')
    written = capture('notepad-edited')
    expected = oracle('17', 'hello-file')
    require('Notepad renders typed text and caret', region(written, 68, 113, 130, 21) == region(expected, 2, 23, 130, 21, 640))
    key('ctrl-s')
    picker = capture('save-as')
    require('First Save opens a file dialog', region(written, 78, 192, 350, 100) != region(picker, 78, 192, 350, 100))
    key('esc')
    cancelled = capture('save-cancelled')
    require('Cancel preserves document', region(cancelled, 68, 113, 130, 21) == region(written, 68, 113, 130, 21))
    key('ctrl-s')
    capture('save-again')
    type_text('document-check.txt')
    key('ret')
    capture('notepad-saved')
    close()
    launch('notepad')
    key('ctrl-o')
    capture('open-dialog')
    type_text('document-check.txt')
    key('ret')
    key('ctrl-end')  # Opening starts at the beginning, matching Windows 7.
    reopened = capture('notepad-reopened')
    require('Open reads the saved document through VFS', region(reopened, 68, 113, 130, 21) == region(expected, 2, 23, 130, 21, 640))
    key('ctrl-a')
    type_text('discard-me')
    close()
    confirmation = capture('unsaved-confirmation')
    require('Dirty close asks to save', pixel(confirmation, 150, 160) != (255, 255, 255))
    key('esc')
    capture('close-cancelled')
    close()
    key('n')
    capture('close-discarded')

    launch('cmd')
    type_text('cls')
    key('ret')
    type_text('type c:\\users\\administrator\\documents\\document-check.txt')
    key('ret')
    output = capture('cmd-reads-notepad')
    text = oracle('--text', 'hello-file')
    require('CMD reads the original saved bytes after discard', region(output, 76, 121, 120, 20) == region(text, 10, 10, 120, 20, 640))
    close(480)

    launch('mspaint')
    click(510, 138)  # Color 1: red, shared ribbon geometry.
    move(150, 280)
    qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': True}}])
    for x, y in [(170, 290), (190, 300), (210, 310)]:
        move(x, y)
        time.sleep(.15)
    qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': False}}])
    drawn = capture('paint-stroke')
    require('Paint draws a continuous red stroke', pixel(drawn, 190, 300) == (237, 28, 36))
    key('ctrl-z')
    undone = capture('paint-undo')
    require('Paint undo restores canvas', pixel(undone, 190, 300) == (255, 255, 255))
    key('ctrl-y')
    redone = capture('paint-redo')
    require('Paint redo restores stroke', pixel(redone, 190, 300) == (237, 28, 36))
    key('ctrl-s')
    capture('paint-save-dialog')
    type_text('document-check.bmp')
    key('ret')
    capture('paint-saved')
    close()
    launch('mspaint')
    key('ctrl-o')
    capture('paint-open-dialog')
    type_text('document-check.bmp')
    key('ret')
    loaded = capture('paint-reopened')
    require('Paint reopens actual saved BMP pixels', pixel(loaded, 190, 300) == (237, 28, 36))
    close()

    launch('diskpart')
    type_text('list disk')
    key('ret')
    listed = capture('diskpart-list')
    expected = oracle('--text', '  Disk ###  Status         Size     Free     Dyn  Gpt')
    require('DiskPart renders the disk inventory header', region(listed, 76, 226, 350, 20) == region(expected, 10, 10, 350, 20, 640))
    expected = oracle('--text', '  Disk 0     Online')
    require('DiskPart enumerates a real online boot disk', region(listed, 76, 268, 110, 20) == region(expected, 10, 10, 110, 20, 640))
    scratch = out / 'diskpart-scratch.img'
    if scratch.is_file():
        expected = oracle('--text', '  Disk 1     Online')
        require('DiskPart enumerates the disposable VirtIO disk', region(listed, 76, 289, 110, 20) == region(expected, 10, 10, 110, 20, 640))
        for command in ['select disk 1', 'clean', 'create partition primary size=4']:
            type_text(command); key('ret'); capture('diskpart-' + command.split()[0])
        def mbr():
            with scratch.open('rb') as disk:
                return disk.read(512)
        partition = mbr()
        require('DiskPart writes the actual MBR through VirtIO',
                partition[510:512] == b'\x55\xaa' and partition[450] == 7
                and int.from_bytes(partition[454:458], 'little') == 2048
                and int.from_bytes(partition[458:462], 'little') == 8192)
        type_text('delete partition'); key('ret'); capture('diskpart-deleted')
        require('DiskPart deletes the actual MBR entry', mbr()[446:462] == bytes(16))
    key('e'); key('x'); key('i'); key('t'); key('ret')
    capture('diskpart-exit')
    # Prove the console command route creates a real REGF file, then read it
    # through BCDEdit's parser instead of treating a success message as evidence.
    launch('cmd')
    type_text('bcdedit /export c:\\users\\administrator\\documents\\document-check.bcd')
    key('ret')
    capture('bcd-export')
    type_text('cls'); key('ret')
    type_text('bcdedit /store c:\\users\\administrator\\documents\\document-check.bcd /enum {bootmgr}')
    key('ret')
    enumerated = capture('bcd-enumerated')
    expected = oracle('--text', 'Windows Boot Manager')
    require('BCDEdit exports and parses the real BCD hive', region(enumerated, 76, 121, 190, 20) == region(expected, 10, 10, 190, 20, 640))
    store = 'c:\\users\\administrator\\documents\\document-check.bcd'
    for operation in ['/timeout 12', '/set {bootmgr} description "Validation entry"']:
        type_text('bcdedit /store ' + store + ' ' + operation)
        key('ret')
        capture('bcd-edited')
    type_text('cls'); key('ret')
    type_text('bcdedit /store ' + store + ' /enum {bootmgr}')
    key('ret')
    edited = capture('bcd-reopened')
    for label, value in [('timeout', '12'), ('description', 'Validation entry')]:
        text = f'{label:<24}{value}'
        expected = oracle('--text', text)
        reference = region(expected, 10, 10, 330, 20, 640)
        require('BCDEdit rereads saved ' + label,
                any(region(edited, 76, y, 330, 20) == reference for y in range(121, 374, 21)))
    close(480)
    return {'passed': all(record['passed'] for record in records), 'checks': records}
