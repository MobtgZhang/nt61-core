#!/usr/bin/env python3
"""Bounded pixel checks for WordPad ribbon, DOCX/RTF open and save in real Ring 3.

Uses the existing boot/QMP harness and a disposable copy of the built NTFS disk.
A stable old frame is never accepted as a completed operation.
"""
import argparse
import importlib.util
import json
import pathlib
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)


def check(qmp, out, deadline):
    records = []

    def key(value):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + value + ' 30'})
        time.sleep(.08)

    def text(value):
        for char in value:
            key({' ': 'spc', '\\': 'backslash', ':': 'shift-semicolon', '.': 'dot',
                 '-': 'minus'}.get(char, char))

    def move(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // 1023}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // 767}}])

    def click(x, y):
        move(x, y)
        for down in (True, False):
            qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': down}}])
            time.sleep(.06)
        move(980, 30)

    def capture(name):
        path = out / (name + '.ppm')
        qmp.call('screendump', filename=str(path))
        return path.read_bytes()[-1024 * 768 * 3:]

    def region(data, x, y, w, h, stride=1024):
        return b''.join(data[((y + row) * stride + x) * 3:((y + row) * stride + x + w) * 3]
                        for row in range(h))

    cache = {}
    def oracle(value, scenario='plain'):
        if (value, scenario) not in cache:
            path = out / ('oracle-' + str(len(cache)) + '.ppm')
            subprocess.run(['cargo', 'run', '-q', '-p', 'nt61-desktop', '--features', 'resource-gen',
                            '--bin', 'application-preview', '--', '4', value, str(path), scenario,
                            '788', '564'], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
            cache[(value, scenario)] = path.read_bytes()[-788 * 564 * 3:]
        return cache[(value, scenario)]

    def matches(value, scenario='plain', area=(13,153,310,65), origin=(66,90)):
        x,y,w,h = area
        expected=region(oracle(value,scenario),x,y,w,h,788)
        return lambda data: region(data,origin[0]+x,origin[1]+y,w,h)==expected

    def expect(name, action, predicate):
        started=time.monotonic()
        action()
        while time.monotonic()-started<=deadline:
            if predicate(capture(name)):
                records.append({'name':name,'passed':True,'seconds':round(time.monotonic()-started,3)})
                (out/'checks.json').write_text(json.dumps(records,indent=2))
                print(name,True,records[-1]['seconds'],flush=True)
                return
            time.sleep(.08)
        records.append({'name':name,'passed':False,'seconds':round(time.monotonic()-started,3)})
        (out/'checks.json').write_text(json.dumps(records,indent=2))
        raise RuntimeError('WordPad response check failed: '+name)

    # Oracles are prepared outside measured actions.
    empty=matches('')
    plain=matches('hello-file')
    bold=matches('hello-file','bold')
    font=matches('hello-file','font',(141,63,208,60))
    size=matches('hello-file','size',(283,63,98,208))
    color=matches('hello-file','color',(276,97,220,48))
    view=matches('hello-file','view',(0,30,525,96))
    home=matches('hello-file','plain',(0,30,757,96))
    zoomed=matches('hello-file','zoom-max',(1,129,760,220))
    open_dialog=matches('hello-file','open',(18,14,48,20))
    click(26,748); time.sleep(.6); text('wordpad'); time.sleep(.5)
    expect('launch',lambda:key('ret'),empty)
    expect('input',lambda:text('hello-file'),plain)
    key('ctrl-a')
    expect('bold-selection',lambda:key('ctrl-b'),bold)
    key('ctrl-b'); key('ctrl-end')
    expect('font-dropdown',lambda:click(260,136),font)
    expect('font-dropdown-cancel',lambda:key('esc'),matches('hello-file',area=(141,63,208,60)))
    expect('size-dropdown',lambda:click(369,136),size)
    expect('size-dropdown-cancel',lambda:key('esc'),matches('hello-file',area=(283,63,98,208)))
    expect('color-dropdown',lambda:click(399,169),color)
    expect('color-dropdown-cancel',lambda:key('esc'),matches('hello-file',area=(276,97,220,48)))
    expect('view-tab',lambda:click(222,103),view)
    expect('home-tab',lambda:click(162,103),home)
    expect('zoom-track',lambda:click(819,643),zoomed)
    expect('zoom-reset',lambda:click(665,643),plain)
    key('ctrl-s'); time.sleep(.5); text('wordpad-ring3.docx'); key('ret'); time.sleep(.8)
    expect('clear-before-docx-open',lambda:key('ctrl-n'),empty)
    expect('open-dialog',lambda:key('ctrl-o'),open_dialog)
    text('wordpad-ring3.docx')
    expect('docx-reopen',lambda:(key('ret'),key('ctrl-end')),plain)
    # Save as RTF through the File menu using the destination extension.
    click(85,103); time.sleep(.15); click(180,232); time.sleep(.4)
    text('wordpad-ring3.rtf'); key('ret'); time.sleep(.8)
    expect('clear-before-rtf-open',lambda:key('ctrl-n'),empty)
    key('ctrl-o'); time.sleep(.3); text('wordpad-ring3.rtf')
    expect('rtf-reopen',lambda:(key('ret'),key('ctrl-end')),plain)
    key('ctrl-n'); time.sleep(.3)
    expect('new-document-cache',lambda:None,empty)
    key('ctrl-o'); time.sleep(.3); text('wordpad-ring3.docx')
    expect('open-after-new',lambda:(key('ret'),key('ctrl-end')),plain)
    # Close and open the document by its file association in Explorer.
    click(840,77); time.sleep(.3)
    click(26,748); time.sleep(.6); text('explorer'); time.sleep(.5); key('ret'); time.sleep(.8)
    key('ctrl-l'); key('ctrl-a'); text('c:\\users\\administrator\\documents'); key('ret'); time.sleep(.7)
    key('ctrl-f'); text('wordpad-ring3.docx'); key('ret'); time.sleep(.6)
    click(300,192)
    direct=matches('hello-file',origin=(88,112))
    expect('explorer-direct-open',lambda:key('ret'),direct)
    expect('input-after-direct-open',lambda:(key('ctrl-home'),text('x')),matches('xhello-file','cursor-one',origin=(88,112)))
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpus', type=int, default=1)
    parser.add_argument('--deadline', type=float, default=3.0)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    result = {'passed': False, 'cpus': args.cpus}
    with tempfile.TemporaryDirectory(prefix='nt61-wordpad-responsive-') as temp:
        sock = pathlib.Path(temp) / 'qmp.sock'
        command = boot.command_for('x86_64', out, sock, args.cpus, 'virtio', pathlib.Path(temp) / 'disk.img')
        (out / 'command.json').write_text(json.dumps(command))
        with (out / 'qemu.log').open('w') as log:
            proc = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log)
            qmp = None
            try:
                started = time.monotonic()
                for iteration in range(400):
                    time.sleep(.5)
                    if proc.poll() is not None: raise RuntimeError('QEMU exited during boot')
                    if qmp is None and sock.exists(): qmp = boot.Qmp(sock)
                    serial = (out / 'serial.log').read_text(errors='replace') if (out / 'serial.log').exists() else ''
                    if '[EXPLORER] desktop frame ready' in serial: break
                    if qmp and '[LOGONUI] assets loaded' in serial and iteration % 4 == 0:
                        qmp.call('human-monitor-command', **{'command-line': 'sendkey ret'})
                else: raise RuntimeError('Desktop boot timed out')
                result['desktop_ready_seconds'] = round(time.monotonic() - started, 3)
                result['checks'] = check(qmp, out, args.deadline)
                result['passed'] = True
            except Exception as error:
                result['error'] = str(error)
                raise
            finally:
                (out / 'result.json').write_text(json.dumps(result, indent=2))
                if qmp: qmp.close()
                proc.terminate()
                proc.wait(timeout=10)


if __name__ == '__main__':
    main()
