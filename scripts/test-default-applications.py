#!/usr/bin/env python3
"""QMP integration tests for the shared native applications. Boot harness calls check()."""
import pathlib
import json
import subprocess
import time
import tomllib
ROOT = pathlib.Path(__file__).resolve().parents[1]

def check(qmp, out, screen):
    width, height = screen['width'], screen['height']
    records = []
    current = None

    def key(name):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + name + ' 30'})
        time.sleep(.08)

    def type_text(text):
        for char in text:
            if 'A' <= char <= 'Z':
                key('shift-' + char.lower())
            else:
                key({' ':'spc','\\':'backslash',':':'shift-semicolon',
                     '.':'dot','>':'shift-dot','-':'minus','%':'shift-5',
                     '&':'shift-7','|':'shift-backslash','"':'shift-apostrophe',
                     '^':'shift-6'}.get(char,char))

    def move(x, y):
        qmp.call('input-send-event', events=[{'type': 'abs', 'data': {'axis': 'x', 'value': x*32767//(width-1)}}, {'type':'abs','data':{'axis':'y','value':y*32767//(height-1)}}])

    def click(x, y, button='left'):
        move(x,y)
        for down in (True,False):
            qmp.call('input-send-event',events=[{'type':'btn','data':{'button':button,'down':down}}])
            time.sleep(.15)

    def capture(name, live_regions=()):
        path=out/('apps-'+name+'.ppm')
        previous=None
        stable=0
        time.sleep(1)
        for _ in range(100):
            qmp.call('screendump',filename=str(path))
            data=path.read_bytes()
            pixels=data[-width*height*3:]
            signature=bytearray(pixels)
            # Live kernel counters are allowed to change while their window
            # chrome, tab/header and the rest of the desktop must settle.
            # The returned pixels stay intact for the assertions below.
            for x,y,w,h in live_regions:
                for row in range(y,y+h):
                    start=(row*width+x)*3
                    signature[start:start+w*3]=bytes(w*3)
            stable=stable+1 if signature==previous else 0
            if stable>=2:
                return pixels
            previous=signature
            time.sleep(.4)
        raise RuntimeError('Application did not finish painting '+name)

    def assert_check(name,passed):
        records.append({'name':name,'passed':bool(passed)})
        (out/'application-checks.json').write_text(json.dumps(records,indent=2))
        if not passed:
            raise RuntimeError('Application check failed: '+name)

    def different(name,a,b,minimum=1000):
        assert_check(name,sum(x!=y for x,y in zip(a,b))>=minimum)

    def launch(search):
        # Each previous task is closed so launch geometry starts at (60,60).
        click(26,height-20)
        capture('start-'+search)
        for char in search:
            key('spc' if char==' ' else char)
        capture('search-'+search)
        key('ret')
        opened=capture(search)
        # The application body covers this desktop pixel and the Start menu must close.
        if search in ('calc','mspaint','sticky','cmd'):
            paper=(255,243,166) if search=='sticky' else (12,12,12) if search=='cmd' else (243,245,247)
            assert_check('Start search launches '+search,pixel(opened,70,95)==paper)
        return opened

    def close(w=640):
        click(60+w-22,77)
        return capture('closed')

    def pixel(data,x,y):
        i=(y*width+x)*3
        return tuple(data[i:i+3])

    def region(data,x,y,w,h):
        return b''.join(data[((y+row)*width+x)*3:((y+row)*width+x+w)*3] for row in range(h))

    def assert_saved(data,text,height,sticky):
        oracle=out/'save-status-oracle.ppm'
        subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen',
                        '--bin','application-preview','--','--status-note' if sticky else '--status',
                        text,str(oracle)],cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
        expected=oracle.read_bytes()[-640*460*3:]
        # Check the Saved prefix as well as a later exact read through CMD.
        expected_roi=b''.join(expected[((10+row)*640+10)*3:((10+row)*640+50)*3] for row in range(20))
        assert_check(text,region(data,78,90+height-36-27,40,20)==expected_roi)

    def pointer_latency(name):
        # Measure input-to-visible-cursor latency while applications stay open.
        move(850,400)
        before=capture('pointer-'+name+'-initial')
        samples=[]
        path=out/('apps-pointer-'+name+'.ppm')
        for x,y in [(900,450),(850,400)]*4:
            old=region(before,x,y,32,32)
            started=time.monotonic()
            move(x,y)
            while True:
                qmp.call('screendump',filename=str(path))
                after=path.read_bytes()[-width*height*3:]
                if sum(a!=b for a,b in zip(old,region(after,x,y,32,32)))>=12:
                    samples.append(round((time.monotonic()-started)*1000,2))
                    before=after
                    break
                if time.monotonic()-started>3:
                    assert_check('Cursor responds with '+name,False)
                time.sleep(.01)
        metrics_path=out/'pointer-latency.json'
        metrics=json.loads(metrics_path.read_text()) if metrics_path.exists() else {}
        metrics[name]={'samples_ms':samples,'maximum_ms':max(samples),
                       'median_ms':sorted(samples)[len(samples)//2]}
        metrics_path.write_text(json.dumps(metrics,indent=2))
        assert_check('Cursor responds with '+name,True)

    key("esc")
    capture("initial-desktop")

    pointer_latency('desktop')

    # Verify the computed numeric output against host-rendered exact font pixels.
    calc=launch('calc')
    for char in '12+30':
        key('shift-equal' if char=='+' else char)
    key('ret')
    calculated=capture('calculator-42')
    different('Calculator evaluates 12 + 30',calc,calculated,100)
    oracle=out/'calculator-42-oracle.ppm'
    subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen','--bin','application-preview','--','1','12+30=',str(oracle)],cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
    expected=oracle.read_bytes()[-640*460*3:]
    # Body at (66,90), output rectangle at (14,18), text at (22,36).
    expected_roi=b''.join(expected[((36+row)*640+22)*3:((36+row)*640+180)*3] for row in range(22))
    assert_check('Calculator result is rendered as 42',region(calculated,88,126,158,22)==expected_roi)
    close(350)

    paint=launch('mspaint')
    click(66+365+3*23+10,90+48)  # red
    move(126,250)
    qmp.call('input-send-event',events=[{'type':'btn','data':{'button':'left','down':True}}])
    for x,y in [(146,260),(176,275),(206,290)]:
        move(x,y)
        time.sleep(.15)
    qmp.call('input-send-event',events=[{'type':'btn','data':{'button':'left','down':False}}])
    drawn=capture('paint-stroke')
    assert_check('Paint draws a continuous red stroke',pixel(drawn,176,275)==(237,28,36))
    key("ctrl-z") # undo
    undone=capture('paint-undo')
    assert_check('Paint undo restores white canvas',pixel(undone,176,275)==(255,255,255))
    key("ctrl-s") # save
    capture('paint-save-as-dialog')
    type_text('Untitled.bmp')
    key('ret')
    saved=capture('paint-saved')
    assert_saved(saved,'Saved C:\\Users\\Administrator\\Documents\\Untitled.bmp',460,False)
    close()

    notes=launch('sticky')
    for char in 'hello':key(char)
    written=capture('note-hello')
    different('Sticky Notes accepts keyboard input',notes,written,100)
    key('ctrl-s')
    capture('note-save-as-dialog')
    type_text('StickyNote.txt')
    key('ret')
    note_saved=capture('note-saved')
    assert_saved(note_saved,'Saved C:\\Users\\Administrator\\Documents\\StickyNote.txt',350,True)
    close(430)

    launch('cmd')
    # Exact text pixels prove CMD can read a file saved through the GUI VFS.
    type_text('cls')
    key('ret')
    type_text('type c:\\users\\administrator\\documents\\stickynote.txt')
    key('ret')
    output=capture('cmd-reads-saved-note')
    oracle=out/'text-hello-oracle.ppm'
    subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen',
                    '--bin','application-preview','--','--text','hello',str(oracle)],
                   cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
    expected=oracle.read_bytes()[-640*460*3:]
    expected_roi=b''.join(expected[((10+row)*640+10)*3:((10+row)*640+130)*3] for row in range(20))
    assert_check('CMD reads exact contents saved by Sticky Notes',region(output,76,121,120,20)==expected_roi)
    type_text('echo bridge-ok > c:\\users\\administrator\\documents\\bridge.txt')
    key('ret')
    capture('cmd-writes-file')
    type_text('cls')
    key('ret')
    type_text('type c:\\users\\administrator\\documents\\bridge.txt')
    key('ret')
    output=capture('cmd-rereads-file')
    subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen',
                    '--bin','application-preview','--','--text','bridge-ok',str(oracle)],
                   cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
    expected=oracle.read_bytes()[-640*460*3:]
    expected_roi=b''.join(expected[((10+row)*640+10)*3:((10+row)*640+130)*3] for row in range(20))
    assert_check('CMD redirection writes data that can be read again',region(output,76,121,120,20)==expected_roi)
    type_text('copy c:\\users\\administrator\\documents\\bridge.txt c:\\users\\administrator\\documents\\copy.txt')
    key('ret')
    capture('cmd-copy-file')
    type_text('cls')
    key('ret')
    type_text('type c:\\users\\administrator\\documents\\copy.txt')
    key('ret')
    copied=capture('cmd-read-copy')
    assert_check('CMD COPY copies actual file bytes',region(copied,76,121,120,20)==expected_roi)
    type_text('del c:\\users\\administrator\\documents\\copy.txt')
    key('ret')
    capture('cmd-delete-copy')
    type_text('cls')
    key('ret')
    type_text('type c:\\users\\administrator\\documents\\copy.txt')
    key('ret')
    deleted=capture('cmd-read-deleted-copy')
    subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen',
                    '--bin','application-preview','--','--text','Cannot read file (0xC0000034).',str(oracle)],
                   cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
    expected=oracle.read_bytes()[-640*460*3:]
    expected_roi=b''.join(expected[((10+row)*640+10)*3:((10+row)*640+130)*3] for row in range(20))
    assert_check('CMD DEL removes the copied file',region(deleted,76,121,120,20)==expected_roi)
    def cmd_output(command, text, name, row=0):
        type_text('cls'); key('ret')
        type_text(command); key('ret')
        output=capture(name)
        subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen',
                        '--bin','application-preview','--','--text',text,str(oracle)],
                       cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
        expected=oracle.read_bytes()[-640*460*3:]
        roi=b''.join(expected[((10+row)*640+10)*3:((10+row)*640+360)*3] for row in range(20))
        assert_check(name,region(output,76,121+row*21,350,20)==roi)

    cmd_output('whoami',r'nt61\administrator','CMD identity uses authenticated Administrator token')
    cmd_output('echo %USERPROFILE%',r'C:\Users\Administrator','CMD expands Administrator profile')
    cmd_output('echo first && echo second', 'second', 'CMD executes successful AND chain', row=1)
    cmd_output('nonexistent-command > nul || echo fallback', 'fallback',
               'CMD executes OR after command failure')
    cmd_output('type c:\\missing.txt > nul && echo skipped || echo missing', 'missing',
               'CMD file errors control conditional execution')
    cmd_output('echo a^&b', 'a&b', 'CMD caret preserves literal ampersand')
    cmd_output('echo "a&b"', '"a&b"', 'CMD quoted ampersand does not split commands')
    type_text('echo first > c:\\users\\administrator\\documents\\chain.txt & echo second >> c:\\users\\administrator\\documents\\chain.txt')
    key('ret'); capture('cmd-chain-redirection')
    cmd_output('type c:\\users\\administrator\\documents\\chain.txt', 'first',
               'CMD redirection writes the first chain segment')
    type_text('cls'); key('ret')
    type_text('type c:\\users\\administrator\\documents\\chain.txt'); key('ret')
    chained=capture('cmd-chain-second-line')
    subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen',
                    '--bin','application-preview','--','--text','second',str(oracle)],
                   cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
    expected=oracle.read_bytes()[-640*460*3:]
    roi=b''.join(expected[((10+row)*640+10)*3:((10+row)*640+130)*3] for row in range(20))
    assert_check('CMD append writes the second chain segment',region(chained,76,142,120,20)==roi)
    type_text('cls'); key('ret')
    type_text('echo ac'); key('left'); type_text('b'); key('ret')
    output=capture('cmd-insertion-editing')
    subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen',
                    '--bin','application-preview','--','--text','abc',str(oracle)],
                   cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
    expected=oracle.read_bytes()[-640*460*3:]
    roi=b''.join(expected[((10+row)*640+10)*3:((10+row)*640+130)*3] for row in range(20))
    assert_check('CMD executes the line after Left and insertion',region(output,76,121,120,20)==roi)
    # History recalls the command and Enter executes it again, adding two console rows.
    key('up'); key('ret')
    output=capture('cmd-history-reexecution')
    assert_check('CMD history recalls an executable command',region(output,76,163,120,20)==roi)
    type_text('exit & echo unreachable')
    key('ret')
    exited=capture('cmd-exit')
    assert_check('CMD EXIT in a chain closes the window',pixel(exited,70,95)!=(12,12,12))

    explorer=launch('explorer')
    # Navigate to the real profile; no synthetic root layout is assumed.
    key('ctrl-l')
    key('ctrl-a')
    for char in 'c:\\users\\administrator\\documents':
        key({'\\':'backslash',':':'shift-semicolon'}.get(char,char))
    key('ret')
    docs=capture('explorer-documents')
    different('Explorer navigates into saved Documents',explorer,docs,500)
    click(266,90+102)
    capture('explorer-bmp-selected')
    key('ret')
    bmp=capture('explorer-opens-bmp')
    different('Explorer opens saved BMP with Paint',docs,bmp,10000)
    # Newly launched Paint is offset by one task.
    click(82+640-22,99)
    capture('opened-bmp-closed')
    close(720)

    game=launch('minesweeper')
    click(66+18+4*29+12,90+60+4*29+12)
    revealed=capture('minesweeper-reveal')
    different('Minesweeper safely reveals first cell',game,revealed,100)
    # Flag an unrevealed corner. A right click must not open the shell menu.
    click(66+18+12,90+60+12,'right')
    flag=capture('minesweeper-flag')
    assert_check('Minesweeper keeps right clicks within game',pixel(flag,800,650)==pixel(revealed,800,650))
    close(510)

    keyboard=launch('osk')
    assert_check('On-Screen Keyboard renders keys',len(set(region(keyboard,90,140,300,180)))>10)
    close(520)
    chars=launch('charmap')
    click(66+98+20,90+20)
    page=capture('charmap-next')
    different('Character Map changes Unicode pages',chars,page,1000)
    close()
    info=launch('msinfo32')
    assert_check('System Information renders data',len(set(region(info,90,120,400,250)))>10)
    close()

    resource=launch('resmon')
    oracle=out/'resmon-cpu-oracle.ppm'
    subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen',
                    '--bin','application-preview','--','--label','Logical processors: 4',str(oracle)],
                   cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
    expected=oracle.read_bytes()[-640*460*3:]
    roi=b''.join(expected[((10+row)*640+10)*3:((10+row)*640+260)*3] for row in range(24))
    assert_check('Resource Monitor reads four logical processors',region(resource,82,155,250,24)==roi)
    click(66+12+130+40,90+20)
    live_rows=((78,158,600,230),)
    cpu=capture('resmon-cpu-counters',live_regions=live_rows)
    time.sleep(1.2)
    refreshed=capture('resmon-cpu-refreshed',live_regions=live_rows)
    different('Resource Monitor CPU counters refresh while visible',
              region(cpu,78,158,600,230),region(refreshed,78,158,600,230),10)
    click(66+12+260+40,90+20)
    memory=capture('resmon-memory-counters')
    different('Resource Monitor CPU and Memory tabs show distinct counters',cpu,memory,1000)
    close()

    ease=launch('ease')
    click(66+100,90+196+18)
    keyboard=capture('ease-launches-keyboard')
    different('Ease of Access Center launches On-Screen Keyboard',ease,keyboard,10000)
    click(82+520-22,99)
    capture('ease-keyboard-closed')
    close()

    task=launch('taskmgr')
    click(66+12+2*130+40,90+20)
    performance=capture('taskmgr-kernel-performance')
    oracle=out/'taskmgr-cpu-oracle.ppm'
    subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen',
                    '--bin','application-preview','--','--label','Logical processors: 4',str(oracle)],
                   cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
    expected=oracle.read_bytes()[-640*460*3:]
    roi=b''.join(expected[((10+row)*640+10)*3:((10+row)*640+260)*3] for row in range(24))
    assert_check('Task Manager reads four logical processors from the kernel',region(performance,82,155,250,24)==roi)
    click(66+12+130+40,90+20)
    processes=capture('taskmgr-kernel-processes')
    different('Task Manager displays kernel Processes tab',performance,processes,1000)
    click(66+50,90+20)
    capture('taskmgr-applications-tab')
    click(26,height-20)
    capture('start-over-taskmgr')
    for char in 'calc':key(char)
    key('ret')
    capture('calc-over-taskmgr')
    pointer_latency('two-windows')
    click(26,height-20)
    capture('menu-over-two-windows')
    pointer_latency('two-windows-and-menu')
    key('esc')
    capture('menu-closed')
    # Minimize calculator; select its Task Manager row then End Task.
    click(82+350-90,99)
    task_with_calc=capture('taskmgr-two-tasks')
    click(66+90,90+65+27+12)
    capture('taskmgr-calculator-selected')
    click(66+170,90+424-68+15)
    ended=capture('taskmgr-end-calculator')
    different('Task Manager ends a selected desktop task',task_with_calc,ended,100)
    close()

    run=launch('run')
    for char in 'calc.exe':key('dot' if char=='.' else char)
    key('ret')
    running=capture('run-launches-calculator')
    different('Run resolves executable name and opens Calculator',run,running,10000)
    click(82+350-22,99)
    capture('run-calculator-closed')
    close(540)

    # Walk the production menu hierarchy and verify Back restores its parent,
    # including an empty Startup folder. Compare only the application pane so
    # a clock update cannot satisfy or invalidate these assertions.
    metrics=tomllib.loads((ROOT/'docs/desktop/win7-metrics.toml').read_text())
    menu=metrics['start_menu']
    taskbar_top=height-metrics['screen']['taskbar_height']
    menu_height=min(menu['height'],taskbar_top-12)
    top=taskbar_top-menu_height
    left=min(menu['width'],width-4)*menu['left_pane_width']//menu['width']
    row_height=min(menu['item_height'],max(0,menu_height-128)//7)
    def menu_pane(name):
        # Normalize keyboard focus as well as pointer hover. Entering a folder
        # focuses its row; returning focuses Back. Neither changes its contents.
        click(100,taskbar_top-menu['power_bottom_offset']+menu['search_height']//2)
        move(600,180)
        return region(capture(name),8,top+8,left-16,270)
    def program_row(index):
        click(100,top+10+index*row_height+row_height//2)
    def menu_back():
        click(100,taskbar_top-menu['all_programs_bottom_offset']+15)
    click(26,height-20)
    capture('catalog-start')
    menu_back()  # All Programs at the same location as Back.
    root=menu_pane('catalog-root')
    program_row(1)  # Accessories, after Default Programs.
    accessories=menu_pane('catalog-accessories')
    assert_check('All Programs opens Accessories folder',root!=accessories)
    program_row(2)  # Ease of Access, after Calculator and Command Prompt.
    ease=menu_pane('catalog-accessibility')
    assert_check('Accessories opens nested Ease of Access folder',accessories!=ease)
    menu_back()
    assert_check('Back from Ease of Access restores Accessories',menu_pane('catalog-back-accessories')==accessories)
    menu_back()
    assert_check('Back from Accessories restores program root',menu_pane('catalog-back-root')==root)
    program_row(4)  # Startup is empty on a fresh installation.
    startup=menu_pane('catalog-startup')
    assert_check('Startup folder is separate from application list',startup!=root)
    menu_back()
    assert_check('Back from Startup restores program root',menu_pane('catalog-back-startup')==root)
    key('esc')
    capture('catalog-closed')
    return {'passed':all(r['passed'] for r in records),'checks':records}
