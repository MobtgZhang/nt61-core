#!/usr/bin/env python3
"""Measure cursor latency over real application buttons with overlapping windows."""
import json
import time


def check(qmp, out, screen):
    width, height = screen['width'], screen['height']
    path = out / 'pointer-stress.ppm'
    metrics = {}

    def key(name):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + name})
        time.sleep(.1)

    def move(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x*32767//(width-1)}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y*32767//(height-1)}}])

    def click(x, y):
        move(x, y)
        for down in (True, False):
            qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': down}}])
            time.sleep(.15)

    def capture():
        qmp.call('screendump', filename=str(path))
        return path.read_bytes()[-width*height*3:]

    def roi(data, x, y):
        return b''.join(data[((y+r)*width+x)*3:((y+r)*width+x+24)*3] for r in range(24))

    def launch(name):
        click(26, height-20)
        time.sleep(.5)
        for char in name:
            key(char)
        time.sleep(.6)
        key('ret')
        time.sleep(1.5)

    def measure(name, points):
        # Record the final cursor AND hover appearance at each destination.
        # A generic pixel delta can mistake a button's earlier hover repaint
        # for the cursor arriving and then time out on the following sample.
        expected = {}
        for x, y in points:
            move(x, y)
            time.sleep(1)
            expected[x, y] = roi(capture(), x, y)
        move(850, 400)
        time.sleep(.8)
        before = capture()
        samples = []
        for x, y in points*4:
            old = roi(before, x, y)
            target = expected[x, y]
            if old == target:
                raise RuntimeError('Cursor measurement has no distinguishable destination: '+name)
            started = time.monotonic()
            move(x, y)
            while True:
                after = capture()
                if roi(after, x, y) == target:
                    samples.append(round((time.monotonic()-started)*1000, 2))
                    before = after
                    break
                if time.monotonic()-started > 5:
                    raise RuntimeError(f'Cursor did not reach ({x}, {y}) in {name}; samples: {samples}')
                time.sleep(.01)
        metrics[name] = {'samples_ms': samples, 'median_ms': sorted(samples)[len(samples)//2],
                         'maximum_ms': max(samples)}
        (out/'pointer-stress.json').write_text(json.dumps(metrics, indent=2)+'\n')

    key('esc')
    for _ in range(5):
        launch('charmap')
    launch('calc')
    qmp.call('screendump', filename=str(out/'six-windows-initial.ppm'))
    measure('six-windows-desktop', [(900,450),(850,400)])
    measure('six-windows-button-hover', [(90,235),(160,235)])
    click(26, height-20)
    time.sleep(1)
    measure('six-windows-start-menu', [(90,115),(90,155)])
    return {'passed': all(item['maximum_ms'] < 350 for item in metrics.values()), 'metrics': metrics}
