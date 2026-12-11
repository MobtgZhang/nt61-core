#!/usr/bin/env python3
"""Exercise Rust Media Player through real HDA DMA in a disposable QEMU disk."""
import argparse
import array
import importlib.util
import json
import math
import pathlib
import subprocess
import struct
import sys
import time
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--images-dir', type=pathlib.Path, required=True)
    p.add_argument('--output', type=pathlib.Path, required=True)
    p.add_argument('--kvm', action='store_true')
    args = p.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    fixture = args.output / 'tone.wav'
    mp3 = args.output / 'tone.mp3'
    subprocess.run(['ffmpeg', '-loglevel', 'error', '-y', '-f', 'lavfi', '-i',
                    'sine=frequency=440:duration=30:sample_rate=48000', '-ac', '2', str(fixture)], check=True)
    subprocess.run(['ffmpeg', '-loglevel', 'error', '-y', '-i', str(fixture),
                    '-codec:a', 'libmp3lame', '-b:a', '96k', str(mp3)], check=True)
    boot = load('media_boot', ROOT / 'scripts/test-desktop-boot.py')
    session = load('media_session', ROOT / 'scripts/test-session-controls.py')
    original = boot.command_for

    def command_for(arch, out, qmp_path, cpus, gpu, disk_copy, *rest):
        command = original(arch, out, qmp_path, cpus, gpu, disk_copy, *rest)
        for src in (fixture, mp3):
            subprocess.run([str(ROOT / 'target/debug/build-tool'), '--cp', '--partition', '2',
                            '--src', str(src), '--dst', f'{disk_copy}:Users/Administrator/Music/{src.name}'],
                           cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
        command += ['-audiodev', f'wav,id=audio0,path={out / "hardware-output.wav"}',
                    '-device', 'intel-hda', '-device', 'hda-duplex,audiodev=audio0']
        if args.kvm:
            command[command.index('max')] = 'host'
            command += ['-accel', 'kvm']
        return command

    def desktop(qmp, out, *_):
        c = session.Checks(qmp, out)
        def text(value):
            for ch in value:
                c.key('shift-' + ch.lower() if ch.isupper() else
                      {' ': 'spc', '\\': 'backslash', ':': 'shift-semicolon', '.': 'dot',
                       '-': 'minus'}.get(ch, ch))
        recording = out / 'hardware-output.wav'
        levels = {}
        def audio(name, audible):
            c.capture(name)
            # Skip transition/tail and measure only samples generated after the action.
            time.sleep(.65)
            offset = recording.stat().st_size
            time.sleep(1.0)
            pcm = recording.read_bytes()[offset:]
            samples = array.array('h', pcm[:len(pcm)//2*2])
            if sys.byteorder != 'little':
                samples.byteswap()
            rms = math.sqrt(sum(v*v for v in samples) / max(1, len(samples)))
            levels[name] = {'rms': round(rms, 3), 'samples': len(samples)}
            if audible:
                # Verify the decoded fixture, not merely nonzero output. QEMU's
                # WAV backend may resample the 48 kHz guest stream to 44.1 kHz.
                header = recording.open('rb')
                with header:
                    wav_header = header.read(44)
                channels, rate = struct.unpack_from('<HI', wav_header, 22)
                signal = samples[::channels]
                re = sum(v * math.cos(2 * math.pi * 440 * i / rate) for i, v in enumerate(signal))
                im = sum(v * math.sin(2 * math.pi * 440 * i / rate) for i, v in enumerate(signal))
                power = sum(v*v for v in signal)
                ratio = 2 * (re*re + im*im) / max(1, len(signal) * power)
                levels[name]['tone_440hz_power_ratio'] = round(ratio, 4)
            (out / 'playback-levels.json').write_text(json.dumps(levels, indent=2)+'\n')
            c.record(name, len(samples) > 1000 and (rms > 100 if audible else rms < 1))
            if audible:
                c.record(name + '-decodes-440hz-source', ratio > .7)
            return rms
        def open_file(path):
            c.key('ctrl-o'); text(path); c.key('ret'); time.sleep(.8)
        c.key('esc'); c.click(26, 748); text('wmplayer'); c.key('ret'); time.sleep(.8)
        c.label('media-player-library', 'Organize', 79, 130, maximum=100)
        c.capture('media-player-library')
        open_file('C:\\Users\\Administrator\\Music\\tone.wav')
        high = audio('wav-produces-hardware-pcm', True)
        c.key('ctrl-p'); audio('pause-clears-dma-media', False)
        c.key('ctrl-p'); audio('resume-produces-pcm', True)
        c.click(568, 565)  # 20% media volume on the independent mixer channel.
        low = audio('lower-volume-produces-pcm', True)
        c.record('volume-changes-hardware-amplitude', .15 < low/high < .7)
        c.click(530, 563); audio('mute-clears-hardware-pcm', False)
        c.click(530, 563); audio('unmute-restores-hardware-pcm', True)
        c.click(450, 531); audio('seek-keeps-playing', True)
        c.key('ctrl-s'); audio('stop-clears-dma-media', False)
        c.capture('media-player-stopped')
        open_file('C:\\Users\\Administrator\\Music\\tone.mp3')
        audio('mp3-produces-hardware-pcm', True)
        c.click(650, 105)  # Play tab opens the list pane.
        c.click(710, 173)  # Save list.
        text('C:\\Users\\Administrator\\Music\\saved.wpl'); c.key('ret'); time.sleep(.8)
        c.capture('media-player-saved-playlist')
        c.key('ctrl-s'); audio('mp3-stop-clears-output', False)
        open_file('C:\\Users\\Administrator\\Music\\saved.wpl')
        audio('wpl-reopens-and-plays', True)
        c.key('alt-f4'); audio('close-clears-output', False)
        return {'passed': True, 'checks': c.records, 'levels': levels}

    boot.command_for = command_for
    boot.check_login_ui = lambda qmp, *_: (qmp.call('human-monitor-command',
        **{'command-line': 'sendkey ret 50'}) or {'passed': True})
    boot.check_start_menu = desktop
    boot.check_shell_ui = lambda *_: {'passed': True}
    opts = SimpleNamespace(output=args.output, images_dir=args.images_dir.resolve(), timeout=300,
        cpus=4, gpu='virtio', format='ntfs', launcher='qemu', input_rounds=1, shell_ui=True)
    return 0 if boot.run('x86_64', opts) else 1


if __name__ == '__main__':
    raise SystemExit(main())
