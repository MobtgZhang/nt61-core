#!/usr/bin/env python3
"""Boot with Intel HDA, record the hardware output, and require real PCM audio."""
import argparse
import importlib.util
import json
import pathlib
import time
import wave
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--images-dir', type=pathlib.Path, required=True)
    parser.add_argument('--kvm', action='store_true')
    parser.add_argument('--persist-reboot', action='store_true',
                        help='Verify saved settings after resetting a disposable disk copy')
    parser.add_argument('--shutdown', action='store_true',
                        help='Also require guest power-off and nonzero shutdown PCM')
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
    boot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(boot)
    original = boot.command_for
    def command_for(arch, out, *rest):
        command = original(arch, out, *rest)
        command += ['-audiodev', f'wav,id=audio0,path={out / "hardware-output.wav"}',
                    '-device', 'intel-hda', '-device', 'hda-duplex,audiodev=audio0']
        if args.persist_reboot:
            command = [arg.replace(',snapshot=on', '') if ',id=hd0,' in arg else arg for arg in command]
            command.remove('-no-reboot')
        if args.shutdown:
            command += ['-no-shutdown']
        if args.kvm:
            command[command.index('max')] = 'host'
            command += ['-accel', 'kvm']
        return command
    boot.command_for = command_for
    def check(qmp, out, *rest):
        test_spec = importlib.util.spec_from_file_location('session_checks', ROOT / 'scripts/test-session-controls.py')
        checks_module = importlib.util.module_from_spec(test_spec)
        test_spec.loader.exec_module(checks_module)
        c = checks_module.Checks(qmp, out)
        c.key('esc'); c.click(26,748); c.click(340,376)
        c.click(260,365); c.click(260,170)
        c.label('hda-playback-device', 'Default Device', 196,230,maximum=150)
        c.click(468,302)
        c.label('save-output-volume', 'Volume: 50%', 180,265)
        c.click(280,348)
        c.label('save-output-mute', '[x] Mute', 256,335)
        # Reopen the applet to read back the saved configuration through the
        # service boundary, rather than checking the clicked widget alone.
        c.key('alt-f4')
        c.click(310,78)  # Bring the still-open Hardware and Sound category forward.
        c.click(260,170)
        c.label('reload-output-volume', 'Volume: 50%', 180,265)
        c.label('reload-output-mute', '[x] Mute', 256,335)
        c.click(280,348)
        c.label('unmute-output', '[ ] Mute', 256,335)
        c.click(660,470)
        time.sleep(2)
        c.click(455,126)
        c.label('windows-sound-scheme', 'Program Events:', 180,214)
        c.click(210,250)  # Startup event, then play it through HDA.
        c.click(660,470)
        time.sleep(2)
        # The tray must change the same persisted output, rather than a second
        # software-only volume that disagrees with Sound properties.
        c.click(922,748); c.click(922,511); c.click(922,670); c.key('esc')
        c.key('alt-f4'); c.click(310,78); c.click(260,170)
        c.click(210,126)
        c.label('tray-volume-reaches-sound-properties', 'Volume: 100%', 180,265)
        c.label('tray-mute-reaches-sound-properties', '[x] Mute', 256,335)
        if args.persist_reboot:
            serial = out / 'serial.log'
            count = serial.read_text(errors='replace').count('[LOGONUI] assets loaded')
            desktops = serial.read_text(errors='replace').count('[EXPLORER] desktop frame ready')
            qmp.call('system_reset')
            deadline = time.monotonic() + 80
            while serial.read_text(errors='replace').count('[LOGONUI] assets loaded') <= count:
                if time.monotonic() >= deadline:
                    raise RuntimeError('Reset did not reach LogonUI')
                time.sleep(.25)
            time.sleep(.5); c.key('ret')
            deadline = time.monotonic() + 25
            while serial.read_text(errors='replace').count('[EXPLORER] desktop frame ready') <= desktops:
                if time.monotonic() >= deadline:
                    raise RuntimeError('Reset did not reach Explorer')
                time.sleep(.25)
            c.key('esc'); c.click(26,748); c.click(340,376)
            c.click(260,365); c.click(260,170)
            c.label('volume-survives-machine-reset', 'Volume: 100%', 180,265)
            c.label('mute-survives-machine-reset', '[x] Mute', 256,335)
        c.click(280,348)
        c.label('restored-output-unmutes', '[ ] Mute', 256,335)
        if args.shutdown:
            for _ in range(3):
                c.key('alt-f4')
            c.key('alt-f4')
            # Aero title text is blue (0x142536), not the black applet font.
            c.label('shutdown-confirmation', 'Shut Down Windows', 304,245, maximum=100)
            time.sleep(2)
            recording = out / 'hardware-output.wav'
            offset = recording.stat().st_size
            c.key('ret')
            deadline = time.monotonic() + 20
            while qmp.call('query-status')['status'] != 'shutdown':
                if time.monotonic() >= deadline:
                    raise RuntimeError('Guest did not power off')
                time.sleep(.2)
            pcm = recording.read_bytes()[offset:]
            nonzero = sum(int.from_bytes(pcm[i:i+2], 'little', signed=True) != 0 for i in range(0,len(pcm)-1,2))
            c.record('shutdown-produces-hardware-pcm', nonzero > 1000)
            (out / 'shutdown-audio-checks.json').write_text(json.dumps({'passed': True,'nonzero_samples': nonzero})+'\n')
        (out / 'sound-settings-checks.json').write_text(json.dumps(c.records,indent=2)+'\n')
        return {'passed': True, 'checks': c.records}
    boot.check_start_menu = check
    options = SimpleNamespace(output=args.output, timeout=240, cpus=4, gpu='virtio',
                              format='ntfs', launcher='qemu', input_rounds=1,
                              images_dir=args.images_dir.resolve())
    passed = boot.run('x86_64', options)
    out = args.output / 'x86_64'
    recording = out / 'hardware-output.wav'
    result = {'passed': False}
    if recording.exists():
        with wave.open(str(recording), 'rb') as wav:
            pcm = wav.readframes(wav.getnframes())
            samples = [int.from_bytes(pcm[i:i+2], 'little', signed=True) for i in range(0, len(pcm)-1, 2)]
            nonzero = sum(value != 0 for value in samples)
            result = {'passed': passed and nonzero > 1000,
                      'channels': wav.getnchannels(), 'rate': wav.getframerate(),
                      'frames': wav.getnframes(), 'nonzero_samples': nonzero,
                      'peak': max(map(abs, samples), default=0)}
    (out / 'audio-checks.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result), flush=True)
    return 0 if result['passed'] else 1

if __name__ == '__main__':
    raise SystemExit(main())
