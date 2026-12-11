#!/usr/bin/env python3
"""Verify normal desktop boot acquires a real lease through QEMU user NAT.

Uses a disposable system disk and captures Ethernet frames; a static address
or a synthetic 'connected' adapter cannot satisfy the DHCP assertion.
"""
import argparse
import importlib.util
import json
import http.server
import threading
import pathlib
import struct
import time
import wave
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]


def frames(path):
    data = path.read_bytes()
    if len(data) < 24:
        return []
    endian = '<' if data[:4] == b'\xd4\xc3\xb2\xa1' else '>'
    offset, result = 24, []
    while offset + 16 <= len(data):
        length = struct.unpack_from(endian + 'IIII', data, offset)[2]
        offset += 16
        if offset + length > len(data):
            break
        result.append(data[offset:offset + length])
        offset += length
    return result


def dhcp_types(path):
    result = []
    for frame in frames(path):
        if len(frame) < 42 or frame[12:14] != b'\x08\x00' or frame[23] != 17:
            continue
        udp = 14 + (frame[14] & 15) * 4
        if frame[udp:udp + 4] not in (b'\x00D\x00C', b'\x00C\x00D'):
            continue
        payload = frame[udp + 8:]
        if len(payload) < 240 or payload[236:240] != b'\x63\x82\x53\x63':
            continue
        offset = 240
        while offset < len(payload):
            option = payload[offset]
            offset += 1
            if option == 255:
                break
            if option == 0:
                continue
            if offset >= len(payload):
                break
            length = payload[offset]
            offset += 1
            if option == 53 and length == 1 and offset < len(payload):
                result.append(payload[offset])
            offset += length
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--images-dir', type=pathlib.Path, required=True)
    parser.add_argument('--nic', choices=['virtio-net-pci', 'e1000', 'rtl8139'], default='virtio-net-pci')
    parser.add_argument('--kvm', action='store_true')
    parser.add_argument('--audio', action='store_true', help='Also require HDA PCM output with NAT enabled')
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
    boot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(boot)
    original = boot.command_for
    marker=b'NT61 real TCP download fixture\n'
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.send_header('Content-Length',str(len(marker))); self.end_headers(); self.wfile.write(marker)
        def log_message(self,*args): pass
    server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()

    def command_for(arch, out, *rest):
        command = original(arch, out, *rest)
        index = command.index('-net')
        del command[index:index + 2]
        command += ['-netdev', 'user,id=nat0', '-device', args.nic + ',netdev=nat0',
                    '-object', 'filter-dump,id=packets,netdev=nat0,file=' + str(out / 'network.pcap')]
        if args.audio:
            command += ['-audiodev', f'wav,id=audio0,path={out / "hardware-output.wav"}',
                        '-device', 'intel-hda', '-device', 'hda-duplex,audiodev=audio0']
        if args.kvm:
            command[command.index('max')] = 'host'
            command += ['-accel', 'kvm']
        return command

    def check(qmp, out, screen, *rest):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            types = dhcp_types(out / 'network.pcap')
            if all(value in types for value in (1, 2, 3, 5)):
                break
            time.sleep(.1)
        passed = all(value in types for value in (1, 2, 3, 5))
        def key(value):
            qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + value + ' 30'})
            time.sleep(.08)

        def text(value):
            for char in value:
                key({' ': 'spc', '.': 'dot', '-': 'minus', '/':'slash', ':':'shift-semicolon'}.get(char, char))

        key('esc')
        qmp.call('input-send-event', events=[{'type': 'abs', 'data': {'axis': 'x', 'value': 26 * 32767 // 1023}},
                                            {'type': 'abs', 'data': {'axis': 'y', 'value': 748 * 32767 // 767}}])
        for down in (True, False):
            qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': down}}])
            time.sleep(.1)
        time.sleep(.6); text('cmd'); time.sleep(.5); key('ret'); time.sleep(1)
        text('ping -n 1 10.0.2.2'); key('ret'); time.sleep(3)
        text('nslookup localhost'); key('ret'); time.sleep(5)
        text(f'certutil -urlcache -split -f http://10.0.2.2:{server.server_port}/probe tcp.txt'); key('ret'); time.sleep(5)
        text('type tcp.txt'); key('ret'); time.sleep(1)
        packets = frames(out / 'network.pcap')
        icmp_reply = any(len(p) > 42 and p[12:14] == b'\x08\x00' and p[23] == 1
                         and p[26:30] == b'\x0a\x00\x02\x02'
                         and p[14 + (p[14] & 15) * 4] == 0 for p in packets)
        dns_reply = any(len(p) > 54 and p[12:14] == b'\x08\x00' and p[23] == 17
                        and p[26:30] == b'\x0a\x00\x02\x03'
                        and p[14 + (p[14] & 15) * 4:16 + (p[14] & 15) * 4] == b'\x00\x35'
                        for p in packets)
        tcp_segments=[]
        for p in packets:
            if len(p)<54 or p[12:14]!=b'\x08\x00' or p[23]!=6: continue
            offset=14+(p[14]&15)*4
            if len(p)<offset+20: continue
            source,dest,seq,ack=struct.unpack_from('>HHII',p,offset)
            data=p[offset+((p[offset+12]>>4)*4):14+int.from_bytes(p[16:18],'big')]
            tcp_segments.append((source,dest,seq,ack,p[offset+13],data))
        tcp_get=any(dest==server.server_port and data.startswith(b'GET /probe HTTP/1.0') for source,dest,seq,ack,flags,data in tcp_segments)
        tcp_marker=any(source==server.server_port and marker in data for source,dest,seq,ack,flags,data in tcp_segments)
        completed=[(seq+len(data))&0xffffffff for source,dest,seq,ack,flags,data in tcp_segments if source==server.server_port and marker in data]
        # ACKs are cumulative: a response immediately followed by FIN may be
        # acknowledged together. FIN consumes one sequence number.
        finished = {((seq + len(data) + 1) & 0xffffffff)
                    for source, dest, seq, ack, flags, data in tcp_segments
                    if source == server.server_port and flags & 1
                    and ((seq + len(data)) & 0xffffffff) in completed}
        tcp_ack=any(dest==server.server_port and flags&16 and (ack in completed or ack in finished) for source,dest,seq,ack,flags,data in tcp_segments)
        qmp.call('screendump', filename=str(out / 'network-command.ppm'))
        result = {'passed': passed and icmp_reply and dns_reply and tcp_get and tcp_marker and tcp_ack,
                  'dhcp_message_types': types, 'icmp_gateway_reply': icmp_reply,
                  'dns_dhcp_server_reply': dns_reply, 'nic': args.nic,
                  'tcp_http_get':tcp_get,'tcp_response_payload':tcp_marker,'tcp_payload_acknowledged':tcp_ack}
        (out / 'network-checks.json').write_text(json.dumps(result, indent=2) + '\n')
        print('real DHCP DISCOVER/OFFER/REQUEST/ACK:', passed, types, flush=True)
        return result

    boot.command_for = command_for
    boot.check_start_menu = check
    options = SimpleNamespace(output=args.output, timeout=240, cpus=4, gpu='virtio',
                              format='ntfs', launcher='qemu', input_rounds=1,
                              images_dir=args.images_dir.resolve())
    try:
        passed=boot.run('x86_64', options)
        if args.audio:
            out=args.output/'x86_64'
            with wave.open(str(out/'hardware-output.wav'),'rb') as wav:
                data=wav.readframes(wav.getnframes())
                nonzero=sum(int.from_bytes(data[i:i+2],'little',signed=True)!=0 for i in range(0,len(data)-1,2))
            (out/'combined-audio-checks.json').write_text(json.dumps({'passed':passed and nonzero>1000,'nonzero_samples':nonzero},indent=2)+'\n')
            passed=passed and nonzero>1000
        return 0 if passed else 1
    finally: server.shutdown(); server.server_close()


if __name__ == '__main__':
    raise SystemExit(main())
