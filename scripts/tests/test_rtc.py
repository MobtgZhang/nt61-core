"""Exercise shipping RTC decoders and real QEMU MMIO, without guest disks."""
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]

RUST = r'''#![allow(dead_code)]
mod hal {
 pub mod x86_64 { pub mod cmos {
  pub fn hal_query_real_time_clock()->Option<crate::hal::common::cmos::TimeFields>{None}
 }}
 pub mod common {
  #[path="ROOT/crates/hal/src/hal/common/cmos.rs"] pub mod cmos;
  #[path="ROOT/crates/hal/src/hal/common/rtc.rs"] pub mod rtc;
 }
}
use hal::common::{cmos::TimeFields,rtc::*};
fn toy(month:u32,day:u32,hour:u32,minute:u32,second:u32)->u32 {
 (month<<26)|(day<<21)|(hour<<16)|(minute<<10)|(second<<4)
}
#[test] fn unix_boundaries_and_weekday() {
 assert_eq!(unix_seconds_to_time_fields(0),Some(TimeFields::new(1970,1,1,0,0,0,5)));
 assert_eq!(unix_seconds_to_time_fields(951782400),Some(TimeFields::new(2000,2,29,0,0,0,3)));
 assert_eq!(unix_seconds_to_time_fields(4107542400),Some(TimeFields::new(2100,3,1,0,0,0,2)));
 assert_eq!(unix_seconds_to_time_fields(u32::MAX as u64),Some(TimeFields::new(2106,2,7,6,28,15,1)));
 assert_eq!(unix_seconds_to_time_fields(253402300799),Some(TimeFields::new(9999,12,31,23,59,59,6)));
 assert_eq!(unix_seconds_to_time_fields(253402300800),None);
 assert_eq!(unix_seconds_to_time_fields(u64::MAX),None);
}
#[test] fn goldfish_low_must_latch_high() {
 let ns=1794659696u64*1_000_000_000+999_999_999;
 let mut offsets=Vec::new();
 let t=read_goldfish(|offset| {offsets.push(offset);match offset {0=>ns as u32,4=>(ns>>32) as u32,_=>panic!()}});
 assert_eq!(offsets,[0,4]);
 assert_eq!(t,Some(TimeFields::new(2026,11,14,12,34,56,7)));
 assert_eq!(read_goldfish(|_|u32::MAX),None,"signed pre-epoch counter");
}
#[test] fn ls7a_retry_year_rollover_and_ignore_fraction() {
 let mut values=[126,toy(12,31,23,59,59),127,toy(1,1,0,0,0),
                 127,toy(1,1,0,0,0)|1,127,toy(1,1,0,0,0)|2].into_iter();
 let mut addresses=Vec::new();
 let t=read_ls7a(|offset|{addresses.push(offset);values.next().unwrap()});
 assert_eq!(t,Some(TimeFields::new(2027,1,1,0,0,0,6)));
 assert_eq!(addresses,[0x30,0x2c,0x30,0x2c,0x30,0x2c,0x30,0x2c]);
}
#[test] fn ls7a_rejects_disabled_invalid_or_unstable_clock() {
 assert_eq!(read_ls7a(|_|0),None);
 for (year,fields) in [(200,toy(2,29,0,0,0)),(126,toy(11,31,0,0,0)),
                      (126,toy(0,1,0,0,0)),(126,toy(1,1,24,0,0)),
                      (126,toy(1,1,0,60,0)),(126,toy(1,1,0,0,60))] {
  assert_eq!(read_ls7a(|offset|if offset==0x30{year}else{fields}),None);
 }
 let mut reads=0;
 assert_eq!(read_ls7a(|_|{reads+=1;reads}),None);
 assert_eq!(reads,32,"unstable RTC must terminate after bounded retries");
 assert_eq!(read_ls7a(|offset|if offset==0x30{100}else{toy(2,29,0,0,0)}),
            Some(TimeFields::new(2000,2,29,0,0,0,3)));
 assert_eq!(read_ls7a(|offset|if offset==0x30{0}else{toy(1,1,0,0,0)}),
            Some(TimeFields::new(1900,1,1,0,0,0,2)));
}
#[test] fn actual_qemu_registers() {
 let expected=Some(TimeFields::new(2026,11,14,12,34,56,7));
 for case in std::env::var("QEMU_RTC_CASES").unwrap().split(';') {
  let v:Vec<u64>=case.split(',').map(|x|x.parse().unwrap()).collect();
  match v[0] {
   0=>assert_eq!(unix_seconds_to_time_fields(v[1]),expected),
   1=>assert_eq!(read_goldfish(|offset|v[if offset==0{1}else{2}] as u32),expected),
   2=>assert_eq!(read_ls7a(|offset|v[if offset==0x30{1}else{2}] as u32),expected),
   _=>panic!(),
  }
 }
}
'''


def qemu_registers(arch, directory):
    path = directory / (arch + '.qtest')
    args = ['qemu-system-' + arch, '-machine', 'virt', '-m', '256M',
            '-display', 'none', '-serial', 'none', '-S',
            '-qtest', 'unix:' + str(path) + ',server=on,wait=off',
            '-rtc', 'base=2026-11-14T12:34:56,clock=vm']
    if arch == 'aarch64':
        args += ['-cpu', 'cortex-a57']
    if arch == 'riscv64':
        args += ['-bios', 'none']
    process = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 5
        while not path.exists():
            if process.poll() is not None:
                raise RuntimeError(process.stderr.read().decode())
            if time.monotonic() > deadline:
                raise TimeoutError('No qtest socket: ' + arch)
            time.sleep(0.02)
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(5)
            connection.connect(str(path))
            with connection.makefile('rwb', buffering=0) as stream:
                def call(command):
                    stream.write((command + '\n').encode())
                    reply = stream.readline().decode().split()
                    if not reply or reply[0] != 'OK':
                        raise RuntimeError(str(reply))
                    return int(reply[1], 0) if len(reply) > 1 else None

                if arch == 'aarch64':
                    return [0, call('readl 0x9010000')]
                if arch == 'riscv64':
                    return [1, call('readl 0x101000'), call('readl 0x101004')]
                # Reset leaves TOY disabled. Enabling only EO+TOYEN must
                # expose the clock without setting a fabricated calendar.
                call('writel 0x100d0140 0x900')
                return [2, call('readl 0x100d0130'), call('readl 0x100d012c')]
    finally:
        process.terminate()
        process.communicate(timeout=5)


class RealTimeClocks(unittest.TestCase):
    def test_calendar_protocols_and_real_qemu_devices(self):
        import os
        for arch in ('aarch64', 'riscv64', 'loongarch64'):
            self.assertIsNotNone(shutil.which('qemu-system-' + arch))
        with tempfile.TemporaryDirectory(prefix='nt61-rtc-') as temporary:
            directory = pathlib.Path(temporary)
            cases = [qemu_registers(arch, directory) for arch in ('aarch64', 'riscv64', 'loongarch64')]
            source = directory / 'test.rs'
            source.write_text(RUST.replace('ROOT', str(ROOT)))
            binary = directory / 'test'
            build = subprocess.run(['rustc', '--edition=2021', '--test', str(source), '-o', str(binary)],
                                   capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            environment = dict(os.environ, QEMU_RTC_CASES=';'.join(','.join(map(str, c)) for c in cases))
            result = subprocess.run([str(binary)], capture_output=True, text=True, env=environment, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            print('RTC registers from real QEMU devices:', cases)
            print(result.stdout)


if __name__ == '__main__':
    unittest.main()
