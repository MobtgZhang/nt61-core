#!/usr/bin/env python3
"""Measure hotkey-to-first-painted Task Manager tab in a disposable QEMU guest."""
import importlib.util,pathlib,time,json,argparse
from types import SimpleNamespace
import subprocess
ROOT=pathlib.Path(__file__).resolve().parents[1]
def load(n,p):
 s=importlib.util.spec_from_file_location(n,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
boot=load('boot',ROOT/'scripts/test-desktop-boot.py');session=load('session',ROOT/'scripts/test-session-controls.py')
def check(qmp,out,*_):
 c=session.Checks(qmp,out);c.key('esc'); results=[]
 mask_path=out/'glyph-mask.ppm'
 subprocess.run(['cargo','run','-q','-p','nt61-desktop','--features','resource-gen','--bin','application-preview','--','--text','Applications',str(mask_path)],cwd=ROOT,check=True)
 mask=mask_path.read_bytes()[-640*460*3:]
 points=[(x,y) for y in range(24) for x in range(144) if min(mask[((y+10)*640+x+10)*3:((y+10)*640+x+10)*3+3])>205]
 assert len(points)>10
 for i in range(4):
  start=time.monotonic();qmp.call('human-monitor-command',**{'command-line':'sendkey ctrl-shift-esc 30'})
  deadline=start+20;found=False
  while time.monotonic()<deadline:
   p=out/'timing-current.ppm';qmp.call('screendump',filename=str(p));data=p.read_bytes()[-1024*768*3:]
   # Match actual Applications tab glyph pixels, independent of screenshot compression.
   if sum(max(data[((123+y)*1024+79+x)*3:((123+y)*1024+79+x)*3+3])<70 for x,y in points)/len(points) >= .90:
    results.append(time.monotonic()-start);found=True;break
   time.sleep(.02)
  if not found: raise RuntimeError('Task Manager failed to paint')
  c.key('alt-f4');time.sleep(.3)
 (out/'open-timings.json').write_text(json.dumps(results,indent=2));return {'passed':True,'seconds':results}
def login(qmp,*_):
 qmp.call('human-monitor-command',**{'command-line':'sendkey ret 50'});return {'passed':True}
boot.check_login_ui=login;boot.check_start_menu=check;boot.check_shell_ui=lambda *_:{'passed':True}
p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);p.add_argument('--images-dir',type=pathlib.Path,required=True);args=p.parse_args()
options=SimpleNamespace(output=args.output,images_dir=args.images_dir,timeout=240,cpus=4,gpu='virtio',format='ntfs',launcher='qemu',input_rounds=1,shell_ui=True)
raise SystemExit(0 if boot.run('x86_64',options) else 1)
