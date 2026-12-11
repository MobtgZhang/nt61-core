"""Run the shipping MADT CPU parser against enabled, sparse and malformed CPUs."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]

class SmpTopology(unittest.TestCase):
    def test_enabled_processors_and_malformed_tables(self):
        source = r'''#![allow(dead_code)]
#[path="SOURCE"] mod smp;
fn madt(kind:u8, size:usize, id_at:usize, flags_at:usize, ids:&[(u64,bool)]) -> Vec<u8> {
 let mut b=vec![0;44+size*ids.len()]; b[..4].copy_from_slice(b"APIC");
 let len=b.len() as u32; b[4..8].copy_from_slice(&len.to_le_bytes());
 for (i,&(id,on)) in ids.iter().enumerate(){let r=&mut b[44+i*size..44+(i+1)*size];
  r[0]=kind;r[1]=size as u8;
  let width=if kind==17 {4}else{8};r[id_at..id_at+width].copy_from_slice(&id.to_le_bytes()[..width]);
  r[flags_at..flags_at+4].copy_from_slice(&(on as u32).to_le_bytes());
 }
 fix(&mut b); b
}
fn fix(b:&mut[u8]){b[9]=0;b[9]=0u8.wrapping_sub(b.iter().fold(0u8,|s,v|s.wrapping_add(*v)));}
#[test] fn actual_hardware_ids_not_count_or_dense_assumptions(){
 for (kind,size,at,flags) in [(11,80,68,12),(24,36,8,4),(17,15,7,11)] {
  let b=madt(kind,size,at,flags,&[(0,true),(2,true),(4,false),(9,true),(2,true)]);
  let mut p=smp::processors_from_madt(&b,kind).unwrap();assert_eq!(&p.ids[..p.count],&[0,2,9]);
  p.bootstrap_first(9); assert_eq!(&p.ids[..p.count],&[9,2,0]);
 }
}
#[test] fn reject_corrupt_and_short_records(){
 let b=madt(11,80,68,12,&[(0,true)]);
 let mut bad=b.clone();bad[44+1]=0;fix(&mut bad);assert!(smp::processors_from_madt(&bad,11).is_none());
 let mut bad=b.clone();bad.truncate(45);let n=bad.len()as u32;bad[4..8].copy_from_slice(&n.to_le_bytes());fix(&mut bad);assert!(smp::processors_from_madt(&bad,11).is_none());
 let mut bad=b.clone();bad[50]^=1;assert!(smp::processors_from_madt(&bad,11).is_none());
}
#[test] fn omitted_boot_processor_always_owns_logical_zero(){
 let mut p=smp::ProcessorTopology::empty();p.bootstrap_first(8);assert_eq!(&p.ids[..p.count],&[8]);
 for id in 0..64 {p.add(id);}assert_eq!(p.count,64);
 p.bootstrap_first(99);assert_eq!(p.ids[0],99);assert_eq!(p.count,64);
 assert_eq!(p.ids[..p.count].iter().filter(|&&id|id==99).count(),1);
}
'''.replace('SOURCE', str(ROOT/'crates/arch/src/arch/common/smp.rs'))
        with tempfile.TemporaryDirectory(prefix='nt61-smp-topology-') as directory:
            src=pathlib.Path(directory)/'test.rs';src.write_text(source);binary=src.with_suffix('')
            result=subprocess.run(['rustc','--edition=2021','--test',str(src),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            result=subprocess.run([str(binary)],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
if __name__=='__main__':unittest.main()
