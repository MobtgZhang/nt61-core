#[path = "../../crates/ntoskrnl/src/mm/bootstrap_region.rs"]
mod production;

#[test]
fn fragmented_two_gib_boot_uses_other_firmware_islands() {
    let map: Vec<_> = include_str!("../fixtures/boot-2g-memory.tsv").lines()
        .filter(|line| !line.starts_with('#')).map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (u64::from_str_radix(&fields[0][2..],16).unwrap(),
             u64::from_str_radix(&fields[1][2..],16).unwrap(),fields[2].parse().unwrap())
        }).collect();
    let selected = production::select(map.len(), |i| map[i],512*1024*1024).unwrap();
    assert!(selected.usable > 160*1024*1024,"largest descriptor alone discards usable pages: {selected:?}");
    assert!(selected.size <= 512*1024*1024);
    assert!(selected.base >= 0x100000);
}

#[test]
fn capacity_bound_can_select_a_window_ending_inside_a_descriptor() {
    // Starting at either free descriptor misses one half of the 10-page run.
    let b=0x100000;
    let map=[(b,12*4096,7),(b+12*4096,2*4096,6),(b+14*4096,8*4096,7)];
    let selected=production::select(map.len(),|i|map[i],10*4096).unwrap();
    assert_eq!(selected.usable,10*4096);
    assert_eq!(selected.base,b);
}

#[test]
fn spans_reserved_and_unlisted_holes_without_counting_them_as_ram() {
    let b=0x100000;
    let map=[(b,4*4096,7),(b+4*4096,2*4096,6),(b+8*4096,4*4096,7)];
    let selected=production::select(map.len(),|i|map[i],12*4096).unwrap();
    assert_eq!(selected,production::Region { base:b,size:12*4096,usable:8*4096 });
    assert_eq!(production::select(1,|_|(b,4096,6),4096),None);
    assert_eq!(production::select(1,|_|(u64::MAX-4095,8192,7),4096),None);
    assert_eq!(production::select(map.len(),|i|map[i],0),None);
}

#[test]
fn selected_usable_capacity_matches_page_by_page_search() {
    let b=0x100000;
    let mut seed=0x71a9023bu32;
    for _ in 0..200 {
        let mut map=Vec::new();
        let mut pages=Vec::new();
        for index in 0..12 {
            seed=seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let length=(seed as usize%9)+1;
            let free=index%2==0;
            map.push((b+pages.len() as u64*4096,length as u64*4096,if free {7} else {6}));
            pages.extend(std::iter::repeat_n(free,length));
        }
        seed=seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let capacity=(seed as usize%24)+1;
        let expected=(0..pages.len()).map(|i|pages[i..(i+capacity).min(pages.len())]
            .iter().filter(|&&free|free).count()).max().unwrap();
        // Firmware descriptor order must not affect the result.
        map.reverse();
        let selected=production::select(map.len(),|i|map[i],capacity as u64*4096).unwrap();
        assert_eq!(selected.usable,expected as u64*4096,"{map:?}, capacity={capacity}");
    }
}
