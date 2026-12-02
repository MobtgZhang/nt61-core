#[path = "../../../libs/ntdll/src/ntdll/file/handles.rs"]
mod handles;
pub(crate) use handles::*;

pub(crate) static OWNER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(731);

pub(crate) fn current_file_process() -> Option<u64> {
    Some(OWNER.load(std::sync::atomic::Ordering::SeqCst))
}
