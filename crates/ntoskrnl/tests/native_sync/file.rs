#[path = "../../../libs/ntdll/src/ntdll/file/handles.rs"]
mod handles;
pub(crate) use handles::namespace::{
    directory_entries, set_object_permanent, symbolic_link_target,
};
pub(crate) use handles::*;
std::thread_local! {
    pub(crate) static FILE_PROCESS: core::cell::Cell<Option<u64>> = const { core::cell::Cell::new(None) };
}
pub(crate) fn current_file_process() -> Option<u64> {
    FILE_PROCESS.with(core::cell::Cell::get)
}
pub unsafe extern "C" fn nt_close(handle: super::types::HANDLE) -> i32 {
    close_handle(handle).map_or_else(|status| status, |_| 0)
}
