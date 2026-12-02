//! NT61 private native services for the Kernel32 thread runtime.

#[derive(Clone, Copy)]
#[repr(u16)]
pub enum ThreadService {
    GetLastError = 0x0340,
    SetLastError = 0x0341,
    TlsAlloc = 0x0342,
    TlsFree = 0x0343,
    TlsGetValue = 0x0344,
    TlsSetValue = 0x0345,
}

impl ThreadService {
    pub fn from_number(number: u64) -> Option<Self> {
        use ThreadService::*;
        Some(match number {
            value if value == GetLastError as u64 => GetLastError,
            value if value == SetLastError as u64 => SetLastError,
            value if value == TlsAlloc as u64 => TlsAlloc,
            value if value == TlsFree as u64 => TlsFree,
            value if value == TlsGetValue as u64 => TlsGetValue,
            value if value == TlsSetValue as u64 => TlsSetValue,
            _ => return None,
        })
    }

    pub fn from_export(name: &str) -> Option<Self> {
        use ThreadService::*;
        Some(match name {
            "GetLastError" => GetLastError,
            "SetLastError" => SetLastError,
            "TlsAlloc" => TlsAlloc,
            "TlsFree" => TlsFree,
            "TlsGetValue" => TlsGetValue,
            "TlsSetValue" => TlsSetValue,
            _ => return None,
        })
    }
}
