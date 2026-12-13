// Included by probe-windows-app.py with the shipping interpreter modules.
use arch::common::btl::{io::{IoHost, IoServices}, ir::DecodeMode, nt61::{GuestServices,Service,ServiceResult}, pe::*};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
fn json(s: &str) -> String {
    format!("{:?}", s)
}
fn read_pe(path: &Path) -> Result<Vec<u8>, u32> {
    let mut f = fs::File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            0xc0000034u32
        } else {
            0xc0000022u32
        }
    })?;
    read_image_file(|offset, len| {
        f.seek(SeekFrom::Start(offset)).map_err(|_| 0xc0000001u32)?;
        let mut b = vec![0; len];
        let n = f.read(&mut b).map_err(|_| 0xc0000001u32)?;
        b.truncate(n);
        Ok(b)
    })
    .map_err(|e| match e {
        ImageReadError::Read(s) => s,
        ImageReadError::Image(e) => LinkError::Image(e).ntstatus(),
    })
}
fn insensitive(base: &Path, relative: &Path) -> Option<PathBuf> {
    let mut p = base.to_path_buf();
    for part in relative.components() {
        let name = part.as_os_str().to_str()?;
        p = fs::read_dir(&p)
            .ok()?
            .filter_map(Result::ok)
            .find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name))?
            .path();
    }
    Some(p)
}
struct Libraries {
    root: PathBuf,
    application: PathBuf,
    attempts: Vec<String>,
}
impl Libraries {
    fn system_path(name: &str, mode: DecodeMode) -> PathBuf {
        Path::new("Windows")
            .join(if mode == DecodeMode::X86 { "SysWOW64" } else { "System32" })
            .join(name)
    }
}
impl ImportResolver for Libraries {
    fn read_library(&mut self, name: &str, mode: DecodeMode) -> Result<Vec<u8>, u32> {
        if name.as_bytes().get(1) == Some(&b':') {
            if name.get(..9).is_some_and(|prefix| prefix.eq_ignore_ascii_case("C:\\tests\\")) {
                let path = ProbeFileHost::application_file(&self.application, name)?;
                self.attempts.push(path.display().to_string());
                return read_pe(&path);
            }
            let relative = name.get(3..).ok_or(0xc0000034u32)?.replace('\\', "/");
            let path = insensitive(&self.root, Path::new(&relative)).ok_or(0xc0000135u32)?;
            self.attempts.push(path.display().to_string());
            return read_pe(&path);
        }
        let relative = Self::system_path(name, mode);
        for (base, relative) in [
            (self.application.as_path(), Path::new(name)),
            (self.root.as_path(), relative.as_path()),
        ] {
            self.attempts
                .push(base.join(relative).display().to_string());
            if let Some(path) = insensitive(base, relative) {
                return read_pe(&path);
            }
        }
        Err(0xc0000135)
    }
}
struct ProbeServices<'a> {
    libraries: &'a mut Libraries,
    redirection_enabled: bool,
    file_io: IoServices<ProbeFileHost>,
}

struct ProbeFileHost {
    application: PathBuf,
}

impl ProbeFileHost {
    fn application_file(application: &Path, guest_path: &str) -> Result<PathBuf, u32> {
        let relative = guest_path.split_at_checked(9).and_then(|(mount, tail)| {
            mount.eq_ignore_ascii_case("C:\\tests\\").then_some(tail)
        }).ok_or(0xc0000034u32)?;
        let relative = relative.replace('\\', "/");
        let relative = Path::new(&relative);
        if relative.components().any(|part| !matches!(part, std::path::Component::Normal(_))) {
            return Err(0xc0000022);
        }
        let file = insensitive(application, relative).ok_or(0xc0000034u32)?;
        let resolved = file.canonicalize().map_err(|_| 0xc0000034u32)?;
        if !resolved.starts_with(application) || !resolved.is_file() {
            return Err(0xc0000022);
        }
        Ok(resolved)
    }
}

impl IoHost for ProbeFileHost {
    fn open_read(&mut self, path: &str) -> Result<(), u32> {
        fs::File::open(Self::application_file(&self.application, path)?).map(|_| ()).map_err(|_| 0xc0000022)
    }

    fn file_size(&mut self, path: &str) -> Result<u64, u32> {
        fs::metadata(Self::application_file(&self.application, path)?)
            .map(|metadata| metadata.len()).map_err(|_| 0xc0000022)
    }

    fn read_at(&mut self, path: &str, offset: u64, length: usize) -> Result<Vec<u8>, u32> {
        let mut file = fs::File::open(Self::application_file(&self.application, path)?).map_err(|_| 0xc0000022u32)?;
        file.seek(SeekFrom::Start(offset)).map_err(|_| 0xc0000001u32)?;
        let mut bytes = Vec::new();
        file.take(length as u64).read_to_end(&mut bytes).map_err(|_| 0xc0000001u32)?;
        Ok(bytes)
    }

    fn console_write(&mut self, _: &[u8]) -> Result<(), u32> {
        Err(0xc0000002)
    }
}

fn monotonic_nanoseconds() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(std::time::Instant::now).elapsed().as_nanos().min(u64::MAX as u128) as u64
}

impl GuestServices for ProbeServices<'_> {
 fn thread_counter(&mut self) -> Option<u64> { Some(monotonic_nanoseconds() / 100) }
 fn thread_wall_time(&mut self) -> Option<u64> {
    let unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?;
    116_444_736_000_000_000u64.checked_add(u64::try_from(unix.as_nanos() / 100).ok()?)
 }
 fn select_file_view(&mut self, redirection_enabled: bool) {
    self.redirection_enabled = redirection_enabled;
    self.file_io.select_file_view(redirection_enabled);
 }
 fn file_type(&mut self, handle: u64) -> Result<u32, u32> { self.file_io.file_type(handle) }
 fn file_handle_flags(&mut self, handle: u64) -> Result<u32, u32> { self.file_io.file_handle_flags(handle) }
 fn file_size(&mut self, handle: u64) -> Result<u64, u32> { self.file_io.file_size(handle) }
 fn seek_file(&mut self, handle: u64, distance: i64, origin: u32, limit: u64) -> Result<u64, arch::common::btl::nt61::FileSeekError> {
    self.file_io.seek_file(handle, distance, origin, limit)
 }
 fn directory_entries(&mut self,abi:arch::common::btl::abi::GuestAbi,path:&str)->Result<Vec<arch::common::btl::nt61::DirectoryEntry>,u32>{
    let redirected=arch::common::btl::io::guest_file_path(abi,path,self.redirection_enabled)?;
    let relative=redirected.get(3..).ok_or(0xc000000du32)?.replace('\\',"/");
    if Path::new(&relative).components().any(|p|!matches!(p,std::path::Component::Normal(_))){return Err(0xc000000d)}
    let directory=insensitive(&self.libraries.root,Path::new(&relative)).ok_or(0xc0000034u32)?;
    let entries=fs::read_dir(directory).map_err(|_|0xc0000022u32)?;
    let filetime=|value:std::io::Result<std::time::SystemTime>|->Result<u64,u32>{
        let duration=value.map_err(|_|0xc0000001u32)?.duration_since(std::time::UNIX_EPOCH).map_err(|_|0xc0000001u32)?;
        Ok(116444736000000000+(duration.as_nanos()/100) as u64)
    };
    entries.map(|entry|{
        let entry=entry.map_err(|_|0xc0000001u32)?;
        let metadata=entry.metadata().map_err(|_|0xc0000001u32)?;
        Ok(arch::common::btl::nt61::DirectoryEntry{
            name:entry.file_name().to_str().ok_or(0xc000000du32)?.encode_utf16().collect(),
            attributes:if metadata.is_dir(){0x10}else{0x20},size:metadata.len(),
            creation_time:filetime(metadata.created().or_else(|_|metadata.modified()))?,
            access_time:filetime(metadata.accessed())?,write_time:filetime(metadata.modified())?,
        })
    }).collect()
 }
 fn random_bytes(&mut self,bytes:&mut[u8])->Result<(),u32>{
    // Host-probe entropy is supplied by the host OS CSPRNG, never clocks or
    // deterministic fallback values. The guest uses its own kernel backend.
    #[cfg(unix)]
    { fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(bytes)).map_err(|_|0xc0000001u32) }
    #[cfg(not(unix))]
    Err(0xc0000002)
 }
 fn native_processor_info(&mut self)->Result<arch::common::btl::nt61::NativeProcessorInfo,u32>{
    #[cfg(target_arch="x86_64")]
    {
        // SAFETY: CPUID leaf 1 is available on every x86-64 processor.
        let signature=unsafe {std::arch::x86_64::__cpuid(1)}.eax;
        let family=(signature>>8)&15;
        let level=family+if family==15 {(signature>>20)&255} else {0};
        let model=((signature>>4)&15)|if family==6||family==15 {(signature>>12)&0xf0} else {0};
        Ok(arch::common::btl::nt61::NativeProcessorInfo{architecture:9,processor_type:8664,level:level as u16,revision:((model<<8)|(signature&15)) as u16})
    }
    #[cfg(not(target_arch="x86_64"))]
    Err(0xc0000002)
 }
 fn processor_mask(&mut self)->Result<u64,u32>{
    let count=std::thread::available_parallelism().map_err(|_|0xc0000001u32)?.get().min(64);
    Ok(u64::MAX>>(64-count))
 }
 fn read_library(&mut self,name:&str,mode:DecodeMode)->Result<Vec<u8>,u32>{
    let path=if name.as_bytes().get(1)==Some(&b':') {
        arch::common::btl::io::guest_file_path(if mode==DecodeMode::X86 {arch::common::btl::abi::GuestAbi::X86_32}else{arch::common::btl::abi::GuestAbi::X86_64},name,self.redirection_enabled)?
    }else{name.into()};
    self.libraries.read_library(&path,mode)
 }
 fn read_system_library(&mut self, name: &str, mode: DecodeMode) -> Result<Vec<u8>, u32> {
    let relative = Libraries::system_path(name, mode);
    self.libraries.attempts.push(self.libraries.root.join(&relative).display().to_string());
    let path = insensitive(&self.libraries.root, &relative).ok_or(0xc0000135u32)?;
    read_pe(&path)
 }
 fn call(&mut self,abi:arch::common::btl::abi::GuestAbi,service:Service,args:&[u64],memory:&mut dyn arch::common::btl::memory::GuestMemory)->ServiceResult {
    // Probe clocks come from the host OS, solely for interpreter diagnosis.
    // Production guests use their own kernel GuestServices implementation.
    if service == Service::QueryPerformanceCounter {
        let count = monotonic_nanoseconds();
        if !memory.probe_write(args[0],8) || (args[1] != 0 && !memory.probe_write(args[1],8)) { return ServiceResult::Return(0xc0000005); }
        memory.write_virt(args[0],&count.to_le_bytes());
        if args[1] != 0 { memory.write_virt(args[1],&1_000_000_000u64.to_le_bytes()); }
        return ServiceResult::Return(0);
    }
    if service == Service::QuerySystemTime {
        let Some(time) = self.thread_wall_time() else { return ServiceResult::Return(0xc0000001); };
        return ServiceResult::Return(if memory.write_virt(args[0],&time.to_le_bytes()) {0} else {0xc0000005});
    }
    self.file_io.call(abi,service,args,memory)
 }
}
fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    let path = Path::new(&args[1]);
    let root = PathBuf::from(&args[2]);
    let mut resolver = Libraries {
        root,
        application: path.parent().unwrap().into(),
        attempts: Vec::new(),
    };
    let bytes = match read_pe(path) {
        Ok(b) => b,
        Err(s) => {
            println!("{{\"phase\":\"read\",\"status\":\"0x{s:08X}\",\"passed\":false}}");
            std::process::exit(1)
        }
    };
    let mut image = match GuestImage::load_linked(&bytes, &mut resolver) {
        Ok(i) => i,
        Err(e) => {
            println!("{{\"phase\":\"link\",\"status\":\"0x{:08X}\",\"error\":{},\"mapped_file_bytes\":{},\"library_attempts\":{:?},\"passed\":false}}",e.ntstatus(),json(&e.to_string()),bytes.len(),resolver.attempts);
            std::process::exit(1)
        }
    };
    // This host probe uses only the interpreter, with no host/native execution.
    let guest_path = format!("C:\\tests\\{}", path.file_name().unwrap().to_string_lossy());
    if let Err(error) = image.set_process_parameters(&guest_path, &format!("\"{guest_path}\""), "C:\\tests") {
        println!("{{\"phase\":\"parameters\",\"error\":{},\"passed\":false}}",json(&format!("{error:?}")));
        std::process::exit(1);
    }
    let budget = args.get(3).and_then(|v| v.to_str()).and_then(|v| v.parse().ok()).unwrap_or(8_000_000);
    let application = resolver.application.clone();
    let result = image.run(budget, &mut ProbeServices {
        libraries: &mut resolver,
        redirection_enabled: true,
        file_io: IoServices::new(ProbeFileHost { application }),
    });
    let mut instruction = [0; 15];
    use arch::common::btl::memory::GuestMemory;
    let pc = image.thread.context.rip;
    let mut valid = 0;
    for n in 0..15 {
        if image
            .memory
            .fetch_virt(pc + n as u64, &mut instruction[n..n + 1])
            != 1
        {
            break;
        }
        valid += 1;
    }
    let failures: Vec<_> = image.win32.failures.iter().map(|(id, code, detail)| {
        let api = win32::catalog::resolve(*id).map(|v| v.name).unwrap_or("unknown");
        format!("{{\"api\":{},\"code\":{},\"detail\":{}}}", json(api), code, json(detail))
    }).collect();
    let last_api = image.win32.last_api.and_then(win32::catalog::resolve).map(|v| v.name).unwrap_or("");
    // Read guest exception records without invoking a handler or suppressing the
    // fault. Unreadable/truncated records remain null diagnostic evidence.
    let exception = (|| -> Option<String> {
        if last_api != "UnhandledExceptionFilter" { return None; }
        let pointer_size = if image.thread.context.mode == DecodeMode::X86 { 4 } else { 8 };
        let mut pointers = [0u8;16];
        let address = *image.win32.last_arguments.first()?;
        if image.memory.read_virt(address,&mut pointers[..pointer_size*2]) != pointer_size*2 { return None; }
        let record = if pointer_size == 4 { u32::from_le_bytes(pointers[..4].try_into().ok()?) as u64 }
                     else { u64::from_le_bytes(pointers[..8].try_into().ok()?) };
        let length = if pointer_size == 4 { 80 } else { 152 };
        let mut bytes = vec![0;length];
        if image.memory.read_virt(record,&mut bytes) != length { return None; }
        let word = |offset| u32::from_le_bytes(bytes[offset..offset+4].try_into().unwrap());
        let pointer = |offset| if pointer_size == 4 { word(offset) as u64 }
                              else { u64::from_le_bytes(bytes[offset..offset+8].try_into().unwrap()) };
        let count = word(if pointer_size == 4 { 16 } else { 24 });
        if count > 15 { return None; }
        let parameters: Vec<_> = (0..count as usize).map(|i| pointer(if pointer_size == 4 {20+i*4} else {32+i*8})).collect();
        Some(format!("{{\"code\":{},\"flags\":{},\"address\":{},\"parameters\":{:?}}}",word(0),word(4),pointer(if pointer_size==4 {12} else {16}),parameters))
    })().unwrap_or_else(|| "null".into());
    let location = match image.mapped_instruction_location() {
        Some((module, rva)) => format!("{{\"module\":{},\"rva\":{rva}}}", json(module)),
        None => "null".to_string(),
    };
    let delay_load_failure = win32::delay_load_fault(&mut image).map_or_else(
        || "null".to_string(),
        |(dll, symbol)| format!("{{\"dll\":{},\"symbol\":{}}}", json(&dll), json(&symbol)),
    );
    println!("{{\"last_api\":{},\"last_api_arguments\":{:?},\"exception_record\":{},\"delay_load_failure\":{delay_load_failure},\"api_failures\":[{}],\"phase\":\"execute\",\"result\":{},\"pc\":\"0x{pc:X}\",\"instruction_location\":{location},\"instruction_bytes\":{:?},\"retired\":{},\"installation_verified\":false,\"passed\":false}}",json(last_api),image.win32.last_arguments,exception,failures.join(","),json(&format!("{result:?}")),&instruction[..valid],image.retired());
    std::process::exit(1); // Execution alone is not proof of installation.
}
