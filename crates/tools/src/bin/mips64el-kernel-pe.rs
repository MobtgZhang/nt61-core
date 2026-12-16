use nt61_tools::fs::elf_to_pe::{elf_to_native_dll, elf_to_native_pe};
use std::{env, fs, io};

fn main() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let (Some(input), Some(output), None) = (args.next(), args.next(), args.next()) else {
        return Err(io::Error::other(
            "usage: mips64el-kernel-pe INPUT_ELF OUTPUT_PE",
        ));
    };
    let elf = fs::read(input)?;
    let converter = if std::path::Path::new(&output)
        .extension()
        .is_some_and(|ext| ext == "dll")
    {
        elf_to_native_dll
    } else {
        elf_to_native_pe
    };
    let image =
        converter(&elf, "mips64el").ok_or_else(|| io::Error::other("invalid MIPS64EL ELF"))?;
    fs::write(output, image)
}
