use nt61_tools::NtfsImage;
use std::error::Error;
use std::io::Read;
use std::path::Path;

fn extract(
    volume: &NtfsImage,
    destination: &Path,
    directory: &str,
    extensions: &[String],
) -> Result<(), Box<dyn Error>> {
    for entry in volume.list_dir_path(directory)? {
        if entry.name.is_empty()
            || entry.name == "."
            || entry.name == ".."
            || entry.name.contains(['/', '\\', ':'])
        {
            return Err("invalid NTFS directory entry".into());
        }
        let path = if directory.is_empty() {
            entry.name
        } else {
            format!("{directory}/{}", entry.name)
        };
        if entry.is_dir {
            extract(volume, destination, &path, extensions)?;
        } else if extensions
            .iter()
            .any(|extension| path.to_ascii_lowercase().ends_with(extension))
        {
            let output = destination.join(&path);
            std::fs::create_dir_all(output.parent().ok_or("missing parent directory")?)?;
            std::fs::write(output, volume.read_file_path(&path)?)?;
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = std::env::args().skip(1);
    let volume = arguments.next().ok_or("missing NTFS image")?;
    let destination = arguments.next().ok_or("missing output directory")?;
    let extensions = arguments.collect::<Vec<_>>();
    let bytes = if volume == "-" {
        let mut bytes = Vec::new();
        std::io::stdin().lock().read_to_end(&mut bytes)?;
        bytes
    } else {
        std::fs::read(volume)?
    };
    let volume = NtfsImage::from_owned_bytes(bytes)?;
    extract(&volume, Path::new(&destination), "", &extensions)
}
