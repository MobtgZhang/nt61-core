use super::{status, FileSystem};
use crate::{
    applications::rich_text::package,
    file::{valid_component, NodeKind},
};
use alloc::{format, string::String, vec::Vec};
use nt61_abi::desktop_bridge::{MAX_PATH, MAX_TRANSFER};

const MAX_FILES: usize = 256;
const MAX_FILE: u64 = 1024 * 1024;
const INDEX: &str = "NT61-Files.txt";
const SIGNATURE: &str = "NT61 File Archive 1\n";

fn parent_and_name<'a>(files: &mut FileSystem, path: &'a str) -> Result<(u32, &'a str), String> {
    let (parent, name) = path
        .rsplit_once(['\\', '/'])
        .ok_or("Enter a full path on drive C:.")?;
    if !valid_component(name) || path.len() > MAX_PATH {
        return Err("The path is invalid.".into());
    }
    Ok((directory(files, parent)?, name))
}

fn directory(files: &mut FileSystem, path: &str) -> Result<u32, String> {
    if !path
        .get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("C:"))
    {
        return Err("Enter a full path on drive C:.".into());
    }
    files
        .resolve(path)
        .filter(|&id| {
            files
                .node(id)
                .is_some_and(|node| node.kind == NodeKind::Directory)
        })
        .ok_or_else(|| "The folder was not found.".into())
}

fn collect(
    files: &mut FileSystem,
    directory: u32,
    prefix: &str,
    budget: &mut usize,
    entries: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), String> {
    files.refresh_directory(directory).map_err(status)?;
    let children: Vec<_> = files
        .iter_children(directory)
        .map(|node| {
            (
                node.id,
                node.name.clone(),
                node.kind,
                node.size.unwrap_or(node.contents.len() as u64),
            )
        })
        .collect();
    for (id, name, kind, size) in children {
        let path = format!("{prefix}{name}");
        if !valid_component(&name)
            || path.len() > 512
            || path.matches('/').count() >= 32
            || path.eq_ignore_ascii_case(INDEX)
            || entries.len() >= MAX_FILES
        {
            return Err("The source contains an unsupported path or too many entries.".into());
        }
        let overhead = 128 + path.len() * 3;
        *budget = budget
            .checked_sub(overhead)
            .ok_or("The archive would be too large.")?;
        match kind {
            NodeKind::Directory => {
                let prefix = format!("{path}/");
                entries.push((prefix.clone(), Vec::new()));
                collect(files, id, &prefix, budget, entries)?;
            }
            NodeKind::File if size <= MAX_FILE => {
                let full = files.path(id).ok_or("The source file was not found.")?;
                let data = files.read_bytes(&full).map_err(status)?;
                if data.len() as u64 > MAX_FILE {
                    return Err("A source file exceeds 1 MiB.".into());
                }
                *budget = budget
                    .checked_sub(data.len())
                    .ok_or("The archive would be too large.")?;
                entries.push((path, data));
            }
            _ => return Err("The source contains a link or a file over 1 MiB.".into()),
        }
    }
    Ok(())
}

pub(super) fn save(
    files: &mut FileSystem,
    source: &str,
    destination: &str,
) -> Result<String, String> {
    let source = directory(files, source)?;
    let (parent, name) = parent_and_name(files, destination)?;
    if !name
        .get(name.len().saturating_sub(4)..)
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".zip"))
    {
        return Err("Choose a new archive with a .zip extension.".into());
    }
    let mut entries = Vec::new();
    let mut budget = MAX_TRANSFER - 1024;
    collect(files, source, "", &mut budget, &mut entries)?;
    let count = entries.len();
    let mut index = String::from(SIGNATURE);
    for (name, _) in &entries {
        index.push_str(name);
        index.push('\n');
    }
    entries.push((INDEX.into(), index.into_bytes()));
    let parts: Vec<_> = entries
        .iter_mut()
        .map(|(name, data)| (name.as_str(), core::mem::take(data)))
        .collect();
    let bytes = package::write(&parts);
    if bytes.len() > MAX_TRANSFER {
        return Err("The archive would be too large.".into());
    }
    if files.touch(parent, name, &bytes) == 0 {
        return Err(files
            .last_error
            .map_or_else(|| "The archive could not be created.".into(), status));
    }
    files
        .flush()
        .map_err(|code| format!("The archive was created in memory. {}", status(code)))?;
    Ok(format!("Archive saved with {count} entries."))
}

pub(super) fn restore(
    files: &mut FileSystem,
    archive: &str,
    destination: &str,
) -> Result<String, String> {
    let (parent, name) = parent_and_name(files, destination)?;
    files.refresh_directory(parent).map_err(status)?;
    if files
        .iter_children(parent)
        .any(|node| node.name.eq_ignore_ascii_case(name))
    {
        return Err("Choose a new destination folder.".into());
    }
    let source = files
        .resolve(archive)
        .and_then(|id| files.node(id))
        .filter(|node| node.kind == NodeKind::File)
        .ok_or("The archive was not found.")?;
    if source.size.unwrap_or(source.contents.len() as u64) > MAX_TRANSFER as u64 {
        return Err("The archive exceeds 4 MiB.".into());
    }
    let bytes = files.read_bytes(archive).map_err(status)?;
    let index = package::part(&bytes, INDEX).map_err(String::from)?;
    let manifest = core::str::from_utf8(&index)
        .ok()
        .and_then(|text| text.strip_prefix(SIGNATURE))
        .ok_or("This archive was not created by this tool.")?;
    let mut entries: Vec<(&str, bool, Vec<u8>)> = Vec::new();
    let mut budget = MAX_TRANSFER;
    for line in manifest.lines() {
        let path = line.trim_end_matches('/');
        let is_directory = path != line;
        if entries.len() >= MAX_FILES
            || path.len() > 512
            || path.matches('/').count() >= 32
            || destination.len() + path.len() + 1 > MAX_PATH
            || path.split('/').any(|part| !valid_component(part))
            || path.eq_ignore_ascii_case(INDEX)
            || entries
                .iter()
                .any(|(existing, _, _)| existing.eq_ignore_ascii_case(path))
        {
            return Err("The file index contains an invalid or duplicate path.".into());
        }
        if let Some((prefix, _)) = path.rsplit_once('/') {
            if !entries
                .iter()
                .any(|(entry, directory, _)| *directory && *entry == prefix)
            {
                return Err("The file index is missing a parent folder.".into());
            }
        }
        let data = package::part(&bytes, line).map_err(String::from)?;
        if is_directory && !data.is_empty() {
            return Err("The folder entry contains unexpected data.".into());
        }
        budget = budget
            .checked_sub(data.len())
            .ok_or("The expanded archive exceeds 4 MiB.")?;
        entries.push((path, is_directory, data));
    }
    let root = files.mkdir(parent, name);
    if root == 0 {
        return Err("The destination folder could not be created.".into());
    }
    let mut created = alloc::vec![root];
    let mut directories = alloc::vec![("", root)];
    let count = entries.len();
    for (path, is_directory, data) in entries {
        let (prefix, leaf) = path.rsplit_once('/').unwrap_or(("", path));
        let parent = directories
            .iter()
            .find(|(path, _)| *path == prefix)
            .unwrap()
            .1;
        let id = if is_directory {
            files.mkdir(parent, leaf)
        } else {
            files.touch(parent, leaf, &data)
        };
        if id == 0 {
            let mut cleaned_up = true;
            for &id in created.iter().rev() {
                cleaned_up &= files.remove(id).is_ok();
            }
            return Err(if cleaned_up {
                "Restore failed. The newly created entries were removed."
            } else {
                "Restore failed. Some new entries remain in the destination."
            }
            .into());
        }
        if is_directory {
            directories.push((path, id));
        }
        created.push(id);
    }
    files
        .flush()
        .map_err(|code| format!("Files were restored in memory. {}", status(code)))?;
    Ok(format!("Restored {count} entries."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_archive_restores_without_overwriting() {
        let mut files = FileSystem::new();
        let source = files.mkdir(files.root_id(), "Source");
        let nested = files.mkdir(source, "Nested");
        files.mkdir(nested, "Empty");
        files.touch(nested, "Example.txt", b"Backup data");
        save(&mut files, r"C:\Source", r"C:\Archive.zip").unwrap();
        restore(&mut files, r"C:\Archive.zip", r"C:\Restored").unwrap();
        assert_eq!(
            files.read_bytes(r"C:\Restored\Nested\Example.txt").unwrap(),
            b"Backup data"
        );
        assert!(files.resolve(r"C:\Restored\Nested\Empty").is_some());
        assert!(restore(&mut files, r"C:\Archive.zip", r"C:\Restored").is_err());
    }

    #[test]
    fn invalid_archive_members_are_rejected_before_creating_the_destination() {
        let mut files = FileSystem::new();
        let manifest = format!("{SIGNATURE}../Outside.txt\n");
        let archive = package::write(&[
            (INDEX, manifest.into_bytes()),
            ("../Outside.txt", b"bad".to_vec()),
        ]);
        files.touch(files.root_id(), "Archive.zip", &archive);
        assert!(restore(&mut files, r"C:\Archive.zip", r"C:\Restore").is_err());
        assert!(files.resolve(r"C:\Restore").is_none());
        assert!(files.resolve(r"C:\Outside.txt").is_none());
    }
}
