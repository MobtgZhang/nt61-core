"""Identify the Git worktree used to produce native image evidence."""

import hashlib
import os
import stat
import subprocess


ICON_SIZES = (16, 24, 32, 48, 64, 256)
SP1_INPUTS = ("scripts/audit-sp1-foundation.py", "scripts/sp1_reference.py", "scripts/sp1-runtime-members.txt")
SP1_OUTPUTS = (
    "crates/tools/src/fs/sp1_reference.rs",
    "docs/desktop/baselines/win7-sp1-window-placement/original-fingerprints.json",
)


def desktop_icon_paths(root):
    for svg in sorted((root / "crates/desktop/src/applications").glob("*/resources/icon.svg")):
        rasters = [(svg.parent / f"icon-{size}.rgba", size) for size in ICON_SIZES]
        yield svg.with_suffix(".ico"), [*rasters, (svg.parent / "icon.rgba", 64)]


def folder_picker_paths(root):
    directory = root / "crates/desktop/assets/folder-picker"
    return sorted(directory.glob("*.png"))


def worktree_source(root):
    if not (root / ".git").exists():
        return {}

    def git(*arguments):
        return subprocess.check_output(["git", *arguments], cwd=root)

    revision = git("rev-parse", "HEAD").decode("ascii").strip()
    status = git("status", "--porcelain", "-z")
    names = git("ls-files", "--cached", "--others", "--exclude-standard", "-z")
    digest = hashlib.sha256()
    for name in sorted(set(names.split(b"\0")) - {b""}):
        path = root / os.fsdecode(name)
        digest.update(name + b"\0")
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            digest.update(b"missing\0")
            continue
        if stat.S_ISLNK(mode):
            digest.update(b"symlink\0" + os.fsencode(os.readlink(path)) + b"\0")
        elif stat.S_ISREG(mode):
            digest.update(b"executable\0" if mode & stat.S_IXUSR else b"file\0")
            with path.open("rb") as stream:
                digest.update(hashlib.file_digest(stream, "sha256").digest())
        elif stat.S_ISDIR(mode):
            digest.update(b"directory\0")
            nested = worktree_source(path)
            if nested:
                digest.update(b"git\0" + nested["revision"].encode("ascii") + b"\0")
                digest.update(bytes.fromhex(nested["worktree_sha256"]))
        else:
            raise ValueError(f"Cannot fingerprint source entry: {path}")

    return {"revision": revision, "dirty": bool(status), "worktree_sha256": digest.hexdigest()}
