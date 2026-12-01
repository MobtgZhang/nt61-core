"""External, read-only Windows 7 SP1 audit inputs; never production inputs."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = Path(os.environ.get("NT61_SP1_REFERENCE_DIR", "/data/nt61-sp1-audit-reference")).expanduser().resolve()
if REFERENCE == ROOT or ROOT in REFERENCE.parents:
    raise ValueError("Original SP1 audit inputs must stay outside the repository")
WIM = REFERENCE / "install.wim"
WIM_HASH = "1066ac545963f0f931a6ffd8fc1502ed3086e9dd1c60290e445035e443874d9b"
FOUNDATION = REFERENCE / "foundation"
PACKAGES = REFERENCE / "packages"
REGISTRY = REFERENCE / "registry"
