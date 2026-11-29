"""Build a release with only tracked source files, excluding all runtime state."""
import hashlib
from pathlib import Path
import subprocess
import tarfile

root = Path(__file__).resolve().parents[1]
version = (root / "VERSION").read_text().strip()
out = root / "dist"
out.mkdir(exist_ok=True)
archive = out / f"AWG-Relay-{version}.tar.gz"
files = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0")
with tarfile.open(archive, "w:gz") as tar:
    for name in sorted(filter(None, files)):
        tar.add(root / name, arcname=name, recursive=False)
(out / "install.sh").write_bytes((root / "install.sh").read_bytes())
with (out / "SHA256SUMS").open("w", newline="\n") as f:
    for file in [archive, out / "install.sh"]:
        f.write(hashlib.sha256(file.read_bytes()).hexdigest() + "  " + file.name + "\n")
print(archive)
