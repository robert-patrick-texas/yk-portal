"""The Docker images' build context: .dockerignore keeps the local files out."""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _buildx() -> bool:
    """Docker with buildx, which applies .dockerignore when it sends the build context."""
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "buildx", "version"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _buildx(), reason="needs Docker with buildx")
def test_local_files_stay_out_of_the_docker_images(tmp_path):
    """lab/Dockerfile and packaging/deb/Dockerfile copy the whole tree. The project's
    .dockerignore must leave out the local files a developer keeps there, and the lab's
    settings. A build from scratch that copies the context shows what an image gets."""
    local = [
        "STATUS.md",
        "CLAUDE.local.md",
        "local-notes/note.md",
        ".claude/settings.local.json",
        "lab/lab.env",
    ]
    kept = ["README.md", "lab/lab.env.example"]
    context = tmp_path / "context"
    for name in local + kept:
        (context / name).parent.mkdir(parents=True, exist_ok=True)
        (context / name).write_text("text\n")
    shutil.copy(ROOT / ".dockerignore", context / ".dockerignore")

    out = tmp_path / "out"
    result = subprocess.run(
        ["docker", "buildx", "build", "--quiet", "--file", "-"]
        + ["--output", f"type=local,dest={out}", str(context)],
        input="FROM scratch\nCOPY . /\n",
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    files = {str(path.relative_to(out)) for path in out.rglob("*") if path.is_file()}
    assert files == {".dockerignore", *kept}
