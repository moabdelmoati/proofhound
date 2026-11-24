import subprocess

import pytest

from proofhound.core.config import SandboxSettings
from proofhound.core.fuzzing import sandbox as sandbox_module
from proofhound.core.fuzzing.sandbox import DockerSandbox, SandboxUnavailable

DAEMON_DOWN = (
    "failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine; check if the "
    "path is correct and if the daemon is running"
)


def _fake_run(returncode: int, stdout: str = "", stderr: str = ""):
    def run(args, **kwargs):
        return subprocess.CompletedProcess(args, returncode, stdout, stderr)
    return run


def test_daemon_down_raises_instead_of_looking_like_a_failed_command(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox_module.subprocess, "run", _fake_run(1, stderr=DAEMON_DOWN))
    with pytest.raises(SandboxUnavailable):
        DockerSandbox(SandboxSettings()).run(["node", "--check", "h.js"], tmp_path, tmp_path / "out", 30)


def test_a_real_syntax_error_is_still_a_normal_result(tmp_path, monkeypatch):
    error = "/work/out/harness.js:3\nSyntaxError: Unexpected token '}'"
    monkeypatch.setattr(sandbox_module.subprocess, "run", _fake_run(1, stderr=error))
    result = DockerSandbox(SandboxSettings()).run(["node", "--check", "h.js"], tmp_path, tmp_path / "out", 30)
    assert result.exit_code == 1
    assert "SyntaxError" in result.output


def _capture_args(monkeypatch):
    seen: list[list[str]] = []

    def run(args, **kwargs):
        seen.append(args)
        return subprocess.CompletedProcess(args, 0, "", "")
    monkeypatch.setattr(sandbox_module.subprocess, "run", run)
    return seen


def test_runtime_guard_is_preloaded(tmp_path, monkeypatch):
    seen = _capture_args(monkeypatch)
    out = tmp_path / "out"
    DockerSandbox(SandboxSettings(runtime_guard=True)).run(["node", "x.js"], tmp_path, out, 30)
    assert f"NODE_OPTIONS=--require /work/out/{sandbox_module.GUARD_NAME}" in seen[0]
    assert (out / sandbox_module.GUARD_NAME).read_text(encoding="utf-8").startswith("// ProofHound")


def test_runtime_guard_off_and_never_for_network_runs(tmp_path, monkeypatch):
    seen = _capture_args(monkeypatch)
    DockerSandbox(SandboxSettings(runtime_guard=False)).run(["node", "x.js"], tmp_path, tmp_path / "a", 30)
    DockerSandbox(SandboxSettings(runtime_guard=True)).run(
        ["npm", "ci"], tmp_path, tmp_path / "b", 30, network=True,
    )
    assert not any(a.startswith("NODE_OPTIONS") for args in seen for a in args)


def test_check_ready_fails_when_docker_is_down(monkeypatch):
    monkeypatch.setattr(sandbox_module.subprocess, "run", _fake_run(1, stderr=DAEMON_DOWN))
    with pytest.raises(SandboxUnavailable, match="failed to connect"):
        DockerSandbox(SandboxSettings()).check_ready()


def test_check_ready_fails_when_docker_is_not_installed(monkeypatch):
    def missing(args, **kwargs):
        raise FileNotFoundError("docker")
    monkeypatch.setattr(sandbox_module.subprocess, "run", missing)
    with pytest.raises(SandboxUnavailable):
        DockerSandbox(SandboxSettings()).check_ready()


def test_check_ready_passes_when_the_image_exists(monkeypatch):
    monkeypatch.setattr(sandbox_module.subprocess, "run", _fake_run(0, stdout="[{}]"))
    DockerSandbox(SandboxSettings()).check_ready()
