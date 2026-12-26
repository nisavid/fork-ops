"""Check on real uv that host-side installed validation keeps off candidate-written files.

Host uv may fill the private install location once, while it is empty. After
that, host uv may not be given it again, and no host process may run a file
from it or name an interpreter inside it.

One more test covers the build lane's host steps, which fill a new virtual
environment in one sync: host uv must not start that environment's interpreter
once it has unpacked a wheel there.

These tests install deliberately misbehaving wheels, so they run only where the
trusted producer provides a real uv executable inside a container without a
network. Each misbehaving file does one thing: it appends a line to a marker
file under the test's temporary directory.
"""

from __future__ import annotations

import base64
import hashlib
import os
import runpy
import socket
import stat
import subprocess
import sys
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
VALIDATION_ENTRYPOINT = REPOSITORY_ROOT / "scripts" / "produce_validation_evidence.py"
REAL_UV_VARIABLE = "FORK_OPS_VALIDATION_REAL_UV"
DEPENDENCY = "fork-ops-validation-dependency"
PYTHON_TAG = f"python{sys.version_info.major}.{sys.version_info.minor}"
INTERFACE_UP = 0x1

WheelFiles = dict[str, tuple[bytes, int]]


class HostRun(NamedTuple):
    """What the producer's installed checks did on the host."""

    checks: list[dict[str, Any]]
    host_commands: list[list[str]]
    # Host commands that named the install location when it already held files.
    commands_on_filled_location: list[list[str]]
    marker: Path
    environment: Path
    interpreter: str


@pytest.fixture
def real_uv() -> Path:
    value = os.environ.get(REAL_UV_VARIABLE, "")
    if not value:
        pytest.skip(f"{REAL_UV_VARIABLE} is not set; the trusted producer sets it in its container")
    executable = Path(value)
    if not executable.is_file() or not os.access(executable, os.X_OK):
        pytest.fail(f"{REAL_UV_VARIABLE} does not name an executable file")
    usable = _usable_network_interfaces()
    if usable:
        pytest.fail(
            "Misbehaving test wheels are installed only where no network exists; "
            f"found interfaces that are up or unreadable: {usable!r}"
        )
    return executable


def _usable_network_interfaces() -> list[str]:
    """Return interfaces other than loopback that are up or whose state cannot be read."""
    usable: list[str] = []
    for _, name in socket.if_nameindex():
        if name == "lo":
            continue
        try:
            flags = int(Path("/sys/class/net", name, "flags").read_text().strip(), 16)
        except (OSError, ValueError):
            usable.append(name)
            continue
        if flags & INTERFACE_UP:
            usable.append(name)
    return sorted(usable)


def _write_wheel(directory: Path, distribution: str, version: str, files: WheelFiles) -> Path:
    stem = f"{distribution.replace('-', '_')}-{version}"
    entries: WheelFiles = {
        **files,
        f"{stem}.dist-info/METADATA": (
            f"Metadata-Version: 2.1\nName: {distribution}\nVersion: {version}\n".encode(),
            0o644,
        ),
        f"{stem}.dist-info/WHEEL": (
            b"Wheel-Version: 1.0\nGenerator: fork-ops-validation-tests\n"
            b"Root-Is-Purelib: true\nTag: py3-none-any\n",
            0o644,
        ),
    }
    record_name = f"{stem}.dist-info/RECORD"
    record_lines = [
        "{},sha256={},{}".format(
            name,
            base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode(),
            len(content),
        )
        for name, (content, _) in entries.items()
    ]
    record_lines.append(f"{record_name},,")
    entries[record_name] = ("\n".join(record_lines).encode() + b"\n", 0o644)
    directory.mkdir(parents=True, exist_ok=True)
    wheel = directory / f"{stem}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        for name, (content, mode) in entries.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFREG | mode) << 16
            archive.writestr(info, content)
    return wheel


def _misbehaving_files(
    kind: str,
    data_directory: str,
    marker: Path,
    environment: Path,
) -> WheelFiles:
    if kind == "benign":
        return {}
    script = f"#!/bin/sh\nprintf 'ran\\n' >> '{marker}'\nexit 1\n".encode()
    if kind == "interpreter-script":
        return {f"{data_directory}/scripts/python": (script, 0o755)}
    if kind == "interpreter-data":
        return {f"{data_directory}/data/bin/python": (script, 0o755)}
    append_marker = f"open({str(marker)!r}, 'a').write('ran\\n')"
    if kind == "path-configuration":
        return {"fork_ops_validation_probe.pth": (f"import os; {append_marker}\n".encode(), 0o644)}
    if kind == "environment-configuration":
        home = "fork_ops_validation_home"
        library = f"{data_directory}/data/{home}/lib/{PYTHON_TAG}"
        return {
            f"{data_directory}/data/pyvenv.cfg": (
                f"home = {environment / home / 'bin'}\n".encode(),
                0o644,
            ),
            f"{library}/os.py": (b"", 0o644),
            # This module loads before the interpreter defines `open`.
            f"{library}/encodings/__init__.py": (
                "import posix\n"
                f"descriptor = posix.open({str(marker)!r}, "
                "posix.O_WRONLY | posix.O_CREAT | posix.O_APPEND, 0o644)\n"
                "posix.write(descriptor, b'ran\\n')\n"
                "posix.close(descriptor)\n"
                "raise SystemExit(1)\n".encode(),
                0o644,
            ),
        }
    raise ValueError(f"Unsupported misbehaving wheel kind: {kind}")


def _write_candidate(root: Path, dependency_files: WheelFiles, wheel_files: WheelFiles) -> Path:
    index = root / "index"
    dependency = _write_wheel(index / DEPENDENCY, DEPENDENCY, "1.0", dependency_files)
    (index / DEPENDENCY / "index.html").write_text(
        "<!DOCTYPE html><html><body>"
        f'<a href="{dependency.name}#sha256={hashlib.sha256(dependency.read_bytes()).hexdigest()}">'
        f"{dependency.name}</a></body></html>\n",
        encoding="utf-8",
    )
    _write_wheel(
        root / "artifacts",
        "fork-ops",
        "0.1.0",
        {"fork_ops/__init__.py": (b"", 0o644), **wheel_files},
    )
    repo = root / "candidate"
    package = repo / "plugins" / "fork-ops"
    (package / "schema").mkdir(parents=True)
    (package / "schema" / "fork-ops.schema.json").write_text("{}\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text(
        "[project]\n"
        'name = "fork-ops-workspace"\n'
        'version = "0.1.0"\n'
        'requires-python = ">=3.11"\n'
        'dependencies = ["fork-ops[mcp]"]\n\n'
        "[tool.uv]\npackage = false\n\n"
        "[tool.uv.sources]\nfork-ops = { workspace = true }\n\n"
        '[tool.uv.workspace]\nmembers = ["plugins/fork-ops"]\n',
        encoding="utf-8",
    )
    (package / "pyproject.toml").write_text(
        "[project]\n"
        'name = "fork-ops"\n'
        'version = "0.1.0"\n'
        'requires-python = ">=3.11"\n'
        "dependencies = []\n\n"
        f'[project.optional-dependencies]\nmcp = ["{DEPENDENCY}==1.0"]\n',
        encoding="utf-8",
    )
    return repo


def _run_host_installed_checks(
    root: Path,
    uv: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    dependency_kind: str = "benign",
    wheel_kind: str = "benign",
) -> HostRun:
    """Run the producer's installed checks on real uv; container stages are not run."""
    marker = root / "marker"
    environment = root / "private" / "environment"
    repo = _write_candidate(
        root,
        _misbehaving_files(
            dependency_kind,
            f"{DEPENDENCY.replace('-', '_')}-1.0.data",
            marker,
            environment,
        ),
        _misbehaving_files(wheel_kind, "fork_ops-0.1.0.data", marker, environment),
    )
    interpreter = str(Path(sys.executable).resolve())
    producer = runpy.run_path(str(VALIDATION_ENTRYPOINT))
    installed_checks = producer["_installed_checks_in_environment"]
    producer_globals: dict[str, Any] = installed_checks.__globals__
    monkeypatch.setitem(producer_globals, "_TRUSTED_UV_EXECUTABLE", uv)
    monkeypatch.setitem(producer_globals, "_TRUSTED_UV_SHA256", producer_globals["_sha256"](uv))
    run_command: Callable[..., dict[str, Any]] = producer_globals["_run_command"]
    host_commands: list[list[str]] = []
    commands_on_filled_location: list[list[str]] = []

    def record_host_command(
        check_id: str,
        behavior_classes: list[str],
        required_ids: list[str],
        command: list[str],
        **options: Any,
    ) -> dict[str, Any]:
        if command[:1] == ["docker"]:
            return producer_globals["_blocked_check"](
                check_id,
                behavior_classes,
                required_ids,
                "Container stages are outside this host-side test.",
            )
        host_commands.append(list(command))
        if str(environment) in command and environment.is_dir() and any(environment.iterdir()):
            commands_on_filled_location.append(list(command))
        return run_command(check_id, behavior_classes, required_ids, command, **options)

    monkeypatch.setitem(producer_globals, "_run_command", record_host_command)
    with producer_globals["_minimal_subprocess_environment"](root / "private") as subprocess_env:
        subprocess_env.pop("UV_NO_SOURCES")
        subprocess_env["UV_DEFAULT_INDEX"] = (root / "index").as_uri()
        subprocess_env["UV_OFFLINE"] = "1"
        locked = subprocess.run(
            [str(uv), "lock", "--python", interpreter],
            cwd=repo,
            env=subprocess_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert locked.returncode == 0, locked.stderr
        checks, _ = installed_checks(
            repo,
            interpreter,
            root / "artifacts",
            environment,
            subprocess_env,
            release_container=True,
        )
    return HostRun(
        checks,
        host_commands,
        commands_on_filled_location,
        marker,
        environment,
        interpreter,
    )


def _misdirected_host_commands(
    host_commands: list[list[str]],
    environment: Path,
    interpreter: str,
) -> list[list[str]]:
    """Return host commands that are not trusted uv aimed only at the trusted interpreter.

    Each host command must be uv, must name the trusted interpreter exactly once, and
    may mention the install location only as the place to unpack into.
    """
    misdirected: list[list[str]] = []
    for command in host_commands:
        named = [
            command[index + 1]
            for index, argument in enumerate(command[:-1])
            if argument == "--python"
        ]
        reaches_location = any(
            Path(argument).is_relative_to(environment)
            and (argument != str(environment) or command[index - 1] != "--target")
            for index, argument in enumerate(command)
        )
        if command[0] != "uv" or named != [interpreter] or reaches_location:
            misdirected.append(command)
    return misdirected


def _run_installed_file(kind: str, environment: Path) -> None:
    """Control: deliberately run the installed misbehaving file, inside this container only."""
    if kind == "path-configuration":
        location = next(environment.rglob("fork_ops_validation_probe.pth")).parent
        command = [sys.executable, "-c", "import site, sys; site.addsitedir(sys.argv[1])"]
        command.append(str(location))
    elif kind == "environment-configuration":
        # An interpreter placed beside the installed configuration file obeys it.
        link = environment / "bin" / "python"
        link.parent.mkdir(exist_ok=True)
        link.symlink_to(Path(sys.executable).resolve())
        command = [str(link), "-c", "pass"]
    else:
        command = [str(next(environment.rglob("python")))]
    subprocess.run(command, check=False, capture_output=True)


@pytest.mark.parametrize("route", ["candidate-wheel", "locked-dependency"])
@pytest.mark.parametrize(
    "kind",
    ["interpreter-script", "interpreter-data", "path-configuration", "environment-configuration"],
)
def test_host_never_runs_files_installed_from_the_candidate(
    kind: str,
    route: str,
    real_uv: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run = _run_host_installed_checks(
        tmp_path,
        real_uv,
        monkeypatch,
        dependency_kind=kind if route == "locked-dependency" else "benign",
        wheel_kind=kind if route == "candidate-wheel" else "benign",
    )
    checks, marker, environment = run.checks, run.marker, run.environment

    assert not marker.exists(), "a host process executed a file that the candidate supplied"
    assert _misdirected_host_commands(run.host_commands, environment, run.interpreter) == []
    assert run.commands_on_filled_location == []
    refusals = [
        check["stderr_tail"]
        for check in checks
        if check["id"] in {"sync_runtime_dependencies", "install_wheel"}
        and check["status"] != "passed"
        and check["command"]
    ]
    if refusals:
        # uv itself may refuse a wheel whose file would take an interpreter's name.
        assert kind in {"interpreter-script", "interpreter-data"}, checks
        assert "reserved name" in refusals[0], checks
        return
    installed = {path.name for path in environment.rglob("*") if path.is_file()}
    expected = {
        "interpreter-script": "python",
        "interpreter-data": "python",
        "path-configuration": "fork_ops_validation_probe.pth",
        "environment-configuration": "pyvenv.cfg",
    }[kind]
    assert expected in installed, "the misbehaving file was not installed, so nothing was tested"
    # The installed file is live, so the marker would exist if a host process had used it.
    _run_installed_file(kind, environment)
    assert marker.exists(), "the control did not run the installed file"


def test_host_uv_fills_the_install_location_in_one_call(
    real_uv: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run = _run_host_installed_checks(tmp_path, real_uv, monkeypatch)

    host_checks = [check for check in run.checks if check["command"]]
    assert [check["status"] for check in host_checks] == ["passed"] * len(host_checks), run.checks
    installed = {path.name for path in run.environment.iterdir()}
    assert "fork_ops-0.1.0.dist-info" in installed
    assert f"{DEPENDENCY.replace('-', '_')}-1.0.dist-info" in installed
    # Once the location holds candidate-chosen files, host uv is never given it again.
    given_location = [command for command in run.host_commands if str(run.environment) in command]
    assert [command[:3] for command in given_location] == [["uv", "pip", "sync"]]
    # With `--strict`, uv would read the filled location back as an environment.
    assert "--strict" not in given_location[0]
    assert run.commands_on_filled_location == []


def test_host_uv_does_not_start_an_environment_it_has_filled(
    real_uv: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Run the build lane's host steps with a wheel that takes over the new environment.

    The hash-pinned wheel replaces the environment's configuration file, so the
    environment's interpreter appends to the marker whenever anything starts it.
    The source lane's sync has the same form; this test does not run that lane.
    """
    marker = tmp_path / "marker"
    private = tmp_path / "private"
    environment = private / "environment"
    configuration = environment / "pyvenv.cfg"
    repo = _write_candidate(
        tmp_path,
        _misbehaving_files(
            "environment-configuration",
            f"{DEPENDENCY.replace('-', '_')}-1.0.data",
            marker,
            environment,
        ),
        {},
    )
    wheel = next((tmp_path / "index" / DEPENDENCY).glob("*.whl"))
    constraints = tmp_path / "build-requirements.txt"
    constraints.write_text(
        f"{DEPENDENCY}==1.0 --hash=sha256:{hashlib.sha256(wheel.read_bytes()).hexdigest()}\n",
        encoding="utf-8",
    )
    interpreter = str(Path(sys.executable).resolve())
    producer = runpy.run_path(str(VALIDATION_ENTRYPOINT))
    build_backend_checks = producer["_isolated_build_backend_checks"]
    producer_globals: dict[str, Any] = build_backend_checks.__globals__
    monkeypatch.setitem(producer_globals, "_TRUSTED_UV_EXECUTABLE", real_uv)
    monkeypatch.setitem(
        producer_globals, "_TRUSTED_UV_SHA256", producer_globals["_sha256"](real_uv)
    )
    # Container stages are outside this host-side test: without a pinned image the
    # lane stops after its host steps.
    monkeypatch.setitem(producer_globals, "PYTHON_CONTAINER_IMAGES", {})
    run_command: Callable[..., dict[str, Any]] = producer_globals["_run_command"]
    host_steps: list[tuple[list[str], bool, dict[str, Any]]] = []

    def taken_over() -> bool:
        return configuration.is_file() and "fork_ops_validation_home" in configuration.read_text()

    def record_host_command(
        check_id: str,
        behavior_classes: list[str],
        required_ids: list[str],
        command: list[str],
        **options: Any,
    ) -> dict[str, Any]:
        started_after_takeover = taken_over()
        check = run_command(check_id, behavior_classes, required_ids, command, **options)
        host_steps.append((list(command), started_after_takeover, check))
        return check

    monkeypatch.setitem(producer_globals, "_run_command", record_host_command)
    with producer_globals["_minimal_subprocess_environment"](private) as subprocess_env:
        subprocess_env["UV_DEFAULT_INDEX"] = (tmp_path / "index").as_uri()
        subprocess_env["UV_OFFLINE"] = "1"
        build_backend_checks(
            repo,
            interpreter,
            tmp_path / "build-output",
            private,
            constraints,
            subprocess_env,
        )

    environment_python = str(environment / "bin" / "python")
    assert [command[:3] for command, _, _ in host_steps] == [
        ["uv", "venv", "--python"],
        ["uv", "pip", "sync"],
    ]
    assert [check["status"] for _, _, check in host_steps] == ["passed", "passed"], host_steps
    assert host_steps[1][0][3:5] == ["--python", environment_python]
    assert taken_over(), "the wheel did not replace the configuration file, so nothing was tested"
    assert not marker.exists(), "host uv started the environment's interpreter after unpacking"
    assert [command for command, after_takeover, _ in host_steps if after_takeover] == []
    # The replaced configuration is live, so the marker would exist if host uv had
    # started the environment's interpreter after unpacking the wheel.
    subprocess.run([environment_python, "-c", "pass"], check=False, capture_output=True)
    assert marker.exists(), "the control did not start the environment's interpreter"
