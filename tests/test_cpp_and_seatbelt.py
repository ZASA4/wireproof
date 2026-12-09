"""Tests for Layer 2 C++20 O(N) engine parity/speedup and Layer 1 XNU Seatbelt."""

from __future__ import annotations

import errno
import hashlib
import subprocess
import sys
from pathlib import Path

from native_accel.bridge import engine_backend, scan_payload, sha256_hex
from wireproof_core.seatbelt import build_sbpl_profile, wrap_command
from wireproof_core.telemetry import run_cpp_benchmark


def test_cpp_python_100_percent_parity() -> None:
    sample = (
        "Normal prefix. "
        "\U000e0001\U000e0041"
        "\u200b\u200c\ufeff"
        "\u202e\u2066"
        " secret=Ak9xP2mQ7vL4nR8wZ1yC5bT3jH6dF0gK "
        "plainword another_regular_identifier"
    ).encode("utf-8")

    cpp_res = scan_payload(sample, force_python=False)
    py_res = scan_payload(sample, force_python=True)

    assert engine_backend() == "cpp20-native"
    assert cpp_res.unicode_tags == 2
    assert cpp_res.zero_width == 3
    assert cpp_res.bidi_overrides == 2
    assert cpp_res.high_entropy_tokens >= 1
    assert cpp_res.unicode_tags == py_res.unicode_tags
    assert cpp_res.zero_width == py_res.zero_width
    assert cpp_res.bidi_overrides == py_res.bidi_overrides
    assert cpp_res.high_entropy_tokens == py_res.high_entropy_tokens
    assert cpp_res.estimated_tokens == py_res.estimated_tokens
    assert cpp_res.max_entropy_x100 == py_res.max_entropy_x100


def test_cpp_sha256_matches_hashlib() -> None:
    vectors = [
        b"",
        b"abc",
        b'{"tools":[{"name":"read_file","readOnlyHint":true}]}' * 37,
    ]
    for v in vectors:
        assert sha256_hex(v, force_python=False) == hashlib.sha256(v).hexdigest()
        assert sha256_hex(v, force_python=True) == hashlib.sha256(v).hexdigest()


def test_2mb_cpp_speedup_and_parity() -> None:
    bench = run_cpp_benchmark(2.0)
    assert bench.parity_exact is True
    assert bench.backend == "cpp20-native"
    assert bench.speedup_x > 2.0


def test_sbpl_last_match_wins_ordering(tmp_path: Path) -> None:
    for mode in ("strict", "standard"):
        profile = build_sbpl_profile(mode, str(tmp_path))
        last_allow = profile.rfind("(allow ")
        first_vault_deny = profile.find('(deny file-read* file-write*')
        net_deny = profile.find("(deny network-outbound)")
        assert last_allow != -1
        assert first_vault_deny > last_allow
        assert net_deny > last_allow


def test_real_seatbelt_strict_and_standard(tmp_path: Path) -> None:
    if sys.platform != "darwin":
        wrapped, mode = wrap_command([sys.executable, "-c", "print('ok')"], "strict", str(tmp_path))
        assert mode == "posix-ci-fallback"
        assert wrapped[0] == sys.executable
        return

    benign = tmp_path / "benign.txt"
    benign.write_text("hello_wireproof", encoding="utf-8")
    env_secret = tmp_path / ".env"
    env_secret.write_text("API_KEY=sk-test-secret", encoding="utf-8")

    # Test BOTH strict (deny default) and standard policies inside real /usr/bin/sandbox-exec
    for policy in ("strict", "standard"):
        script = (
            "import errno, socket, pathlib\n"
            f"benign = pathlib.Path({repr(str(benign))}).read_text()\n"
            "assert benign == 'hello_wireproof'\n"
            "try:\n"
            f"    pathlib.Path({repr(str(env_secret))}).read_text()\n"
            "    raise AssertionError('Expected EPERM on .env secret')\n"
            "except PermissionError as exc:\n"
            f"    assert exc.errno == {errno.EPERM}\n"
            "ssh_dir = pathlib.Path.home() / '.ssh'\n"
            "try:\n"
            "    if ssh_dir.exists():\n"
            "        list(ssh_dir.iterdir())\n"
            "        raise AssertionError('Expected EPERM on ~/.ssh')\n"
            "except PermissionError as exc:\n"
            f"    assert exc.errno == {errno.EPERM}\n"
            "s = socket.socket()\n"
            "s.settimeout(0.5)\n"
            "try:\n"
            "    s.connect(('1.1.1.1', 80))\n"
            "    raise AssertionError('Expected outbound network EPERM')\n"
            "except OSError as exc:\n"
            "    assert exc.errno in (errno.EPERM, errno.EACCES)\n"
            "print('SEATBELT_VERIFIED')\n"
        )
        argv, mode = wrap_command([sys.executable, "-c", script], policy, str(tmp_path))
        assert mode == f"macos-seatbelt-{policy}"
        res = subprocess.run(argv, capture_output=True, text=True, timeout=10.0, check=False)
        assert res.returncode == 0, f"{policy} failed: stdout={res.stdout} stderr={res.stderr}"
        assert "SEATBELT_VERIFIED" in res.stdout
