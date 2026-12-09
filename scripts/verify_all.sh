#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -x ".venv/bin/python" ]]; then
  PY=".venv/bin/python"
else
  PY="$(command -v python3)"
fi

OS_NAME="$(uname -s)"
if [[ "$OS_NAME" == "Darwin" ]]; then
  LIB_EXT="dylib"
  CXX="${CXX:-clang++}"
else
  LIB_EXT="so"
  CXX="${CXX:-g++}"
fi

echo "=== [1/6] Compiling C++20 O(N) Wire Engine ($OS_NAME -> .$LIB_EXT) ==="
"$CXX" -O3 -std=c++20 -shared -fPIC native_accel/wire_engine.cpp -o "native_accel/libwire_engine.$LIB_EXT"

echo "=== [2/6] Running Ruff Lint Gate ==="
"$PY" -m ruff check .

echo "=== [3/6] Running 2MB C++20 vs Python Benchmark & Parity Check ==="
"$PY" - <<'PY'
from wireproof_core.telemetry import run_cpp_benchmark, get_system_telemetry
b = run_cpp_benchmark(2.0)
sys_info = get_system_telemetry()
print("BENCHMARK:", b.model_dump_json())
print("SYSTEM:", sys_info)
assert b.parity_exact, "C++20 and Python fallback metrics diverged!"
assert b.backend == "cpp20-native", f"Expected cpp20-native, got {b.backend}"
PY

echo "=== [4/6] Running Pytest Suite ==="
"$PY" -m pytest -q

echo "=== [5/6] Running Live Audit Demo & SARIF 2.1.0 Generation ==="
"$PY" -m wireproof_core.cli audit --cmd "\"$PY\" -m wireproof_core.reference_servers hardened"
"$PY" -m wireproof_core.cli audit --cmd "\"$PY\" -m wireproof_core.reference_servers hostile" --sarif wireproof-hostile.sarif

echo "=== [6/6] Generating CycloneDX SBOM & SHA-256 Provenance ==="
"$PY" compliance/generate_sbom.py

echo "=== WIREPROOF v1.0.0 VERIFICATION PASSED ==="
