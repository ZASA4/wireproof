.PHONY: setup build verify run clean

PYTHON ?= .venv/bin/python
EXT := $(shell uname -s | grep -qi Darwin && echo dylib || echo so)
CXX ?= $(shell which clang++ >/dev/null 2>&1 && echo clang++ || echo g++)

setup:
	uv venv --python 3.12 .venv
	uv pip install --python $(PYTHON) fastapi "uvicorn[standard]" pydantic pytest ruff httpx
	uv pip install --python $(PYTHON) -e . --no-deps

build:
	$(CXX) -O3 -std=c++20 -shared -fPIC native_accel/wire_engine.cpp -o native_accel/libwire_engine.$(EXT)

verify: build
	bash scripts/verify_all.sh

run: build
	$(PYTHON) -m wireproof_core.cli serve --host 0.0.0.0 --port 8765

clean:
	rm -rf .pytest_cache .ruff_cache __pycache__ native_accel/*.dylib native_accel/*.so
