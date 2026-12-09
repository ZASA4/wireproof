"""Generate CycloneDX 1.5 JSON SBOM and SHA-256 provenance manifest for WIREPROOF v1.0.0."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPLIANCE_DIR = Path(__file__).resolve().parent

_CORE_PACKAGES = ("fastapi", "uvicorn", "pydantic", "httpx", "starlette")
_SOURCE_DIRS = ("native_accel", "wireproof_core", "api", "web", "compliance", "scripts")


def generate() -> tuple[Path, Path]:
    components = []
    for pkg in _CORE_PACKAGES:
        try:
            ver = metadata.version(pkg)
        except metadata.PackageNotFoundError:
            ver = "uninstalled"
        components.append(
            {
                "type": "library",
                "name": pkg,
                "version": ver,
                "purl": f"pkg:pypi/{pkg}@{ver}",
            }
        )

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "component": {
                "type": "application",
                "name": "wireproof",
                "version": "1.0.0",
            },
        },
        "components": components,
    }
    sbom_path = COMPLIANCE_DIR / "sbom.cdx.json"
    sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")

    digest_lines: list[str] = []
    for rel_dir in _SOURCE_DIRS:
        base = ROOT / rel_dir
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            if any(part in ("__pycache__", ".venv") for part in p.parts):
                continue
            if p.suffix in (".dylib", ".so", ".o", ".pyc") or p.name in (
                "sbom.cdx.json",
                "provenance.sha256",
            ):
                continue
            rel = p.relative_to(ROOT).as_posix()
            h = hashlib.sha256(p.read_bytes()).hexdigest()
            digest_lines.append(f"{h}  {rel}")

    prov_path = COMPLIANCE_DIR / "provenance.sha256"
    prov_path.write_text("\n".join(digest_lines) + "\n", encoding="utf-8")
    return sbom_path, prov_path


if __name__ == "__main__":
    s, p = generate()
    print(f"Generated {s} and {p}")
