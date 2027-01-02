"""Optional tenant-pack OIDC site client definitions merged into production realm renders."""
from __future__ import annotations

import json
import os
from pathlib import Path

_PATH_ENV = "CONTROLPLANE_KEYCLOAK_PRODUCTION_SITE_CLIENTS_PATH"


def _parse_paths(raw: str) -> tuple[Path, ...]:
    stripped = raw.strip()
    if not stripped:
        return ()
    if stripped.startswith("["):
        try:
            items = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"{_PATH_ENV} must be a path or a JSON array of non-empty path strings"
            ) from exc
        if not isinstance(items, list) or not all(isinstance(item, str) and item.strip() for item in items):
            raise ValueError(f"{_PATH_ENV} must be a path or a JSON array of non-empty path strings")
        return tuple(Path(item.strip()).expanduser().resolve() for item in items)
    return (Path(stripped).expanduser().resolve(),)


def extra_production_sites() -> dict[str, set[str]]:
    raw = os.environ.get(_PATH_ENV, "")
    sites: dict[str, set[str]] = {}
    for path in _parse_paths(raw):
        if not path.is_file():
            raise FileNotFoundError(f"{_PATH_ENV} file not found: {path}")
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"{_PATH_ENV} file is not valid JSON: {path}") from exc
        if not isinstance(doc, dict):
            raise ValueError(f"{_PATH_ENV} file must be a JSON object: {path}")
        for client_id, hosts in doc.items():
            if not isinstance(client_id, str) or not client_id.strip() or not isinstance(hosts, list):
                raise ValueError(
                    f"{_PATH_ENV} entries must map non-empty client id to host list: {path}"
                )
            if client_id in sites:
                raise ValueError(f"duplicate production site client id in {_PATH_ENV}: {client_id}")
            sites[client_id] = {host.strip() for host in hosts if isinstance(host, str) and host.strip()}
    return sites
