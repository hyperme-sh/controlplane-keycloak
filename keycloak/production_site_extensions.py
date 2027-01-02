"""Optional tenant-pack OIDC site client definitions merged into production realm renders."""
from __future__ import annotations

import json
import os
from pathlib import Path

_PATH_ENV = "CONTROLPLANE_KEYCLOAK_PRODUCTION_SITE_CLIENTS_PATH"


def extra_production_sites() -> dict[str, set[str]]:
    raw = os.environ.get(_PATH_ENV, "").strip()
    if not raw:
        return {}
    path = Path(raw).expanduser().resolve()
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("production site clients file must be a JSON object")
    sites: dict[str, set[str]] = {}
    for client_id, hosts in doc.items():
        if not isinstance(client_id, str) or not isinstance(hosts, list):
            raise ValueError("production site clients entries must be client id to host list")
        sites[client_id] = {host for host in hosts if isinstance(host, str) and host.strip()}
    return sites