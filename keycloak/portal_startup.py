"""Build the public Portal realm and broker declarations for the startup provider."""
import json
from pathlib import Path

from age_confirmation import PORTAL_PROFILE
from idp_enterprise import claim_copy_mappers, microsoft_endpoints, token_claim_mappers
from production_realm import _render
from stage_hypermesh_broker import ALIAS, CALLBACK, FRONTEND_CLIENT_ID


def plan():
    realm = _render({FRONTEND_CLIENT_ID: CALLBACK})
    client = realm["clients"][0]
    client["protocolMappers"].extend(token_claim_mappers())
    templates = json.loads((Path(__file__).parent / "import/controlplane-realm.json").read_text())
    brokers = []
    for row in templates["identityProviders"]:
        source = row["alias"]
        if source not in ("microsoft", "google", "github"):
            continue
        config = row["config"]
        del config["clientId"], config["clientSecret"]
        if source == "microsoft":
            row.update(alias=ALIAS, displayName="Microsoft (Hypermesh)")
            config.update(microsoft_endpoints("common"))
        row.update(enabled=True, hideOnLogin=False, trustEmail=False)
        brokers.append(row)
    mappers = claim_copy_mappers()
    for mapper in mappers:
        if mapper["identityProviderAlias"] == "microsoft":
            mapper["identityProviderAlias"] = ALIAS
    return dict(realm=realm, profile=PORTAL_PROFILE, brokers=brokers, mappers=mappers)


if __name__ == "__main__":
    print(json.dumps(plan()))
