"""Actual Keycloak provisioning in a disposable realm; never a deployed provider."""

import importlib.util
from contextlib import contextmanager
import uuid
from xml.etree import ElementTree
from pathlib import Path

import docker
import httpx
import jwt
import pytest
from controlplane_identity.security.keycloak_jwt import KeycloakJWTValidator
import time

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("closure_setup", ROOT / "keycloak/account_closure.py")
setup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(setup)



pin = ElementTree.parse(ROOT / "keycloak/startup-provider/pom.xml").find("{*}properties")
KEYCLOAK_IMAGE = "quay.io/keycloak/keycloak@" + pin.findtext("{*}keycloak.digest")


@pytest.fixture(scope="module")
def provider(tmp_path_factory):
    with disposable_issuer(tmp_path_factory, {}) as issuer:
        yield issuer


@contextmanager
def disposable_issuer(tmp_path_factory, settings):
    # No configured provider, credentials, host port or persistent volume is used.
    # Missing Docker is a failure in this explicit native lane, never a skip.
    import os,ssl,ipaddress,socket
    from datetime import datetime,timedelta,timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    directory=tmp_path_factory.mktemp('keycloak-tls')
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,'isolated-keycloak')])
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),critical=False)
        .sign(key,hashes.SHA256()))
    cert_path=directory/'cert.pem';key_path=directory/'key.pem'
    opt_in = directory / 'startup-otp-labels.enabled'
    opt_in.touch(mode=0o644)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    cert_path.chmod(0o644);key_path.chmod(0o644)
    previous_ca=os.environ.get('SSL_CERT_FILE');os.environ['SSL_CERT_FILE']=str(cert_path)
    context=ssl.create_default_context(cafile=str(cert_path))
    client = docker.DockerClient(base_url="unix:///var/run/docker.sock")
    client.ping()
    secret = uuid.uuid4().hex + uuid.uuid4().hex
    container = None
    try:
        if not client.images.list(name=KEYCLOAK_IMAGE):
            client.images.pull(KEYCLOAK_IMAGE)
        # Fix the allocated loopback port in Docker's binding so a fenced stop /
        # start retains the issuer URL. Docker refuses a competing allocation.
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            canary_port = reservation.getsockname()[1]
        container = client.containers.run(KEYCLOAK_IMAGE,
            command=["start-dev", "--https-port=8443", "--https-certificate-file=/tmp/startup-cert.pem",
                     "--https-certificate-key-file=/tmp/startup-key.pem", "--hostname-strict=false"],
            environment={**settings, "KC_BOOTSTRAP_ADMIN_USERNAME": "closure-provision-admin",
                         "KC_BOOTSTRAP_ADMIN_PASSWORD": secret},
            extra_hosts={"host.docker.internal":"host-gateway"},
            ports={"8443/tcp": ("127.0.0.1", canary_port)},
            volumes={str(ROOT/"keycloak/themes/hypermesh"):{"bind":"/opt/keycloak/themes/hypermesh","mode":"ro"},str(ROOT/"keycloak/startup-provider/target/startup-entra-provider-0.1.2.jar"):{"bind":"/opt/keycloak/providers/startup-entra.jar","mode":"ro"},str(cert_path):{"bind":"/tmp/startup-cert.pem","mode":"ro"},str(key_path):{"bind":"/tmp/startup-key.pem","mode":"ro"},str(opt_in):{"bind":"/opt/keycloak/conf/startup-otp-labels.enabled","mode":"ro"}}, detach=True)
        container.reload()
        binding = container.attrs["NetworkSettings"]["Ports"]["8443/tcp"][0]
        assert binding["HostIp"] == "127.0.0.1"
        base = "https://127.0.0.1:" + binding["HostPort"]
        with httpx.Client(base_url=base, timeout=15, trust_env=False, follow_redirects=False,verify=context) as transport:
            deadline = time.monotonic() + 180
            while True:
                container.reload()
                if container.status in {"exited", "dead"}:
                    log = container.logs(tail=20).decode(errors="replace").replace(secret, "[fixture password]")
                    raise AssertionError("Disposable Keycloak exited during startup\n" + log)
                try:
                    ready = transport.get("/realms/master/.well-known/openid-configuration")
                    if ready.status_code == 200:
                        break
                except httpx.TransportError:
                    pass
                if time.monotonic() >= deadline:
                    raise AssertionError("Disposable Keycloak did not become ready")
                time.sleep(0.5)
            token = transport.post("/realms/master/protocol/openid-connect/token", data={
                "grant_type": "password", "client_id": "admin-cli",
                "username": "closure-provision-admin", "password": secret})
            token.raise_for_status()
            realm = "closure-provision-" + uuid.uuid4().hex
            result = transport.post("/admin/realms", headers={"Authorization": "Bearer " + token.json()["access_token"]},
                                    json={"realm": realm, "enabled": True})
            assert result.status_code == 201
            admin = setup.NativeAdmin.login(base, realm, "closure-provision-admin", secret)
            # Expose only the disposable container to the CI canary contract.
            # No host or deployed-service identifier can be supplied by a caller.
            admin.canary_container = container
            admin.canary_reauthenticate = lambda: setup.NativeAdmin.login(
                base, realm, "closure-provision-admin", secret).token
            yield admin, transport, base, realm
    finally:
        if container is not None:
            container.remove(force=True, v=True)
        client.close()
        if previous_ca is None:os.environ.pop('SSL_CERT_FILE',None)
        else:os.environ['SSL_CERT_FILE']=previous_ca


def verified_token(transport, base, realm, client_id, *, subject, secret=None, username=None, password=None):
    data = {"grant_type": "client_credentials", "client_id": client_id, "client_secret": secret}
    if username is not None:
        data = {"grant_type": "password", "client_id": client_id, "username": username, "password": password}
    response = transport.post(f"/realms/{realm}/protocol/openid-connect/token", data=data)
    assert response.status_code == 200
    value = response.json()["access_token"]
    assert "refresh_token" not in response.json() or username is not None
    keys = transport.get(f"/realms/{realm}/protocol/openid-connect/certs").json()["keys"]
    header = jwt.get_unverified_header(value)
    key = jwt.PyJWK.from_dict(next(item for item in keys if item["kid"] == header["kid"]))
    claims = jwt.decode(value, key.key, algorithms=["RS256"], issuer=f"{base}/realms/{realm}", options={"verify_aud": False})
    assert claims["sub"] == subject and claims["azp"] == client_id
    return value, claims


def test_native_disabled_credentials_exact_human_ai_grants_and_runtime_permissions(provider, monkeypatch):
    # This fixture verifies the native provider and scoped JWT contract; it must
    # never call any environment-configured deployed retirement authority.
    monkeypatch.setenv("ACCOUNT_CLOSURE_ENFORCEMENT_ENABLED", "false")
    for variable in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(variable, raising=False)
    admin, transport, base, realm = provider
    reader, worker = uuid.uuid4().hex + uuid.uuid4().hex, uuid.uuid4().hex + uuid.uuid4().hex
    setup.configure(admin, reader, worker)
    reset = uuid.uuid4().hex + uuid.uuid4().hex
    secrets = {setup.READER: reader, setup.WORKER: worker, setup.RESET: reset}
    setup.configure_reset(admin, reset)
    clients = {name: setup.client(admin, name) for name in setup.PURPOSES}
    original_ids = {name: client["id"] for name, client in clients.items()}
    setup.configure_reset(admin, reset)
    setup.configure(admin, reader, worker)
    assert {name: setup.client(admin, name)["id"] for name in setup.PURPOSES} == original_ids
    subjects = {}
    for name, native in clients.items():
        assert admin.get("/clients/" + native["id"])["enabled"] is False
        user = admin.get("/clients/" + native["id"] + "/service-account-user")
        subjects[name] = user["id"]
        assert user["attributes"][setup.PROTECTED_ATTRIBUTE] == ["true"]
        response = transport.post(f"/realms/{realm}/protocol/openid-connect/token", data={
            "grant_type": "client_credentials", "client_id": name,
            "client_secret": secrets[name]})
        assert response.status_code in {400, 401}

    # Use the existing administrator-owned account-type contract. No user can
    # self-classify to gain a global role, and this setup grants no default role.
    profile = admin.get("/users/profile")
    account_type = {"name": "account_type", "displayName": "Account type", "multivalued": False,
                    "permissions": {"view": ["admin"], "edit": ["admin"]},
                    "validations": {"options": {"options": ["human", "service"]}}}
    admin.put("/users/profile", {**profile, "attributes": [*profile["attributes"], account_type]})
    password = uuid.uuid4().hex + uuid.uuid4().hex
    humans = []
    for number in range(2):
        username = "human-" + uuid.uuid4().hex
        admin.post("/users", {"username": username, "enabled": True, "emailVerified": True,
                             "email": username + "@example.invalid", "firstName": "Native", "lastName": "Human",
                             "attributes": {"account_type": ["human"]},
                             "credentials": [{"type": "password", "value": password, "temporary": False}]})
        human = next(user for user in admin.get("/users?username=" + username) if user["username"] == username)
        humans.append((human["id"], username))
    login_client = "controlplane-frontend"
    admin.post("/clients", {"clientId": login_client, "enabled": True, "publicClient": True,
                           "standardFlowEnabled": False, "directAccessGrantsEnabled": True, "fullScopeAllowed": True,
                           "protocolMappers": [{"name": "local-adult-proof", "protocol": "openid-connect",
                               "protocolMapper": "oidc-hardcoded-claim-mapper",
                               "config": {"claim.name": "terms_and_conditions", "claim.value": "1700000000",
                                          "jsonType.label": "String", "access.token.claim": "true"}}]})
    ai_client, ai_secret = "operator-ai-" + uuid.uuid4().hex, uuid.uuid4().hex + uuid.uuid4().hex
    admin.post("/clients", {"clientId": ai_client, "enabled": True, "publicClient": False,
                           "secret": ai_secret, "serviceAccountsEnabled": True, "fullScopeAllowed": True,
                           "standardFlowEnabled": False, "directAccessGrantsEnabled": False})
    ai = setup.client(admin, ai_client)
    ai_user = admin.get("/clients/" + ai["id"] + "/service-account-user")
    admin.put("/users/" + ai_user["id"], {**ai_user, "attributes": {"account_type": ["service"]}})
    setup.configure(admin, reader, worker, human_ids=[humans[0][0]], service_ids=[ai_user["id"]])
    setup.configure(admin, reader, worker, human_ids=[humans[0][0]], service_ids=[ai_user["id"]])
    human_value, human_claims = verified_token(transport, base, realm, login_client, subject=humans[0][0], username=humans[0][1], password=password)
    ai_value, ai_claims = verified_token(transport, base, realm, ai_client, subject=ai_user["id"], secret=ai_secret)
    unselected_value, unselected = verified_token(transport, base, realm, login_client, subject=humans[1][0], username=humans[1][1], password=password)
    assert setup.ROLE in human_claims["realm_access"]["roles"]
    assert setup.ROLE in ai_claims["realm_access"]["roles"]
    assert setup.ROLE not in unselected["realm_access"]["roles"]
    assert setup.OPERATOR_AUDIENCE in human_claims["aud"]
    assert setup.OPERATOR_AUDIENCE in ai_claims["aud"]
    assert setup.OPERATOR_AUDIENCE not in unselected.get("aud", [])
    validator = KeycloakJWTValidator(f"{base}/realms/{realm}/protocol/openid-connect/certs",
                                    f"{base}/realms/{realm}", "ignored-generic-client")
    allowed = frozenset({login_client, ai_client})
    assert validator.validate_closure_operator_sync(human_value, client_ids=allowed)["sub"] == humans[0][0]
    assert validator.validate_closure_operator_sync(ai_value, client_ids=allowed)["sub"] == ai_user["id"]
    with pytest.raises(jwt.InvalidTokenError):
        validator.validate_closure_operator_sync(unselected_value, client_ids=allowed)
    for subject in (humans[0][0], ai_user["id"]):
        assigned = admin.get("/users/" + subject + "/role-mappings/realm")
        assert sum(item["name"] == setup.ROLE for item in assigned) == 1

    protected = admin.get("/users/" + subjects[setup.READER])
    admin.put("/users/" + protected["id"], {**protected, "attributes": {**protected["attributes"], "account_type": ["service"]}})
    with pytest.raises(setup.ClosureSetupError, match="cannot become closure operators"):
        setup.configure(admin, reader, worker, service_ids=[protected["id"]])
    assert all(item["name"] != setup.ROLE for item in admin.get("/users/" + protected["id"] + "/role-mappings/realm"))

    # Reconciliation refuses automatic authority through default role trees or
    # default groups, rather than silently granting closure to future accounts.
    role = admin.get("/roles/" + setup.ROLE)
    default = admin.get("")["defaultRole"]
    admin.post("/roles-by-id/" + default["id"] + "/composites", [role])
    try:
        with pytest.raises(setup.ClosureSetupError, match="cannot be a default grant"):
            setup.configure(admin, reader, worker, human_ids=[humans[1][0]])
    finally:
        admin.delete("/roles-by-id/" + default["id"] + "/composites", [role])
    group_name = "automatic-" + uuid.uuid4().hex
    admin.post("/groups", {"name": group_name})
    group = next(item for item in admin.get("/groups?search=" + group_name) if item["name"] == group_name)
    admin.post("/groups/" + group["id"] + "/role-mappings/realm", [role])
    admin.put("/default-groups/" + group["id"], {})
    try:
        with pytest.raises(setup.ClosureSetupError, match="cannot be a default group grant"):
            setup.configure(admin, reader, worker, human_ids=[humans[1][0]])
    finally:
        admin.delete("/groups/" + group["id"])
    assert all(item["name"] != setup.ROLE for item in admin.get("/users/" + humans[1][0] + "/role-mappings/realm"))

    root = f"/admin/realms/{realm}"
    target = humans[1][0]
    for name in (setup.READER, setup.RESET, setup.WORKER):
        native = clients[name]
        scopes = admin.get("/clients/" + native["id"] + "/default-client-scopes")
        expected_scopes = {"basic", "kc-admin-api"}
        if name == setup.RESET:
            expected_scopes.add("roles")
        assert {scope["name"] for scope in scopes} == expected_scopes
        assert admin.get("/clients/" + native["id"] + "/optional-client-scopes") == []
        admin.put("/clients/" + native["id"], {"enabled": True})
        value, claims = verified_token(transport, base, realm, name, subject=subjects[name], secret=secrets[name])
        expected = {"view-users", "query-users", "query-groups"} if name == setup.READER else {"manage-users"}
        if name == setup.RESET:
            expected |= {"view-users", "query-users", "query-groups"}
        assert set(claims["resource_access"]["realm-management"]["roles"]) == expected
        assert setup.ROLE not in claims.get("realm_access", {}).get("roles", [])
        assert claims["account_type"] == "service"
        headers = {"Authorization": "Bearer " + value}
        reply = transport.get(root + "/users/" + subjects[name], headers=headers)
        assert reply.status_code == 200 and reply.json()["attributes"][setup.PROTECTED_ATTRIBUTE] == ["true"]
        assert transport.get(root + "/users/" + target, headers=headers).status_code == 200
        assert transport.put(root + "/clients/" + native["id"], headers=headers, json={"enabled": False}).status_code == 403
        if name == setup.RESET:
            assert transport.post(root + "/users/" + target + "/logout", headers=headers).status_code == 204
            continue
        changed = transport.put(root + "/users/" + target, headers=headers, json={"enabled": False})
        assert changed.status_code == (403 if name == setup.READER else 204)
        logout = transport.post(root + "/users/" + target + "/logout", headers=headers)
        assert logout.status_code == (403 if name == setup.READER else 204)
        deleted = transport.delete(root + "/users/" + target, headers=headers)
        assert deleted.status_code == (403 if name == setup.READER else 204)
        if name == setup.WORKER:
            assert transport.get(root + "/users/" + target, headers=headers).status_code == 404


def test_native_startup_reconciliation_and_admin_separation(provider):
    import json
    import sys
    sys.path.insert(0,str(ROOT/'keycloak'))
    from startup_identity import reconcile
    from startup_contract import fingerprint
    admin,transport,base,realm=provider
    class OptionalAdmin:
        def __getattr__(self,name):return getattr(admin,name)
        def get_optional(self,path):
            response=transport.get(admin.root+path,headers={'Authorization':'Bearer '+admin.token})
            if response.status_code==404:return None
            response.raise_for_status();return response.json()
    native=OptionalAdmin()
    config=json.loads((ROOT/'tests/fixtures/startup-identity.json').read_text())
    from startup_contract import binding_fingerprint
    config['binding']['keycloak_admin']['realm']=realm
    config['binding_sha256']=binding_fingerprint(config['binding'])
    subject=str(uuid.uuid4());stamp=fingerprint(config)
    person={'person_id':subject,'broker_subject':subject,'tenant_id':config['owner']['tenant_id'],'status':'bound','mapping_sha256':stamp}
    acl={'person_id':subject,'status':'reconciled','mapping_sha256':stamp}
    issuer='https://login.microsoftonline.com/'+config['binding']['entra']['tenant_id']+'/v2.0'
    broker_secret = uuid.uuid4().hex
    admin.post('/identity-provider/instances',{'alias':config['binding']['entra']['broker'],'providerId':'startup-entra','enabled':True,
        'config':{'issuer':issuer,'validateSignature':'true','useJwksUrl':'true','clientId':config['binding']['entra']['audience'],'clientSecret':broker_secret,
            'authorizationUrl':issuer+'/authorize','tokenUrl':issuer+'/token','jwksUrl':issuer+'/keys'}})
    result=reconcile(native,config,person,acl)
    assert result==reconcile(native,config,person,acl)
    assert result['application_permissions']==[]
    assert admin.get('/identity-provider/instances/'+config['binding']['entra']['broker'])['providerId']=='startup-entra'
    assert len(admin.get('/users?username=startup-'+subject+'&exact=true'))==1
    links=admin.get('/users/'+subject+'/federated-identity')
    assert len(links)==1 and links[0]['userId']==config['binding']['entra']['subject']
    management=admin.get('/clients?clientId=realm-management')[0]['id']
    roles=admin.get('/users/'+subject+'/role-mappings/clients/'+management)
    assert [r['name'] for r in roles]==['realm-admin']
    assert admin.get('/users/'+subject+'/credentials')==[]

    # Exercise the installed provider with signed upstream claims and the actual
    # authorization-code exchange. No external provider or user key is involved.
    from startup_broker import upstream,broker_login
    model=json.loads((ROOT/'keycloak/import/controlplane-realm.json').read_text())
    mappers=next(c for c in model['clients'] if any(m.get('name')=='entra_tenant_id' for m in c.get('protocolMappers',[])))['protocolMappers']
    selected=[m for m in mappers if m['name'] in ('login_provider','entra_tenant_id','entra_object_id')]
    selected.append({'name':'startup-audience','protocol':'openid-connect','protocolMapper':'oidc-audience-mapper',
        'config':{'included.client.audience':config['owner']['broker']['audience'],'access.token.claim':'true'}})
    admin.post('/clients',{'clientId':config['owner']['broker']['audience'],'enabled':True,'publicClient':True,
        'standardFlowEnabled':True,'redirectUris':['https://startup-callback.example.invalid/complete'],
        'protocol':'openid-connect','protocolMappers':selected})
    with upstream(config) as (upstream_url,state):
        broker=admin.get('/identity-provider/instances/'+config['binding']['entra']['broker'])
        broker['config'].update(authorizationUrl=upstream_url+'/authorize',tokenUrl=upstream_url+'/token',
            jwksUrl=upstream_url+'/keys',disableUserInfo='true',defaultScope='openid profile email',
            clientSecret=broker_secret)
        admin.put('/identity-provider/instances/'+config['binding']['entra']['broker'],broker)
        claims=broker_login(transport,base,realm,config,state)
        assert claims is not None
        assert claims['sub']==subject
        assert claims['login_provider']==config['binding']['entra']['broker']
        assert claims['entra_tenant_id']==config['binding']['entra']['tenant_id']
        assert claims['entra_object_id']==config['binding']['entra']['object_id']
        for changes in ({'oid':str(uuid.uuid4())},{'tid':str(uuid.uuid4())},{'sub':'another-upstream-subject'},{'ver':'1.0'}):
            state['changes']=changes
            assert broker_login(transport,base,realm,config,state) is None
        assert state['requests']==5
        assert len(admin.get('/users?username=startup-'+subject+'&exact=true'))==1


def test_native_hypermesh_legal_footer_on_login_and_registration(provider):
    """Render inherited forms only in the disposable CI realm."""
    from html.parser import HTMLParser
    from urllib.parse import urljoin

    class Page(HTMLParser):
        def __init__(self, source):
            super().__init__()
            self.links = {}
            self.feed(source)
        def handle_starttag(self, tag, attrs):
            values = dict(attrs)
            if tag == "a":
                self.links[values.get("href", "")] = values

    admin, transport, base, _ = provider
    realm = "legal-theme-" + uuid.uuid4().hex
    headers = {"Authorization": "Bearer " + admin.token}
    created = transport.post("/admin/realms", headers=headers, json={
        "realm": realm, "enabled": True, "registrationAllowed": True,
        "clients": [{"clientId": "legal-portal", "publicClient": True,
                     "standardFlowEnabled": True,
                     "redirectUris": ["https://portal.example.invalid/callback"],
                     "attributes": {"login_theme": "hypermesh"}}],
        "identityProviders": [{"alias": "github", "providerId": "github", "enabled": True,
                               "config": {"clientId": "unused-fixture", "clientSecret": "unused-fixture"}}],
    })
    assert created.status_code == 201
    try:
        response = transport.get(f"/realms/{realm}/protocol/openid-connect/auth", params={
            "client_id": "legal-portal", "response_type": "code", "scope": "openid",
            "redirect_uri": "https://portal.example.invalid/callback", "state": "fixture",
        })
        assert response.status_code == 200
        page = Page(response.text)
        assert any("/broker/github/" in href for href in page.links)
        registration = next(href for href in page.links if "/login-actions/registration" in href)
        for html in (response.text, transport.get(urljoin(base, registration)).raise_for_status().text):
            links = Page(html).links
            for url in ("https://hyperme.sh/privacy", "https://hyperme.sh/terms"):
                assert links[url]["rel"] == "noreferrer"
            assert "Hypermesh is for adults 18 and older." in html
            assert "Fyber Labs TN LLC" in html
    finally:
        transport.delete(f"/admin/realms/{realm}", headers=headers).raise_for_status()


def test_disposable_marker_follows_native_portal_registration(provider, monkeypatch):
    """Exercise the real registration form and administrator-owned marker in CI."""
    import base64
    import hashlib
    from html.parser import HTMLParser
    from urllib.parse import parse_qs, urljoin, urlsplit

    monkeypatch.syspath_prepend(str(ROOT / "keycloak"))
    import disposable_renter as disposable

    class Page(HTMLParser):
        def __init__(self, html):
            super().__init__()
            self.registration = None
            self.forms = {}
            self.current = None
            self.feed(html)

        def handle_starttag(self, tag, attrs):
            values = dict(attrs)
            if tag == "a" and "/login-actions/registration" in (values.get("href") or ""):
                self.registration = values["href"]
            if tag == "form":
                self.current = values.get("id")
                self.forms[self.current] = (values.get("action"), {})
            if tag == "input" and self.current is not None and values.get("type") == "hidden":
                self.forms[self.current][1][values["name"]] = values.get("value") or ""

        def handle_endtag(self, tag):
            if tag == "form":
                self.current = None

    admin, transport, base, _ = provider
    root = "/realms/controlplane"
    callback = "https://portal-test.example.invalid/callback"
    issuer = base + root
    monkeypatch.setattr(disposable, "ISSUER", issuer)
    headers = {"Authorization": "Bearer " + admin.token}
    result = transport.post("/admin/realms", headers=headers, json={
        "realm": "controlplane", "enabled": True, "registrationAllowed": True,
        "registrationEmailAsUsername": True, "verifyEmail": False,
        "clients": [{"clientId": disposable.PORTAL_CLIENT, "enabled": True, "publicClient": True,
                     "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
                     "redirectUris": [callback], "attributes": {"pkce.code.challenge.method": "S256"}}],
    })
    assert result.status_code == 201
    scoped = setup.NativeAdmin(base, "controlplane", admin.token)
    try:
        disposable.prepare(scoped)
        assert scoped.get("/users/profile")["attributes"]
        marker_secret = uuid.uuid4().hex + uuid.uuid4().hex
        scoped.post("/clients", {
            "clientId": disposable.MARKER_CLIENT, "protocol": "openid-connect", "enabled": True,
            "publicClient": False, "serviceAccountsEnabled": True, "clientAuthenticatorType": "client-secret",
            "standardFlowEnabled": False, "directAccessGrantsEnabled": False, "fullScopeAllowed": False,
            "secret": marker_secret, "defaultClientScopes": ["basic", "roles", "kc-admin-api"],
            "attributes": {"access.token.lifespan": "120", "client_credentials.use_refresh_token": "false"},
        })
        marker_id = setup.client(scoped, disposable.MARKER_CLIENT)["id"]
        service_user = scoped.get(f"/clients/{marker_id}/service-account-user")["id"]
        management = setup.client(scoped, "realm-management")["id"]
        permissions = [scoped.get(f"/clients/{management}/roles/{name}") for name in
                       ("view-realm", "view-events", "manage-users")]
        scoped.post(f"/users/{service_user}/role-mappings/clients/{management}", permissions)
        scoped.post(f"/clients/{marker_id}/scope-mappings/clients/{management}", permissions)
        marker_admin = disposable.marker_admin(base, marker_secret)
        disposable.check_ready(marker_admin)
        started = time.time_ns() // 1_000_000
        email = uuid.uuid4().hex + "@example.invalid"
        verifier = uuid.uuid4().hex + uuid.uuid4().hex
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        state = uuid.uuid4().hex
        params = {"client_id": disposable.PORTAL_CLIENT, "response_type": "code", "scope": "openid",
                  "redirect_uri": callback, "state": state, "code_challenge": challenge,
                  "code_challenge_method": "S256"}

        def signup(extra_fields):
            transport.cookies.clear()
            login = transport.get(root + "/protocol/openid-connect/auth", params=params).raise_for_status()
            register = transport.get(urljoin(base, Page(login.text).registration)).raise_for_status()
            assert disposable.MARKER not in register.text
            action, hidden = Page(register.text).forms["kc-register-form"]
            password = uuid.uuid4().hex + "Aa1-"
            return transport.post(urljoin(base, action), data={
                **hidden, "firstName": "TEST", "lastName": "Renter", "email": email,
                "password": password, "password-confirm": password, **extra_fields,
            })

        signed_up = signup({f"user.attributes.{disposable.MARKER}": "true"})
        if signed_up.status_code in (200, 400):
            assert scoped.get("/users?exact=true&email=" + email) == []
            signed_up = signup({})
        assert signed_up.status_code in (302, 303)
        location = urlsplit(signed_up.headers["location"])
        assert location.netloc == urlsplit(callback).netloc and location.path == "/callback"
        query = parse_qs(location.query)
        assert query["state"] == [state]
        token = transport.post(root + "/protocol/openid-connect/token", data={
            "grant_type": "authorization_code", "client_id": disposable.PORTAL_CLIENT,
            "redirect_uri": callback, "code": query["code"][0], "code_verifier": verifier,
        }).raise_for_status().json()
        keys = transport.get(root + "/protocol/openid-connect/certs").raise_for_status().json()["keys"]
        kid = jwt.get_unverified_header(token["id_token"])["kid"]
        key = jwt.PyJWK.from_dict(next(item for item in keys if item["kid"] == kid))
        claims = jwt.decode(token["id_token"], key.key, algorithms=["RS256"], issuer=issuer,
                            audience=disposable.PORTAL_CLIENT)
        subject, session = claims["sub"], claims["sid"]
        path = "/users/" + subject
        assert disposable.MARKER not in scoped.get(path).get("attributes", {})

        # The same native account cannot supply the protected attribute through its account API.
        account_headers = {"Authorization": "Bearer " + token["access_token"], "Accept": "application/json"}
        profile = transport.get(root + "/account", headers=account_headers).raise_for_status().json()
        response = transport.post(root + "/account", headers=account_headers, json={
            **profile, "attributes": {**profile.get("attributes", {}), disposable.MARKER: ["true"]},
        })
        assert response.status_code in (200, 204, 400, 403)
        assert disposable.MARKER not in scoped.get(path).get("attributes", {})

        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "FyberLabs/infra",
               "GITHUB_EVENT_NAME": "schedule", "GITHUB_RUN_ATTEMPT": "1",
               "GITHUB_RUN_ID": "127", "GITHUB_WORKFLOW_REF": disposable.WORKFLOW}
        binding = {"schema_version": 1, "run_id": "127", "started_at_ms": started,
                   "subject": subject, "session": session}
        with pytest.raises(disposable.ClosureSetupError, match="Bound native Portal session"):
            disposable.issue_marker(marker_admin, {**binding, "session": str(uuid.uuid4())}, env,
                                    time.time_ns() // 1_000_000)
        assert disposable.MARKER not in scoped.get(path).get("attributes", {})
        disposable.issue_marker(marker_admin, binding, env, time.time_ns() // 1_000_000)
        marked = scoped.get(path)
        assert marked["attributes"][disposable.MARKER] == ["true"]
        assert (marked["username"], marked["email"], marked["firstName"], marked["lastName"]) == (
            email, email, "TEST", "Renter",
        )
    finally:
        transport.delete("/admin/realms/controlplane", headers=headers).raise_for_status()


def test_portal_terms_are_session_scoped(provider, monkeypatch):
    from html.parser import HTMLParser
    from urllib.parse import parse_qs, urlsplit

    monkeypatch.syspath_prepend(str(ROOT / "keycloak"))
    import age_confirmation as age

    class Forms(HTMLParser):
        def __init__(self, html):
            super().__init__()
            self.actions = {}
            self.feed(html)

        def handle_starttag(self, tag, attrs):
            if tag == "form":
                values = dict(attrs)
                self.actions[values.get("id")] = values.get("action")

    admin, transport, base, _ = provider
    headers = {"Authorization": "Bearer " + admin.token}
    callback = "https://portal.example.invalid/callback"
    portal = "controlplane-frontend"
    password = uuid.uuid4().hex + "Aa1-"
    transport.post("/admin/realms", headers=headers, json={
        "realm": "controlplane", "enabled": True,
        "clients": [{"clientId": name, "enabled": True, "publicClient": True,
                     "standardFlowEnabled": True, "redirectUris": [callback]}
                    for name in (portal, "s3rch-web")],
        "users": [{"username": "alice", "enabled": True, "firstName": "Alice",
                   "lastName": "Fixture", "email": "alice@example.invalid", "emailVerified": True,
                   "credentials": [{"type": "password", "value": password, "temporary": False}]}],
    }).raise_for_status()
    scoped = setup.NativeAdmin(base, "controlplane", admin.token)

    def login(client):
        transport.cookies.clear()
        page = transport.get("/realms/controlplane/protocol/openid-connect/auth", params={
            "client_id": client, "response_type": "code", "scope": "openid",
            "redirect_uri": callback, "state": uuid.uuid4().hex,
        }).raise_for_status()
        response = transport.post(Forms(page.text).actions["kc-form-login"],
                                  data={"username": "alice", "password": password})
        for _ in range(4):
            if not response.is_redirect or not response.headers["location"].startswith(base + "/"):
                break
            response = transport.get(response.headers["location"])
        return response

    def authorized(response):
        location = response.headers.get("location", "")
        return location.startswith(callback + "?") and "code" in parse_qs(urlsplit(location).query)

    try:
        age.ensure_portal_terms(scoped)
        user = "/users/" + scoped.get("/users?username=alice&exact=true")[0]["id"]
        page = login(portal)
        assert "https://hyperme.sh/terms" in page.text and "at least 18" in page.text
        declined = transport.post(Forms(page.text).actions["hypermesh-terms"], data={"cancel": "yes"})
        assert not authorized(declined)
        assert age.PORTAL_ATTRIBUTE not in scoped.get(user).get("attributes", {})
        assert age.PORTAL_ACTION not in scoped.get(user).get("requiredActions", [])
        assert authorized(login("s3rch-web"))
        page = login(portal)
        accepted = transport.post(Forms(page.text).actions["hypermesh-terms"], data={"accept": "yes"})
        assert authorized(accepted)
        assert int(scoped.get(user)["attributes"][age.PORTAL_ATTRIBUTE][0]) > 0
        assert authorized(login(portal))
    finally:
        transport.cookies.clear()
        transport.delete("/admin/realms/controlplane", headers=headers).raise_for_status()


def assert_portal_broker_redirects(transport, base, settings):
    import base64
    import hashlib
    from urllib.parse import parse_qs, urlsplit

    realm = "/realms/controlplane"
    for alias, host, registration in (
        ("microsoft-hyperme", "login.microsoftonline.com", "MICROSOFT_HYPERME"),
        ("github", "github.com", "GITHUB"),
        ("google", "accounts.google.com", "GOOGLE"),
    ):
        transport.cookies.clear()
        digest = hashlib.sha256((uuid.uuid4().hex * 2).encode()).digest()
        response = transport.get(realm + "/protocol/openid-connect/auth", params={
            "client_id": "controlplane-frontend", "response_type": "code", "scope": "openid",
            "redirect_uri": "https://portal.hyperme.sh/api/auth/callback/keycloak",
            "state": uuid.uuid4().hex, "nonce": uuid.uuid4().hex, "kc_idp_hint": alias,
            "code_challenge_method": "S256",
            "code_challenge": base64.urlsafe_b64encode(digest).decode().rstrip("="),
        })
        # Follow only the disposable issuer's broker hop. Never request the provider URL.
        broker = f"{realm}/broker/{alias}"
        assert response.is_redirect
        hop = urlsplit(response.headers["location"])
        assert (hop.scheme, hop.netloc) == ("https", urlsplit(base).netloc)
        assert hop.path == broker + "/login"
        response = transport.get(broker + "/login?" + hop.query)
        assert response.is_redirect
        target = urlsplit(response.headers["location"])
        assert (target.scheme, target.netloc) == ("https", host)
        query = parse_qs(target.query, keep_blank_values=True)
        assert query["client_id"] == [settings[f"KC_IDP_{registration}_CLIENT_ID"]]
        assert query["redirect_uri"] == [base + broker + "/endpoint"]


def test_automatic_portal_setup_survives_restart(tmp_path_factory):
    settings = {"HYPERMESH_PORTAL_RECONCILE": "true", "PORTAL_MICROSOFT_TENANT": "common",
                "PORTAL_MICROSOFT_WORK_DIRECTORIES": str(uuid.uuid4()), "KC_DB_POOL_MAX_SIZE": "2"}
    for key in ("MICROSOFT_HYPERME", "GOOGLE", "GITHUB"):
        for suffix in ("CLIENT_ID", "CLIENT_SECRET"):
            settings[f"KC_IDP_{key}_{suffix}"] = uuid.uuid4().hex
    with disposable_issuer(tmp_path_factory, settings) as (admin, transport, base, _):
        def read_portal():
            scoped = setup.NativeAdmin(base, "controlplane", admin.canary_reauthenticate())
            client, = scoped.get("/clients?clientId=controlplane-frontend")
            assert client["enabled"] and client["publicClient"]
            assert "https://portal.hyperme.sh/api/auth/callback/keycloak" in client["redirectUris"]
            assert scoped.get("/authentication/required-actions/hypermesh-portal-terms-v1")["enabled"]
            providers = scoped.get("/identity-provider/instances")
            assert {item["alias"] for item in providers if item["enabled"]} == {
                "microsoft-hyperme", "github", "google"}
            assert_portal_broker_redirects(transport, base, settings)
            return client["id"], {item["alias"]: item["internalId"] for item in providers}

        before = read_portal()
        admin.canary_container.restart(timeout=30)
        deadline = time.monotonic() + 180
        last_result = "no response"
        while time.monotonic() < deadline:
            try:
                response = transport.get("/realms/controlplane/.well-known/openid-configuration")
                if response.status_code == 200:
                    break
                last_result = f"HTTP {response.status_code}"
            except httpx.TransportError as exc:
                # The listener may still be offline while the container restarts.
                last_result = type(exc).__name__
            time.sleep(1)
        else:
            pytest.fail(f"Portal realm did not return after restart ({last_result})")
        assert read_portal() == before
