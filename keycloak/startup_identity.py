"""Reconcile the configured application's broker link and separate realm grant."""
import json
from urllib.parse import quote
from startup_contract import validate, fingerprint


class StartupConflict(ValueError):pass


def observe_synthetic(admin, config, person, stamp):
    oidc = config['binding']['oidc']
    subject = person['broker_subject']
    if subject != oidc['broker_subject'] or person['person_id'] != subject:
        raise StartupConflict('Configured synthetic subject differs from the reconciled person')
    alias = oidc['broker']
    provider = admin.get_optional('/identity-provider/instances/' + quote(alias, safe=''))
    if (not provider or provider.get('providerId') != 'oidc' or provider.get('enabled') is not True
            or provider.get('hideOnLogin') is not True or provider.get('trustEmail') is not False
            or provider.get('storeToken') is not False
            or provider.get('firstBrokerLoginFlowAlias') != 'deny-unlinked-broker-login'
            or provider.get('postBrokerLoginFlowAlias') != 'test-startup-github-mfa'):
        raise StartupConflict('Dedicated TEST OIDC provider policy differs')
    expected = {'issuer': oidc['issuer'], 'validateSignature': 'true', 'useJwksUrl': 'true',
                'pkceEnabled': 'true', 'pkceMethod': 'S256', 'clientId': 'startup-nightly-broker'}
    if any(provider.get('config', {}).get(name) != value for name, value in expected.items()):
        raise StartupConflict('Dedicated TEST OIDC authority differs')

    user_path = '/users/' + quote(subject, safe='')
    user = admin.get_optional(user_path)
    if (not user or user.get('id') != subject or user.get('enabled') is not True
            or user.get('username') != 'brokered-startup-nightly-operator'):
        raise StartupConflict('Configured synthetic Keycloak person differs')
    links = admin.get(user_path + '/federated-identity')
    if links != [{'identityProvider': alias, 'userId': oidc['subject'], 'userName': 'startup-nightly-operator'}]:
        raise StartupConflict('Configured synthetic provider link differs')
    roles = admin.get(user_path + '/role-mappings')
    if roles.get('clientMappings') or {role['name'] for role in roles.get('realmMappings', [])} - {'default-roles-controlplane'}:
        raise StartupConflict('Synthetic operator has unexpected Keycloak authority')
    management, = admin.get('/clients?clientId=realm-management')
    management_path = '/role-mappings/clients/' + quote(management['id'], safe='') + '/composite'
    if admin.get(user_path + '/groups?first=0&max=1') or admin.get(user_path + management_path):
        raise StartupConflict('Synthetic operator has inherited Keycloak authority')
    return {'status': 'reconciled', 'schema_version': 1, 'mapping_sha256': stamp, 'person_id': subject,
            'broker_subject': subject, 'keycloak_admin': False, 'application_permissions': []}


def configured_state(config, person, acl):
    stamp = fingerprint(config)
    if (person.get('status')!='bound' or person.get('mapping_sha256')!=stamp or
        person.get('tenant_id')!=config['owner']['tenant_id'] or not person.get('broker_subject') or
        acl.get('status')!='reconciled' or acl.get('mapping_sha256')!=stamp or acl.get('person_id')!=person.get('person_id')):
        raise StartupConflict('Bound User/Auth and reconciled ACL mapping required')
    return stamp


def observe_scoped(config, person, acl, fetch):
    config = validate(config)
    if config['binding']['version'] != 2:
        raise StartupConflict('Synthetic TEST OIDC mapping required')
    stamp = configured_state(config, person, acl)
    oidc = config['binding']['oidc']
    subject = oidc['broker_subject']
    if person['broker_subject'] != subject or person['person_id'] != subject:
        raise StartupConflict('Configured synthetic subject differs from the reconciled person')
    observed = fetch()
    if observed != {'schema_version': 1, 'realm': 'controlplane', 'broker_subject': subject,
                    'upstream_subject': oidc['subject'], 'keycloak_admin': False}:
        raise StartupConflict('Scoped Keycloak operator observation differs')
    return {'status': 'reconciled', 'schema_version': 1, 'mapping_sha256': stamp, 'person_id': subject,
            'broker_subject': subject, 'keycloak_admin': False, 'application_permissions': []}


def observe_shared_site_login(admin, config, person, stamp):
    """A completed production site login already owns the user and federated link."""
    entra = config['binding']['entra']
    alias = entra['broker']
    subject = person['broker_subject']
    path = '/users/' + quote(subject, safe='')
    provider = admin.get_optional('/identity-provider/instances/' + alias)
    settings = (provider or {}).get('config', {})
    bases = ('https://login.microsoftonline.com/' + tenant for tenant in ('common', 'organizations', entra['tenant_id']))
    endpoints_match = any(settings.get('jwksUrl') == base + '/discovery/v2.0/keys'
                          and settings.get('tokenUrl') == base + '/oauth2/v2.0/token' for base in bases)
    if (not provider or provider.get('alias') != alias or provider.get('providerId') != 'oidc'
            or provider.get('enabled') is not True or not endpoints_match
            or str(settings.get('disableNonce', '')).lower() == 'true'
            or settings.get('clientId') != entra['audience'] or settings.get('validateSignature') != 'true'
            or settings.get('useJwksUrl') != 'true' or entra['issuer'] not in settings.get('issuer', '').split(',')):
        raise StartupConflict('Configured site broker differs from owner proof')
    user = admin.get_optional(path)
    if not user or user.get('enabled') is not True or user.get('id') != subject:
        raise StartupConflict('Bound owner has no active site login')
    links = [row for row in admin.get(path + '/federated-identity') if row['identityProvider'] == alias]
    if len(links) != 1 or links[0]['userId'] != entra['subject']:
        raise StartupConflict('Site login differs from the verified upstream subject')
    management, = admin.get('/clients?clientId=realm-management')
    roles = admin.get(path + '/role-mappings/clients/' + quote(management['id'], safe='') + '/composite')
    if config['binding']['keycloak_admin']['enabled'] or any(role['name'] == 'realm-admin' for role in roles):
        raise StartupConflict('Site owner realm administrator policy differs')
    return {'status': 'reconciled', 'schema_version': 1, 'mapping_sha256': stamp,
            'person_id': person['person_id'], 'broker_subject': subject,
            'keycloak_admin': False, 'application_permissions': []}


def reconcile(admin,config,person,acl,*,entra_secret=None):
    config=validate(config)
    realm=config['binding']['keycloak_admin']['realm']
    if admin.get('').get('realm') != realm:raise StartupConflict('Configured Keycloak realm differs')
    stamp = configured_state(config, person, acl)
    if config['binding']['version'] == 2:
        return observe_synthetic(admin, config, person, stamp)
    organizations = config['binding']['organizations']
    scoped_site_owner = (
        len(organizations) == 1
        and next(iter(organizations.values()))['roles'] == ['owner']
    )
    first_fyberlabs = set(organizations) == {'fyberlabs'}
    entra=config['binding']['entra'];alias=entra['broker'];provider_path='/identity-provider/instances/'+quote(alias,safe='')
    if scoped_site_owner and alias == 'microsoft-hyperme':
        return observe_shared_site_login(admin, config, person, stamp)
    subject=person['broker_subject'];encoded=quote(subject,safe='')
    username='startup-'+person['person_id']
    current=admin.get_optional('/users/'+encoded)
    same_email=admin.get('/users?email='+quote(config['owner']['profile']['email'],safe='')+'&exact=true')
    if any(u['id']!=subject for u in same_email):raise StartupConflict('Account label conflicts with another Keycloak record')
    attributes={'startup_mapping':[stamp],'startup_person_id':[person['person_id']],'account_type':['human']}
    if current:
        if (not current.get('enabled') or current.get('email','').lower()!=config['owner']['profile']['email'].lower() or
            any(current.get('attributes',{}).get(k)!=v for k,v in attributes.items())):
            raise StartupConflict('Keycloak user '+subject+' has a conflicting configured binding')
    provider=admin.get_optional(provider_path)
    create_provider=provider is None
    if create_provider:
        if not entra_secret:raise StartupConflict('Configured Entra application secret required for new broker')
        issuer=entra['issuer'];base='https://login.microsoftonline.com/'+entra['tenant_id']
        provider={'alias':alias,'providerId':'startup-entra','enabled':not first_fyberlabs,'trustEmail':False,
            'storeToken':False,'config':{'issuer':issuer,'clientId':entra['audience'],'clientSecret':entra_secret,
            'validateSignature':'true','useJwksUrl':'true','syncMode':'IMPORT','defaultScope':'openid profile email',
            'disableUserInfo':'true','authorizationUrl':base+'/oauth2/v2.0/authorize',
            'tokenUrl':base+'/oauth2/v2.0/token','jwksUrl':base+'/discovery/v2.0/keys'}}
        if first_fyberlabs:
            provider.update(displayName='Microsoft (FyberLabs owner)', hideOnLogin=True)
            provider['config'].update(clientAuthMethod='client_secret_post', pkceEnabled='true', pkceMethod='S256')
    broker=dict(provider.get('config') or {})
    if provider.get('providerId') != 'startup-entra' or (not first_fyberlabs and not provider.get('enabled')):
        raise StartupConflict('Configured startup-entra broker must be installed before reconciliation')
    if first_fyberlabs and (
        alias != 'startup-fyberlabs' or provider.get('storeToken') is not False
        or provider.get('trustEmail') is not False or broker.get('pkceEnabled') != 'true'
        or broker.get('pkceMethod') != 'S256'
    ):
        raise StartupConflict('Dedicated FyberLabs broker policy differs')
    if broker.get('startupMapping') not in (None,stamp):raise StartupConflict('Shared Microsoft broker mapping conflicts')
    expected_issuer=entra['issuer']
    if expected_issuer not in broker.get('issuer','').split(','):
        raise StartupConflict('Shared Microsoft broker must already trust the configured tenant issuer')
    if broker.get('validateSignature')!='true' or broker.get('useJwksUrl')!='true':
        raise StartupConflict('Verified Microsoft signatures required')
    if broker.get('clientId') != entra['audience'] or not broker.get('clientSecret') or broker['clientSecret'].startswith('${'):
        raise StartupConflict('Shared Microsoft application configuration required')
    links=admin.get('/users/'+encoded+'/federated-identity') if current else []
    microsoft=[link for link in links if link.get('identityProvider')==alias]
    if len(microsoft)>1:raise StartupConflict('Ambiguous Microsoft broker link')
    upstream=entra['subject']
    if microsoft and microsoft[0]['userId'] != upstream:raise StartupConflict('Configured upstream subject conflicts')
    if broker.get('startupSubject') not in (None,upstream):raise StartupConflict('Stored Microsoft subject conflicts')
    clients=admin.get('/clients?clientId=realm-management')
    if len(clients)!=1:raise StartupConflict('Realm management client unavailable')
    management=clients[0]['id'];role=admin.get('/clients/'+quote(management,safe='')+'/roles/realm-admin')
    role_path='/users/'+encoded+'/role-mappings/clients/'+quote(management,safe='')
    roles=admin.get(role_path) if current else []
    enabled=config['binding']['keycloak_admin']['enabled']
    present=any(r['id']==role['id'] for r in roles)
    if present and not enabled:raise StartupConflict('Existing Keycloak admin grant conflicts with configuration')
    completed=current and current.get('attributes',{}).get('startup_complete')==['true']
    if completed and (not microsoft or broker.get('startupMapping')!=stamp or present!=enabled):
        raise StartupConflict('Completed startup mapping changed; refusing implicit restoration')
    # Protect mapping attributes before writing them. Never loosen existing rules.
    profile=admin.get('/users/profile');declared=list(profile.get('attributes',[]))
    for name in (*attributes,'startup_complete'):
        matches=[a for a in declared if a['name']==name]
        if matches and matches[0].get('permissions',{}).get('edit')!=['admin']:
            raise StartupConflict('Protected profile attribute conflicts: '+name)
        if not matches:declared.append({'name':name,'permissions':{'view':['admin'],'edit':['admin']},'multivalued':False})
    if create_provider:admin.post('/identity-provider/instances',provider)
    if declared!=profile.get('attributes',[]):admin.put('/users/profile',{**profile,'attributes':declared})
    if current is None:
        try:
            admin.post('/partialImport',{'ifResourceExists':'FAIL','users':[{'id':subject,'username':username,'email':config['owner']['profile']['email'],'emailVerified':False,
                'enabled':True,'firstName':'Configured','lastName':'Operator','attributes':attributes}]})
        except Exception:
            # A concurrent identical create may win. Only its exact mapping is reusable.
            found=admin.get_optional('/users/'+encoded)
            if not found or any(found.get('attributes',{}).get(k)!=v for k,v in attributes.items()):raise
        current=admin.get_optional('/users/'+encoded)
        if not current or current.get('attributes',{}).get('startup_mapping')!=[stamp]:
            raise StartupConflict('Created Keycloak identity differs from selected subject')
    if not microsoft:
        try:admin.post('/users/'+encoded+'/federated-identity/'+quote(alias,safe=''),{'identityProvider':alias,'userId':upstream,'userName':username})
        except Exception:
            found=admin.get('/users/'+encoded+'/federated-identity')
            if not any(x.get('identityProvider')==alias and x.get('userId')==upstream for x in found):raise
    broker.update(startupMapping=stamp,startupTenant=config['binding']['entra']['tenant_id'],startupAccount=config['binding']['entra']['object_id'],
        startupIssuer=expected_issuer,startupSubject=upstream,startupEmail=config['owner']['profile']['email'])
    desired={**provider,'providerId':'startup-entra','trustEmail':False,'config':broker}
    if desired!=provider:admin.put(provider_path,desired)
    if enabled and not present:admin.post(role_path,[role])
    if not completed:
        admin.put('/users/'+encoded,{**current,'attributes':{**current.get('attributes',{}),'startup_complete':['true']}})
    if first_fyberlabs and (not desired['enabled'] or desired.get('hideOnLogin') is not False):
        admin.put(provider_path, {**desired, 'enabled': True, 'hideOnLogin': False})
    return {'status':'reconciled','schema_version':1,'mapping_sha256':stamp,'person_id':person['person_id'],
            'broker_subject':subject,'keycloak_admin':enabled,'application_permissions':[]}


def main():
    import argparse
    import os
    import urllib.error
    import urllib.request
    from pathlib import Path
    from account_closure import NativeAdmin, _NoRedirect
    from startup_contract import load,read_private
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--bound-person',type=Path,required=True)
    parser.add_argument('--acl-result',type=Path,required=True)
    args=parser.parse_args()
    if os.environ.get('STARTUP_IDENTITY_ENABLED')!='1':raise StartupConflict('Startup identity is not enabled')
    class Admin(NativeAdmin):
        def get_optional(self,path):
            request=urllib.request.Request(self.root+path,headers={'Authorization':'Bearer '+self.token})
            try:
                with self.opener.open(request,timeout=10) as response:return json.loads(response.read(2*1024*1024))
            except urllib.error.HTTPError as error:
                if error.code==404:return None
                raise StartupConflict('Keycloak identity lookup unavailable') from None
    token=read_private(Path(os.environ['STARTUP_KEYCLOAK_ADMIN_TOKEN_FILE'])).decode().strip()
    config = load(args.config)
    person = json.loads(read_private(args.bound_person))
    acl = json.loads(read_private(args.acl_result))
    if config['binding']['version'] == 2:
        origin = 'https://auth.test.hyperme.sh'
        if os.environ['KEYCLOAK_INTERNAL_URL'].rstrip('/') != origin:
            raise StartupConflict('Declared TEST observer origin required')

        def fetch():
            url = origin + '/realms/controlplane/startup-nightly-observation'
            request = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + token})
            try:
                with urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect()).open(request, timeout=10) as response:
                    raw = response.read(8193)
                    if len(raw) > 8192:
                        raise StartupConflict('Bounded Keycloak observation required')
                    return json.loads(raw)
            except (OSError, ValueError):
                raise StartupConflict('Scoped Keycloak operator observation unavailable') from None

        print(json.dumps(observe_scoped(config, person, acl, fetch), sort_keys=True))
        return
    secret_path=os.environ.get('STARTUP_ENTRA_CLIENT_SECRET_FILE')
    secret=read_private(Path(secret_path)).decode().strip() if secret_path else None
    admin=Admin(os.environ['KEYCLOAK_INTERNAL_URL'],os.environ.get('KEYCLOAK_REALM','controlplane'),token)
    result=reconcile(admin,config,person,acl,entra_secret=secret)
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':main()
