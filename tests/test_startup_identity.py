import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from urllib.parse import unquote

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'keycloak'))
from startup_identity import observe_scoped,reconcile,StartupConflict
from startup_contract import fingerprint


class Admin:
    def __init__(self,c):
        self.users={};self.links={};self.roles={};self.profile={'attributes':[]};self.fail=False
        self.realm=c['binding']['keycloak_admin']['realm'];self.alias=c['binding']['entra']['broker']
        self.provider={'alias':self.alias,'providerId':'startup-entra','enabled':True,'config':{'issuer':'https://login.microsoftonline.com/'+c['binding']['entra']['tenant_id']+'/v2.0','clientId':c['binding']['entra']['audience'],'clientSecret':'synthetic-only','validateSignature':'true','useJwksUrl':'true'}}
    def get_optional(self,path):
        if path.startswith('/identity-provider/instances/'):return copy.deepcopy(self.provider)
        return copy.deepcopy(self.users.get(path.split('/')[-1]))
    def get(self,path):
        if path.startswith('/users?email='):return [copy.deepcopy(u) for u in self.users.values() if u['email']==unquote(path.split('=',1)[1].split('&')[0])]
        if path=='':return {'realm':self.realm}
        if path=='/identity-provider/instances/'+self.alias:return copy.deepcopy(self.provider)
        if path=='/clients?clientId=realm-management':return [{'id':'management'}]
        if path=='/clients/management/roles/realm-admin':return {'id':'realm-admin','name':'realm-admin'}
        if path=='/users/profile':return copy.deepcopy(self.profile)
        if path.endswith('/federated-identity'):return copy.deepcopy(self.links.get(path.split('/')[2],[]))
        if '/role-mappings/' in path:return copy.deepcopy(self.roles.get(path.split('/')[2],[]))
        raise AssertionError(path)
    def post(self,path,body):
        if path=='/identity-provider/instances':self.provider=copy.deepcopy(body);return
        if path=='/partialImport':
            assert body['ifResourceExists']=='FAIL'
            body=body['users'][0]
            if body['id'] in self.users:raise ValueError('duplicate')
            self.users[body['id']]=copy.deepcopy(body);return
        if path.endswith('/federated-identity/'+self.alias):
            self.links[path.split('/')[2]]=[copy.deepcopy(body)];return
        if '/role-mappings/' in path:
            if self.fail:self.fail=False;raise RuntimeError('interrupted')
            self.roles[path.split('/')[2]]=copy.deepcopy(body);return
        raise AssertionError(path)
    def put(self,path,body):
        if path=='/users/profile':self.profile=copy.deepcopy(body)
        elif path=='/identity-provider/instances/'+self.alias:self.provider=copy.deepcopy(body)
        elif path.startswith('/users/'):
            assert body.get('email')==self.users[path.split('/')[-1]]['email']
            self.users[path.split('/')[-1]].update(copy.deepcopy(body))
        else:raise AssertionError(path)


class StartupTests(unittest.TestCase):
    def setUp(self):
        self.config=json.loads((ROOT/'tests/fixtures/startup-identity.json').read_text());stamp=fingerprint(self.config)
        self.person={'person_id':'00000000-0000-4000-8000-000000000110','broker_subject':'00000000-0000-4000-8000-000000000110',
            'tenant_id':self.config['owner']['tenant_id'],'mapping_sha256':stamp,'status':'bound'}
        self.acl={'person_id':self.person['person_id'],'mapping_sha256':stamp,'status':'reconciled'}
        self.admin=Admin(self.config)
    def test_synthetic_oidc_only_observes_a_prelinked_roleless_identity(self):
        from unittest.mock import Mock
        from startup_contract import binding_fingerprint

        config = self.config
        subject = self.person['person_id']
        upstream = '76259cb6-a67f-5d78-83ec-8f1cabc0eb44'
        config['binding'].pop('entra')
        config['binding'].update(version=2, oidc={
            'issuer': 'https://auth.test.hyperme.sh/realms/startup-nightly', 'subject': upstream,
            'broker': 'startup-nightly', 'broker_subject': subject,
        }, keycloak_admin={'realm': 'controlplane', 'enabled': False})
        config['binding_sha256'] = binding_fingerprint(config['binding'])
        config['owner'].update(network_id='hyperme.sh', profile={'email': 'owner@startup-nightly.invalid'},
                               broker={'issuer': 'https://auth.test.hyperme.sh/realms/controlplane',
                                       'audience': 'controlplane-frontend'})
        stamp = fingerprint(config)
        person = self.person | {'mapping_sha256': stamp}
        acl = self.acl | {'mapping_sha256': stamp}
        urls = {
            '': {'realm': 'controlplane'},
            '/identity-provider/instances/startup-nightly': {
                'providerId': 'oidc', 'enabled': True, 'hideOnLogin': True, 'trustEmail': False, 'storeToken': False,
                'firstBrokerLoginFlowAlias': 'deny-unlinked-broker-login', 'postBrokerLoginFlowAlias': 'test-startup-github-mfa',
                'config': {'issuer': config['binding']['oidc']['issuer'], 'validateSignature': 'true',
                           'useJwksUrl': 'true', 'pkceEnabled': 'true', 'pkceMethod': 'S256', 'clientId': 'startup-nightly-broker'},
            },
            '/users/' + subject: {'id': subject, 'enabled': True, 'username': 'brokered-startup-nightly-operator'},
            '/users/' + subject + '/federated-identity': [{
                'identityProvider': 'startup-nightly', 'userId': upstream, 'userName': 'startup-nightly-operator',
            }],
            '/clients?clientId=realm-management': [{'id': 'management'}],
            '/users/' + subject + '/groups?first=0&max=1': [],
            '/users/' + subject + '/role-mappings/clients/management/composite': [],
            '/users/' + subject + '/role-mappings': {'realmMappings': [{'name': 'default-roles-controlplane'}]},
        }
        admin = Mock()
        admin.get.side_effect = urls.__getitem__
        admin.get_optional.side_effect = urls.get
        self.assertFalse(reconcile(admin, config, person, acl)['keycloak_admin'])
        for path in ('/groups?first=0&max=1', '/role-mappings/clients/management/composite'):
            urls['/users/' + subject + path] = [{'id': 'unexpected'}]
            with self.assertRaises(StartupConflict):
                reconcile(admin, config, person, acl)
            urls['/users/' + subject + path] = []
        urls['/users/' + subject + '/role-mappings']['clientMappings'] = {'realm-management': {'mappings': ['realm-admin']}}
        with self.assertRaises(StartupConflict):
            reconcile(admin, config, person, acl)
        admin.post.assert_not_called()
        admin.put.assert_not_called()

        projection = {'schema_version': 1, 'realm': 'controlplane', 'broker_subject': subject,
                      'upstream_subject': upstream, 'keycloak_admin': False}
        fetch = Mock(return_value=projection)
        self.assertFalse(observe_scoped(config, person, acl, fetch)['keycloak_admin'])
        fetch.assert_called_once_with()
        for change in ({'broker_subject': upstream}, {'keycloak_admin': True}, {'admin_config': {}}):
            with self.assertRaises(StartupConflict):
                observe_scoped(config, person, acl, lambda: projection | change)
        fetch.reset_mock()
        with self.assertRaises(StartupConflict):
            observe_scoped(config, person | {'broker_subject': upstream}, acl, fetch)
        fetch.assert_not_called()

    def test_fyberlabs_site_observes_existing_owner_without_changing_the_broker(self):
        from startup_contract import binding_fingerprint
        c = self.config
        body = c['binding']
        body['organizations'] = {'fyberlabs': body['organizations']['fyberlabs'] | {'roles': ['owner']}}
        body['platform_admin'] = {'hyperme.sh': False, 'spanopticon': False}
        body['keycloak_admin'] = {'realm': 'controlplane', 'enabled': False}
        body['entra']['broker'] = 'microsoft-hyperme'
        c['owner'].update(network_id='hyperme.sh', broker={
            'issuer': 'https://auth.hyperme.sh/realms/controlplane', 'audience': 'controlplane-frontend'})
        c['binding_sha256'] = binding_fingerprint(body)
        self.person['mapping_sha256'] = self.acl['mapping_sha256'] = fingerprint(c)
        admin = Admin(c)
        admin.provider['providerId'] = 'oidc'
        settings = admin.provider['config']
        base = 'https://login.microsoftonline.com/common'
        settings.update(jwksUrl=base + '/discovery/v2.0/keys', tokenUrl=base + '/oauth2/v2.0/token')
        subject = self.person['broker_subject']
        admin.users[subject] = {'id': subject, 'enabled': True}
        admin.links[subject] = [{'identityProvider': 'microsoft-hyperme', 'userId': body['entra']['subject']}]
        before = copy.deepcopy(admin.__dict__)
        self.assertEqual(reconcile(admin, c, self.person, self.acl)['broker_subject'], subject)
        self.assertEqual(admin.__dict__, before)
        for key, value in [('disableNonce', 'True'), ('jwksUrl', 'https://wrong.invalid/keys'),
                           ('tokenUrl', 'https://login.microsoftonline.com/organizations/oauth2/v2.0/token')]:
            with self.subTest(key=key), patch.dict(settings, {key: value}):
                with self.assertRaisesRegex(StartupConflict, 'site broker differs'):
                    reconcile(admin, c, self.person, self.acl)
        admin.links[subject][0]['userId'] = body['entra']['object_id']
        with self.assertRaisesRegex(StartupConflict, 'upstream subject'):
            reconcile(admin, c, self.person, self.acl)

    def test_first_run_and_retry_keep_one_identity_and_separate_admin(self):
        first=reconcile(self.admin,self.config,self.person,self.acl)
        before=copy.deepcopy(self.admin.__dict__)
        self.assertEqual(reconcile(self.admin,self.config,self.person,self.acl),first)
        self.assertEqual(before,self.admin.__dict__)
        self.assertEqual(len(self.admin.users),1)
        self.assertEqual(first['application_permissions'],[])
        self.assertTrue(first['keycloak_admin'])
    def test_partial_failure_resumes_without_duplicate_or_credential_creation(self):
        self.admin.fail=True
        with self.assertRaises(RuntimeError):reconcile(self.admin,self.config,self.person,self.acl)
        reconcile(self.admin,self.config,self.person,self.acl)
        self.assertEqual(len(self.admin.users),1)
        self.assertNotIn('credentials',next(iter(self.admin.users.values())))
    def test_same_email_refuses_before_mutation(self):
        self.admin.users['attacker']={'id':'attacker','email':self.config['owner']['profile']['email']}
        before=copy.deepcopy(self.admin.__dict__)
        with self.assertRaises(StartupConflict):reconcile(self.admin,self.config,self.person,self.acl)
        self.assertEqual(before,self.admin.__dict__)
    def test_changed_mapping_or_untrusted_broker_cannot_grant(self):
        for change in [{'issuer':'https://wrong.invalid'},{'validateSignature':'false'},{'startupMapping':'other'}]:
            admin=Admin(self.config);admin.provider['config'].update(change)
            with self.assertRaises(StartupConflict):reconcile(admin,self.config,self.person,self.acl)
            self.assertFalse(admin.users)
    def test_prior_owner_required(self):
        with self.assertRaises(StartupConflict):reconcile(self.admin,self.config,self.person,dict(self.acl,status='pending'))
        self.assertFalse(self.admin.users)
    def test_shared_contract_copy(self):
        record=json.loads((ROOT/'keycloak/startup_contract_source.json').read_text())
        self.assertEqual(record['sha256'],hashlib.sha256((ROOT/'keycloak/startup_contract.py').read_bytes()).hexdigest())


class ExplicitBoundaryTests(unittest.TestCase):
    setUp=StartupTests.setUp
    def test_wrong_provider_type_refuses_before_writes(self):
        self.admin.provider['providerId']='oidc'
        before=copy.deepcopy(self.admin.__dict__)
        with self.assertRaises(StartupConflict):reconcile(self.admin,self.config,self.person,self.acl)
        self.assertEqual(before,self.admin.__dict__)

    def test_keycloak_admin_false_does_not_create_a_role(self):
        from startup_contract import binding_fingerprint
        self.config['binding']['keycloak_admin']['enabled']=False
        self.config['binding_sha256']=binding_fingerprint(self.config['binding'])
        self.person['mapping_sha256']=self.acl['mapping_sha256']=fingerprint(self.config)
        result=reconcile(self.admin,self.config,self.person,self.acl)
        self.assertFalse(result['keycloak_admin']);self.assertFalse(self.admin.roles)

    def test_new_dedicated_alias_requires_explicit_application_secret(self):
        self.admin.provider=None
        with self.assertRaises(StartupConflict):reconcile(self.admin,self.config,self.person,self.acl)
        self.assertFalse(self.admin.users)
        result=reconcile(self.admin,self.config,self.person,self.acl,entra_secret='synthetic-configured-secret')
        self.assertEqual(result['status'],'reconciled')
        self.assertEqual(self.admin.provider['providerId'],'startup-entra')

    def test_completed_role_revocation_is_not_implicitly_restored(self):
        reconcile(self.admin,self.config,self.person,self.acl)
        self.admin.roles={}
        before=copy.deepcopy(self.admin.__dict__)
        with self.assertRaises(StartupConflict):reconcile(self.admin,self.config,self.person,self.acl)
        self.assertEqual(before,self.admin.__dict__)
