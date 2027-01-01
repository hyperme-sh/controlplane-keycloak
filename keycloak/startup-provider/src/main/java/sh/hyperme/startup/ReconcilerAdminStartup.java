package sh.hyperme.startup;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ClientScopeModel;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.RoleUtils;
import org.keycloak.models.dblock.DBLockManager;
import org.keycloak.models.dblock.DBLockProvider;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.models.utils.RepresentationToModel;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.services.managers.ClientManager;
import org.keycloak.services.managers.RealmManager;
import org.keycloak.util.JsonSerialization;

/** Idempotently provision the master-realm reconciler admin client. */
final class ReconcilerAdminStartup {
    static final String CLIENT_ID = "spanopticon-reconciler";
    static final String TARGET_REALM = "controlplane";
    static final String MANAGE_CLIENTS = "manage-clients";
    static final Set<String> ROLE_MAPPER_PROVIDERS = Set.of(
            "oidc-hardcoded-role-mapper",
            "oidc-usermodel-realm-role-mapper",
            "oidc-usermodel-client-role-mapper");
    static final Set<String> REQUIRED_DEFAULT_SCOPE_NAMES = Set.of("basic", "kc-admin-api");
    static final Set<String> ALLOWED_DEFAULT_SCOPE_NAMES = Set.of("basic", "kc-admin-api", "service_account");

    static void register(KeycloakSessionFactory factory) {
        if (!"true".equalsIgnoreCase(System.getenv("SPANOPTICON_RECONCILER_ADMIN_PROVISION"))) return;
        factory.register(event -> {
            if (!(event instanceof PostMigrationEvent)) return;
            List<Map<String, String>> keys = loadPublicJwks(System.getenv());
            if (keys.isEmpty()) return;
            try (var owner = factory.create()) {
                var lock = new DBLockManager(owner).getDBLock();
                lock.waitForLock(DBLockProvider.Namespace.KEYCLOAK_BOOT);
                try {
                    KeycloakModelUtils.runJobInTransaction(factory, session -> apply(session, keys, System.getenv()));
                } finally {
                    lock.releaseLock();
                }
            }
        });
    }

    static void apply(KeycloakSession session, List<Map<String, String>> keys, Map<String, String> env) {
        RealmModel master = session.realms().getRealmByName("master");
        if (master == null) throw new IllegalStateException("Master realm unavailable");
        String realmClientId = TARGET_REALM + "-realm";
        ClientModel realmClient = master.getClientByClientId(realmClientId);
        if (realmClient == null) throw new IllegalStateException(TARGET_REALM + " is not registered in master");
        String clientId = env.getOrDefault("SPANOPTICON_RECONCILER_CLIENT_ID", CLIENT_ID).strip();
        if (clientId.isEmpty()) throw new IllegalStateException("Missing SPANOPTICON_RECONCILER_CLIENT_ID");
        ClientModel client = master.getClientByClientId(clientId);
        RoleModel manageClients = realmClient.getRole(MANAGE_CLIENTS);
        if (manageClients == null) throw new IllegalStateException("manage-clients unavailable on " + realmClientId);
        assertManageClientsRoleShape(manageClients);
        if (client == null) {
            ClientRepresentation rep = spec(clientId, keys);
            client = RepresentationToModel.createClient(session, master, rep);
        } else {
            assertClientMapperShape(client);
            UserModel existingServiceAccount = session.users().getServiceAccount(client);
            if (existingServiceAccount != null) {
                assertAdoptable(client, existingServiceAccount, manageClients);
            }
            updateClient(client, keys);
        }
        var clientManager = new ClientManager(new RealmManager(session));
        if (session.users().getServiceAccount(client) == null) clientManager.enableServiceAccount(client);
        enforceDefaultClientScopes(client, master);
        enforceClientScope(client, manageClients);
        UserModel serviceAccount = session.users().getServiceAccount(client);
        if (serviceAccount == null) throw new IllegalStateException("Reconciler service account unavailable");
        enforceRoles(serviceAccount, manageClients);
        assertEffectiveServiceAccountGrants(serviceAccount, manageClients);
        auditLinkedDefaultScopes(client);
    }

    static void assertManageClientsRoleShape(RoleModel manageClients) {
        if (manageClients.isComposite() && manageClients.getCompositesStream().findAny().isPresent()) {
            throw new IllegalStateException("manage-clients must not composite additional roles for reconciler provisioning");
        }
    }

    static void assertEffectiveServiceAccountGrants(UserModel serviceAccount, RoleModel manageClients) {
        for (RoleModel role : RoleUtils.getDeepUserRoleMappings(serviceAccount)) {
            if (!manageClients.equals(role)) {
                throw new IllegalStateException("Reconciler service account effective grants exceed manage-clients only");
            }
        }
    }

    static ClientRepresentation spec(String clientId, List<Map<String, String>> keys) {
        ClientRepresentation rep = new ClientRepresentation();
        rep.setClientId(clientId);
        rep.setName(clientId);
        rep.setProtocol("openid-connect");
        rep.setEnabled(true);
        rep.setPublicClient(false);
        rep.setClientAuthenticatorType("client-jwt");
        rep.setBearerOnly(false);
        rep.setConsentRequired(false);
        rep.setStandardFlowEnabled(false);
        rep.setImplicitFlowEnabled(false);
        rep.setDirectAccessGrantsEnabled(false);
        rep.setServiceAccountsEnabled(true);
        rep.setFullScopeAllowed(false);
        rep.setAuthorizationServicesEnabled(false);
        rep.setRedirectUris(List.of());
        rep.setWebOrigins(List.of());
        rep.setDefaultClientScopes(List.of("basic", "kc-admin-api"));
        rep.setOptionalClientScopes(List.of());
        rep.setAttributes(jwtAttributes(keys));
        return rep;
    }

    static void updateClient(ClientModel client, List<Map<String, String>> keys) {
        client.setEnabled(true);
        client.setPublicClient(false);
        client.setBearerOnly(false);
        client.setConsentRequired(false);
        client.setClientAuthenticatorType("client-jwt");
        client.setStandardFlowEnabled(false);
        client.setImplicitFlowEnabled(false);
        client.setDirectAccessGrantsEnabled(false);
        client.setServiceAccountsEnabled(true);
        client.setFullScopeAllowed(false);
        for (var entry : jwtAttributes(keys).entrySet()) {
            client.setAttribute(entry.getKey(), entry.getValue());
        }
    }

    static void assertClientScopeSafe(ClientScopeModel scope) {
        if (scope.getScopeMappingsStream().findAny().isPresent()) {
            throw new IllegalStateException("Reconciler client scope has unexpected grants");
        }
        for (ProtocolMapperModel mapper : scope.getProtocolMappersStream().toList()) {
            if (ROLE_MAPPER_PROVIDERS.contains(mapper.getProtocolMapper())) {
                throw new IllegalStateException("Reconciler client scope has role-emitting protocol mappers");
            }
        }
    }

    static void enforceDefaultClientScopes(ClientModel client, RealmModel realm) {
        for (String name : REQUIRED_DEFAULT_SCOPE_NAMES) {
            if (client.getClientScopes(true).containsKey(name)) continue;
            ClientScopeModel scope = realm.getClientScopesStream()
                    .filter(item -> name.equals(item.getName())).findFirst()
                    .orElseThrow(() -> new IllegalStateException("Missing client scope " + name));
            assertClientScopeSafe(scope);
            client.addClientScope(scope, true);
        }
    }

    static void auditLinkedDefaultScopes(ClientModel client) {
        for (var entry : client.getClientScopes(true).entrySet()) {
            if (!ALLOWED_DEFAULT_SCOPE_NAMES.contains(entry.getKey())) {
                throw new IllegalStateException("Reconciler client has unexpected default client scopes");
            }
            assertClientScopeSafe(entry.getValue());
        }
        if (!client.getClientScopes(false).isEmpty()) {
            throw new IllegalStateException("Reconciler client has unexpected optional client scopes");
        }
    }

    static void assertClientMapperShape(ClientModel client) {
        for (ProtocolMapperModel mapper : client.getProtocolMappersStream().toList()) {
            if (ROLE_MAPPER_PROVIDERS.contains(mapper.getProtocolMapper())) {
                throw new IllegalStateException("Reconciler client has role-emitting protocol mappers");
            }
        }
        auditLinkedDefaultScopes(client);
    }

    static void assertAdoptable(ClientModel client, UserModel serviceAccount, RoleModel manageClients) {
        if (serviceAccount.getGroupsStream().findAny().isPresent()) {
            throw new IllegalStateException("Reconciler service account must not belong to groups");
        }
        for (RoleModel role : serviceAccount.getRealmRoleMappingsStream().toList()) {
            if (!"default-roles-master".equals(role.getName())) {
                throw new IllegalStateException("Reconciler service account has unexpected realm roles");
            }
        }
        serviceAccount.getRealmRoleMappingsStream().toList().forEach(serviceAccount::deleteRoleMapping);
        for (RoleModel role : RoleUtils.getDeepUserRoleMappings(serviceAccount)) {
            if (!manageClients.equals(role)) {
                throw new IllegalStateException("Reconciler service account has unexpected effective grants");
            }
        }
        for (RoleModel role : client.getScopeMappingsStream().toList()) {
            if (!manageClients.equals(role)) {
                throw new IllegalStateException("Reconciler client has unexpected role scopes");
            }
        }
    }

    static Map<String, String> jwtAttributes(List<Map<String, String>> keys) {
        Map<String, String> attributes = new HashMap<>();
        attributes.put("use.jwks.url", "false");
        attributes.put("use.jwks.string", "true");
        attributes.put("token.endpoint.auth.signing.alg", "ES384");
        attributes.put("jwks.string", jwksString(keys));
        attributes.put("oauth2.device.authorization.grant.enabled", "false");
        attributes.put("oidc.ciba.grant.enabled", "false");
        attributes.put("use.refresh.tokens", "false");
        attributes.put("client_credentials.use_refresh_token", "false");
        return attributes;
    }

    static String jwksString(List<Map<String, String>> keys) {
        try {
            return JsonSerialization.writeValueAsString(Map.of("keys", keys));
        } catch (IOException e) {
            throw new IllegalStateException("Cannot encode reconciler JWKS", e);
        }
    }

    static void enforceClientScope(ClientModel client, RoleModel manageClients) {
        for (RoleModel role : client.getScopeMappingsStream().toList()) {
            if (!manageClients.equals(role)) client.deleteScopeMapping(role);
        }
        if (!client.hasDirectScope(manageClients)) client.addScopeMapping(manageClients);
        Set<String> names = new HashSet<>();
        client.getScopeMappingsStream().forEach(role -> names.add(role.getName()));
        if (!names.equals(Set.of(MANAGE_CLIENTS)) || client.getScopeMappingsStream().anyMatch(role -> !role.isClientRole())) {
            throw new IllegalStateException("Reconciler client scope must include only manage-clients on controlplane");
        }
    }

    static void enforceRoles(UserModel serviceAccount, RoleModel manageClients) {
        Set<RoleModel> assigned = new HashSet<>(serviceAccount.getRoleMappingsStream().toList());
        for (RoleModel role : assigned) {
            if (!manageClients.equals(role)) serviceAccount.deleteRoleMapping(role);
        }
        if (!serviceAccount.hasRole(manageClients)) serviceAccount.grantRole(manageClients);
        Set<String> names = new HashSet<>();
        serviceAccount.getRoleMappingsStream().forEach(role -> names.add(role.getName()));
        if (!names.equals(Set.of(MANAGE_CLIENTS))
                || serviceAccount.getRoleMappingsStream().anyMatch(role -> !role.isClientRole())) {
            throw new IllegalStateException("Reconciler client must have only manage-clients on controlplane");
        }
    }

    static List<Map<String, String>> loadPublicJwks(Map<String, String> env) {
        String raw = env.getOrDefault("SPANOPTICON_RECONCILER_PUBLIC_JWKS", "").trim();
        if (raw.isEmpty()) {
            String path = env.getOrDefault("SPANOPTICON_RECONCILER_PUBLIC_JWKS_FILE", "").trim();
            if (path.isEmpty()) throw new IllegalStateException("Missing SPANOPTICON_RECONCILER_PUBLIC_JWKS or file");
            try {
                raw = Files.readString(Path.of(path), StandardCharsets.UTF_8).trim();
            } catch (IOException e) {
                throw new IllegalStateException("SPANOPTICON_RECONCILER_PUBLIC_JWKS_FILE is not readable", e);
            }
        }
        try {
            JsonNode node = JsonSerialization.readValue(raw, JsonNode.class);
            List<JsonNode> keys;
            if (node.has("keys")) keys = toList(node.get("keys"));
            else if (node.isArray()) keys = toList(node);
            else keys = List.of(node);
            if (keys.isEmpty() || keys.size() > 2) throw new IllegalStateException("Reconciler admin requires one or two keys");
            List<Map<String, String>> normalized = new ArrayList<>();
            Set<String> kids = new HashSet<>();
            for (JsonNode key : keys) normalized.add(normalizeJwk(key, kids));
            return normalized;
        } catch (IOException e) {
            throw new IllegalStateException("SPANOPTICON_RECONCILER_PUBLIC_JWKS must be JSON", e);
        }
    }

    private static List<JsonNode> toList(JsonNode node) {
        if (!node.isArray()) throw new IllegalStateException("JWKS keys must be an array");
        List<JsonNode> items = new ArrayList<>();
        node.forEach(items::add);
        return items;
    }

    private static Map<String, String> normalizeJwk(JsonNode key, Set<String> kids) {
        String kid = text(key, "kid");
        if (!kids.add(kid)) throw new IllegalStateException("Reconciler keys require distinct kid values");
        if (!"EC".equals(text(key, "kty")) || !"P-384".equals(text(key, "crv")))
            throw new IllegalStateException("Reconciler keys must be EC P-384");
        if (!"ES384".equals(text(key, "alg")) || !"sig".equals(text(key, "use")))
            throw new IllegalStateException("Reconciler JWK alg and use must be ES384 and sig");
        Map<String, String> jwk = new LinkedHashMap<>();
        for (String field : List.of("kty", "crv", "kid", "alg", "use", "x", "y")) jwk.put(field, text(key, field));
        return jwk;
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        if (value == null || !value.isTextual() || value.asText().isBlank())
            throw new IllegalStateException("Reconciler JWK missing " + field);
        return value.asText();
    }
}