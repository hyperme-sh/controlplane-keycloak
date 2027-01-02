package sh.hyperme.startup;

import java.io.IOException;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import org.keycloak.models.*;
import org.keycloak.models.dblock.DBLockManager;
import org.keycloak.models.dblock.DBLockProvider;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.models.utils.RepresentationToModel;
import org.keycloak.representations.idm.*;
import org.keycloak.representations.userprofile.config.UPAttribute;
import org.keycloak.services.managers.RealmManager;
import org.keycloak.userprofile.UserProfileProvider;
import org.keycloak.util.JsonSerialization;

/** Reconcile only the Portal-owned part of controlplane, after native migrations. */
final class PortalStartup {
    record Plan(RealmRepresentation realm, UPAttribute profile, IdentityProviderRepresentation[] brokers,
                IdentityProviderMapperRepresentation[] mappers, ClientRepresentation browser,
                String[] clearedAttributes) {}

    static Plan load() {
        try (var input = PortalStartup.class.getResourceAsStream("/portal-startup.json")) {
            return JsonSerialization.readValue(input, Plan.class);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot load Portal declarations", e);
        }
    }

    static void register(KeycloakSessionFactory factory) {
        if (!"true".equals(System.getenv("HYPERMESH_PORTAL_RECONCILE"))) return;
        factory.register(event -> {
            if (!(event instanceof PostMigrationEvent)) return;
            // Concurrent ACA replicas must see the committed realm before deciding to create it.
            try (var owner = factory.create()) {
                var lock = new DBLockManager(owner).getDBLock();
                lock.waitForLock(DBLockProvider.Namespace.KEYCLOAK_BOOT);
                try {
                    KeycloakModelUtils.runJobInTransaction(factory, session -> apply(session, load(), System.getenv()));
                } finally {
                    lock.releaseLock();
                }
            }
        });
    }

    static void apply(KeycloakSession session, Plan plan, Map<String, String> env) {
        var realm = session.realms().getRealmByName(plan.realm().getRealm());
        if (realm == null) realm = new RealmManager(session).importRealm(plan.realm());
        session.getContext().setRealm(realm);
        var spec = plan.realm().getClients().getFirst();
        var client = realm.getClientByClientId(spec.getClientId());
        if (client == null) client = RepresentationToModel.createClient(session, realm, spec);
        for (String uri : spec.getRedirectUris()) {
            if (!client.getRedirectUris().contains(uri)) client.addRedirectUri(uri);
        }
        String key = "post.logout.redirect.uris";
        String logout = spec.getAttributes().get(key);
        String current = client.getAttribute(key);
        if (current == null || current.isBlank()) client.setAttribute(key, logout);
        else if (!java.util.Arrays.asList(current.split("##")).contains(logout))
            client.setAttribute(key, current + "##" + logout);
        terms(session, realm, plan.profile());
        for (var rep : spec.getProtocolMappers()) {
            var old = client.getProtocolMapperByName(rep.getProtocol(), rep.getName());
            var model = RepresentationToModel.toModel(rep);
            if (old == null) client.addProtocolMapper(model);
            else if (!old.getConfig().entrySet().containsAll(model.getConfig().entrySet())
                    || !old.getProtocolMapper().equals(model.getProtocolMapper())) {
                if (!PortalTerms.ATTRIBUTE.equals(model.getConfig().get("user.attribute")))
                    throw new IllegalStateException("Conflicting Portal token mapper " + rep.getName());
                model.setId(old.getId());
                client.updateProtocolMapper(model);
            }
        }
        var store = session.identityProviders();
        for (var rep : plan.brokers()) {
            var old = store.getByAlias(rep.getAlias());
            bind(rep, env);
            if (old == null) store.create(RepresentationToModel.toModel(realm, rep, session));
            else {
                if (!old.getProviderId().equals(rep.getProviderId())
                        || !rep.getConfig().get("clientId").equals(old.getConfig().get("clientId")))
                    throw new IllegalStateException("Different registration for " + rep.getAlias());
                var config = new HashMap<>(old.getConfig());
                config.put("clientSecret", rep.getConfig().get("clientSecret"));
                if ("microsoft-hyperme".equals(rep.getAlias())) config.putAll(rep.getConfig());
                if (!old.isEnabled() || Boolean.TRUE.equals(old.isHideOnLogin()) || !config.equals(old.getConfig())) {
                    old.setConfig(config);
                    old.setEnabled(true);
                    old.setHideOnLogin(false);
                    store.update(old);
                }
            }
        }
        for (var rep : plan.mappers()) {
            var old = store.getMapperByName(rep.getIdentityProviderAlias(), rep.getName());
            if (old == null) store.createMapper(RepresentationToModel.toModel(rep));
            else if (!old.getIdentityProviderMapper().equals(rep.getIdentityProviderMapper())
                    || !old.getConfig().entrySet().containsAll(rep.getConfig().entrySet()))
                throw new IllegalStateException("Conflicting Portal broker mapper " + rep.getName());
        }
        if (!client.isEnabled()) client.setEnabled(true);
        if ("true".equals(env.get("HYPERMESH_S3RCH_RECONCILE")))
            reconcileBrowser(session, realm, plan);
    }

    static void reconcileBrowser(KeycloakSession session, RealmModel realm, Plan plan) {
        var spec = plan.browser();
        var client = realm.getClientByClientId(spec.getClientId());
        if (client == null) client = RepresentationToModel.createClient(session, realm, spec);
        if (!client.isPublicClient() || !spec.getProtocol().equals(client.getProtocol())
                || client.isServiceAccountsEnabled())
            throw new IllegalStateException("Conflicting s3rch-web registration");
        client.setRedirectUris(new java.util.HashSet<>(spec.getRedirectUris()));
        client.setWebOrigins(new java.util.HashSet<>(spec.getWebOrigins()));
        client.setFullScopeAllowed(false);
        client.setStandardFlowEnabled(true);
        client.setImplicitFlowEnabled(false);
        client.setDirectAccessGrantsEnabled(false);
        cleanBrowser(client, plan);
        spec.getAttributes().forEach(client::setAttribute);
        for (boolean required : new boolean[]{true, false}) {
            for (var scope : java.util.List.copyOf(client.getClientScopes(required).values())) {
                if (!required || !spec.getDefaultClientScopes().contains(scope.getName()))
                    client.removeClientScope(scope);
            }
        }
        for (String name : spec.getDefaultClientScopes()) {
            if (client.getClientScopes(true).containsKey(name)) continue;
            var scope = realm.getClientScopesStream().filter(item -> name.equals(item.getName()))
                    .findFirst().orElseThrow(() -> new IllegalStateException("Missing scope " + name));
            client.addClientScope(scope, true);
        }
        for (var rep : spec.getProtocolMappers()) {
            var old = client.getProtocolMapperByName(rep.getProtocol(), rep.getName());
            var model = RepresentationToModel.toModel(rep);
            if (old == null) client.addProtocolMapper(model);
            else if (!model.getProtocolMapper().equals(old.getProtocolMapper())
                    || !model.getConfig().equals(old.getConfig())) {
                model.setId(old.getId());
                client.updateProtocolMapper(model);
            }
        }
        client.setEnabled(true);
    }

    static void cleanBrowser(ClientModel client, Plan plan) {
        for (var name : plan.clearedAttributes()) {
            if (client.getAttribute(name) != null) client.removeAttribute(name);
        }
        for (var mapper : client.getProtocolMappersStream().toList()) {
            if (plan.browser().getProtocolMappers().stream().noneMatch(rep ->
                    rep.getProtocol().equals(mapper.getProtocol()) && rep.getName().equals(mapper.getName())))
                client.removeProtocolMapper(mapper);
        }
    }

    static void bind(IdentityProviderRepresentation rep, Map<String, String> env) {
        String prefix = "KC_IDP_" + rep.getAlias().toUpperCase(Locale.ROOT).replace('-', '_');
        var config = rep.getConfig();
        config.put("clientId", required(env, prefix + "_CLIENT_ID").strip());
        config.put("clientSecret", required(env, prefix + "_CLIENT_SECRET"));
        if ("microsoft-hyperme".equals(rep.getAlias())) {
            String tenant = required(env, "PORTAL_MICROSOFT_TENANT");
            String prefixUrl = "https://login.microsoftonline.com/";
            config.replaceAll((key, value) -> value.replace(prefixUrl + "common/", prefixUrl + tenant + "/"));
            for (String directory : required(env, "PORTAL_MICROSOFT_WORK_DIRECTORIES").split(",")) {
                config.merge("issuer", "https://login.microsoftonline.com/" + java.util.UUID.fromString(directory)
                        + "/v2.0", (a, b) -> a + "," + b);
            }
        }
    }

    private static String required(Map<String, String> env, String name) {
        var value = env.get(name);
        if (value == null || value.isBlank()) throw new IllegalStateException("Missing " + name);
        return value;
    }

    private static void terms(KeycloakSession session, RealmModel realm, UPAttribute profile) {
        var provider = session.getProvider(UserProfileProvider.class);
        var config = provider.getConfiguration();
        if (!profile.equals(config.getAttribute(profile.getName()))) {
            config.addOrReplaceAttribute(profile);
            provider.setConfiguration(config);
        }
        var action = realm.getRequiredActionProviderByAlias(PortalTerms.ACTION);
        if (action == null) {
            action = new RequiredActionProviderModel();
            action.setAlias(PortalTerms.ACTION);
            action.setProviderId(PortalTerms.ACTION);
            action.setName("Hypermesh Portal terms and 18+");
            action.setEnabled(true);
            realm.addRequiredActionProvider(action);
        } else if (!action.isEnabled() || action.isDefaultAction()) {
            action.setEnabled(true);
            action.setDefaultAction(false);
            realm.updateRequiredActionProvider(action);
        }
    }
}
