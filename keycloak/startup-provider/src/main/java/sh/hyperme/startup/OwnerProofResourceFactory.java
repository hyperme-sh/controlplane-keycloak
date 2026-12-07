package sh.hyperme.startup;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.Objects;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;
import org.keycloak.util.JsonSerialization;

public final class OwnerProofResourceFactory implements RealmResourceProviderFactory {
    @Override public String getId() { return OwnerProofMapper.ID; }
    @Override public void init(Config.Scope config) {}
    @Override public void postInit(KeycloakSessionFactory factory) {}
    @Override public void close() {}
    @Override public RealmResourceProvider create(KeycloakSession session) {
        return new RealmResourceProvider() {
            @Override public Object getResource() { return new Resource(session); }
            @Override public void close() {}
        };
    }

    @jakarta.ws.rs.ext.Provider
    public static final class Resource {
        private final KeycloakSession session;
        Resource(KeycloakSession session) { this.session = session; }

        @GET
        @Produces(MediaType.APPLICATION_JSON)
        public Response get() throws java.io.IOException {
            var realm = session.getContext().getRealm();
            String issuer = org.keycloak.services.Urls.realmIssuer(session.getContext().getUri().getBaseUri(), realm.getName());
            if (!OwnerProofMapper.ISSUER.equals(issuer)) return response(404, null);
            var auth = AuthenticationManager.authenticateIdentityCookie(session, realm, true);
            if (auth == null || !auth.user().isEnabled()) return response(401, null);
            var login = auth.session();
            String note = login.getNote(OwnerProofMapper.NOTE);
            String expires = login.getNote(OwnerProofMapper.NOTE + ".expires");
            if (!OwnerProofMapper.SITE.equals(login.getNote("identity_provider")) || note == null || note.isEmpty()
                    || !fresh(expires, java.time.Instant.now().getEpochSecond()))
                return response(403, null);
            var proof = JsonSerialization.readValue(note, OwnerProofMapper.Proof.class);
            var provider = session.identityProviders().getByAlias(OwnerProofMapper.SITE);
            if (!OwnerProofMapper.trustedProvider(provider, proof.tenant_id(), proof.audience())) return response(403, null);
            var mappers = session.identityProviders().getMappersByAliasStream(OwnerProofMapper.SITE)
                    .filter(m -> OwnerProofMapper.ID.equals(m.getIdentityProviderMapper())).toList();
            if (mappers.size() != 1) return response(403, null);
            var declaration = mappers.get(0).getConfig();
            var link = session.users().getFederatedIdentity(realm, auth.user(), OwnerProofMapper.SITE);
            if (link == null || !Objects.equals(link.getUserId(), proof.subject())
                    || !proof.tenant_id().equals(declaration.get("directory"))
                    || !proof.object_id().equals(declaration.get("account"))
                    || !proof.audience().equals(declaration.get("audience"))) return response(403, null);
            return response(200, proof);
        }

        static boolean fresh(String value, long now) {
            if (value == null) return false;
            try {
                long expires = Long.parseLong(value);
                return expires > now && expires <= now + OwnerProofMapper.MAX_AGE;
            } catch (NumberFormatException invalid) {
                return false;
            }
        }

        private static Response response(int status, Object body) {
            return Response.status(status).header("Cache-Control", "no-store, private")
                    .header("X-Content-Type-Options", "nosniff").header("Referrer-Policy", "no-referrer")
                    .type(MediaType.APPLICATION_JSON).entity(body).build();
        }
    }
}
