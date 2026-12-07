package sh.hyperme.startup;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.keycloak.broker.oidc.OIDCIdentityProvider;
import org.keycloak.broker.provider.AbstractIdentityProviderMapper;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.IdentityProviderSyncMode;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.util.JsonSerialization;

/** Retain only the declared owner's ID-token fields in the completing broker login. */
public final class OwnerProofMapper extends AbstractIdentityProviderMapper {
    static final String ID = "hyperme-owner-proof";
    static final String NOTE = "hyperme.owner.proof";
    static final String SITE = "microsoft-hyperme";
    static final String PORTAL = "controlplane-frontend";
    static final String REALM = "controlplane";
    static final String ISSUER = "https://auth.hyperme.sh/realms/controlplane";
    static final long MAX_AGE = 600;

    static record Proof(int version, String issuer, String audience, String tenant_id,
                        String object_id, String subject, String email) {}

    @Override public String getId() { return ID; }
    @Override public String[] getCompatibleProviders() { return new String[]{"oidc"}; }
    @Override public String getDisplayCategory() { return "Session"; }
    @Override public String getDisplayType() { return "Production owner proof"; }
    @Override public String getHelpText() { return "Export verified fields from the declared owner's site sign-in."; }
    @Override public boolean supportsSyncMode(IdentityProviderSyncMode mode) { return true; }
    @Override public List<ProviderConfigProperty> getConfigProperties() {
        return List.of(property("directory"), property("account"), property("audience"));
    }

    private static ProviderConfigProperty property(String name) {
        return new ProviderConfigProperty(name, name, "Declared Entra " + name + " UUID",
                ProviderConfigProperty.STRING_TYPE, null);
    }

    static boolean trustedProvider(IdentityProviderModel provider, String directory, String audience) {
        if (provider == null || !SITE.equals(provider.getAlias()) || !provider.isEnabled()
                || !"oidc".equals(provider.getProviderId()) || !isUuid(directory) || !isUuid(audience)) return false;
        var config = provider.getConfig();
        String microsoft = "https://login.microsoftonline.com/";
        return audience.equals(config.get("clientId")) && "true".equals(config.get("validateSignature"))
                && "true".equals(config.get("useJwksUrl")) && !"true".equalsIgnoreCase(config.get("disableNonce"))
                && Arrays.asList(config.getOrDefault("issuer", "").split(",")).contains(microsoft + directory + "/v2.0")
                && List.of("common", "organizations", directory).stream().anyMatch(tenant ->
                        (microsoft + tenant + "/discovery/v2.0/keys").equals(config.get("jwksUrl"))
                        && (microsoft + tenant + "/oauth2/v2.0/token").equals(config.get("tokenUrl")));
    }

    private static boolean isUuid(String value) {
        if (value == null) return false;
        try {
            UUID uuid = UUID.fromString(value);
            return uuid.toString().equals(value) && !uuid.equals(new UUID(0, 0));
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }

    static Proof select(JsonWebToken token, String link, Map<String, String> expected, long now) {
        String directory = expected.get("directory"), account = expected.get("account"), audience = expected.get("audience");
        String issuer = "https://login.microsoftonline.com/" + directory + "/v2.0";
        if (!isUuid(directory) || !isUuid(account) || !isUuid(audience) || token == null
                || !issuer.equals(token.getIssuer()) || !Arrays.equals(token.getAudience(), new String[]{audience})
                || !directory.equals(token.getOtherClaims().get("tid")) || !account.equals(token.getOtherClaims().get("oid"))
                || !(token.getOtherClaims().get("nonce") instanceof String nonce) || nonce.isBlank()
                || token.getIat() == null || token.getIat() > now || token.getIat() < now - MAX_AGE
                || token.getExp() == null || token.getExp() <= now
                || link == null || !link.matches("[A-Za-z0-9_-]{16,256}") || !link.equals(token.getSubject())) return null;
        Object email = token.getOtherClaims().get("email");
        if (!(email instanceof String address) || address.isBlank()) email = token.getOtherClaims().get("preferred_username");
        if (!(email instanceof String address) || address.length() > 254 || !address.matches("[^\\s@]+@[^\\s@]+")) return null;
        return new Proof(1, issuer, audience, directory, account, link, address);
    }

    @Override
    public void preprocessFederatedIdentity(KeycloakSession session, RealmModel realm, IdentityProviderMapperModel mapper,
                                           BrokeredIdentityContext context) {
        var auth = context.getAuthenticationSession();
        if (!REALM.equals(realm.getName()) || auth == null || !PORTAL.equals(auth.getClient().getClientId())) return;
        var expected = mapper.getConfig();
        // A subsequent non-owner login must clear any earlier proof on a reused session.
        context.setSessionNote(NOTE, "");
        if (!trustedProvider(context.getIdpConfig(), expected.get("directory"), expected.get("audience"))
                || !(context.getContextData().get(OIDCIdentityProvider.VALIDATED_ID_TOKEN) instanceof JsonWebToken token)) return;
        Proof proof = select(token, context.getId(), expected, java.time.Instant.now().getEpochSecond());
        if (proof != null) {
            try {
                context.setSessionNote(NOTE, JsonSerialization.writeValueAsString(proof));
                context.setSessionNote(NOTE + ".expires", Long.toString(Math.min(token.getExp(), token.getIat() + MAX_AGE)));
                context.setSessionNote("tid", proof.tenant_id());
                context.setSessionNote("oid", proof.object_id());
            } catch (java.io.IOException failure) {
                throw new IllegalStateException("Could not record owner proof", failure);
            }
        }
    }
}
