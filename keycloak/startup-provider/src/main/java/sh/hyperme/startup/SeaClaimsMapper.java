package sh.hyperme.startup;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.keycloak.representations.AccessToken;
import java.util.Map;
import java.util.Optional;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.protocol.oidc.mappers.OIDCIDTokenMapper;
import org.keycloak.protocol.oidc.mappers.UserInfoTokenMapper;
import org.keycloak.models.light.LightweightUserAdapter;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;

/** One lookup per token request. Nothing is persisted in a user or login session. */
public final class SeaClaimsMapper extends AbstractOIDCProtocolMapper
        implements OIDCAccessTokenMapper, OIDCIDTokenMapper, UserInfoTokenMapper {
    private static final String ID = "hyperme-s3rch-sea-claims";
    private static final String CLIENT = "s3rch-web";

    private static final Set<String> TEST_SCOPES = Set.of(
            "oracles:attest",
            "room-webhooks:subscribe", "room-webhooks:list", "room-webhooks:remove", "room-webhooks:inbox",
            "social:consent", "social:post", "social:revoke", "social:account",
            "payments:sandbox:intent", "payments:sandbox:receipt");

    private static final Set<String> BROWSER_SCOPES = Set.of(
            "acl:contacts:read", "acl:contacts:write", "acl:statements:read", "acl:statements:write",
            "acl:delegations:read", "acl:delegations:write", "acl:media:read", "acl:media:write",
            "acl:vault:read", "acl:vault:write", "storage:objects:read", "storage:objects:write",
            "storage:records:read", "storage:records:write", "storage:media:read", "storage:media:write",
            "storage:media:payload:read", "storage:media:payload:write", "storage:media:observe",
            "storage:media:retire", "storage:allocations:issue", "turn:allocate");

    @Override public String getId() { return ID; }
    @Override public String getDisplayCategory() { return TOKEN_MAPPER_CATEGORY; }
    @Override public String getDisplayType() { return "s3r.ch SEA claims"; }
    @Override public String getHelpText() { return "Resolve current signing identity through ACL."; }
    @Override public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }

    record Result(String issuer, String subject, Optional<SeaLookup.Keys> keys) {}

    static String checkedSubject(boolean transientUser, String username, String note) {
        if (note == null) return null;
        if (!transientUser || !note.equals(username) || !note.matches("siwe-[0-9a-f]{64}")) {
            throw new IllegalStateException("Inconsistent wallet session");
        }
        return note;
    }

    private static String walletSubject(UserSessionModel login) {
        var user = login.getUser();
        return checkedSubject(LightweightUserAdapter.isLightweightUser(user), user.getUsername(),
                login.getNote(SiweForm.SUBJECT));
    }

    @Override
    public AccessToken transformUserInfoToken(AccessToken info, ProtocolMapperModel model, KeycloakSession session,
                                              UserSessionModel login, ClientSessionContext context) {
        // UserInfo always needs the OIDC subject. SEA keys and scopes remain token-only.
        if (login != null && CLIENT.equals(context.getClientSession().getClient().getClientId())
                && "controlplane".equals(session.getContext().getRealm().getName())) {
            String wallet = walletSubject(login);
            if (wallet != null) info.subject(wallet);
        }
        return info;
    }

    @Override
    protected void setClaim(IDToken token, ProtocolMapperModel model, UserSessionModel login,
                            KeycloakSession session, ClientSessionContext context) {
        if (!CLIENT.equals(context.getClientSession().getClient().getClientId())
                || !CLIENT.equals(token.getIssuedFor())
                || !"controlplane".equals(session.getContext().getRealm().getName())) return;
        String subject = login.getUser().getId();
        String issuer = token.getIssuer();
        if (subject == null || subject.isBlank() || issuer == null
                || (token.getSubject() != null && !subject.equals(token.getSubject()))) return;
        String wallet = walletSubject(login);
        if (wallet != null) {
            token.subject(wallet);
            subject = wallet;
        }
        // KeycloakSession is request-scoped. Both tokens must use the same decision,
        // including a refused lookup. A refresh creates a fresh request.
        Result decision = session.getAttribute(ID, Result.class);
        if (decision == null) {
            decision = new Result(issuer, subject, SeaLookup.read(issuer, subject, System.getenv()));
            session.setAttribute(ID, decision);
        }
        if (issuer.equals(decision.issuer()) && subject.equals(decision.subject())) {
            apply(token.getOtherClaims(), decision.keys());
            if (decision.keys().isPresent() && token instanceof AccessToken access) {
                grantBrowserScopes(access, System.getenv("S3RCH_BROWSER_SCOPES"));
            }
        }
    }

    static void grantBrowserScopes(AccessToken access, String configured) {
        if (configured == null || configured.isBlank()) return;
        var enabled = List.of(configured.strip().split("\\s+"));
        boolean testIssuer = "https://auth.test.hyperme.sh/realms/controlplane".equals(access.getIssuer());
        if (testIssuer && enabled.equals(List.of("s3rch:test-fixtures"))) {
            enabled = TEST_SCOPES.stream().sorted().toList();
        }
        for (String scope : enabled) {
            if (!BROWSER_SCOPES.contains(scope) && !(testIssuer && TEST_SCOPES.contains(scope))) return;
        }
        var scopes = new LinkedHashSet<String>();
        if (access.getScope() != null && !access.getScope().isBlank()) {
            scopes.addAll(List.of(access.getScope().strip().split("\\s+")));
        }
        scopes.addAll(enabled);
        access.setScope(String.join(" ", scopes));
        access.addAudience(CLIENT);
    }

    static void apply(Map<String, Object> claims, Optional<SeaLookup.Keys> keys) {
        claims.remove("principal");
        claims.remove("currentKey");
        keys.ifPresent(pair -> {
            claims.put("principal", pair.principal());
            claims.put("currentKey", pair.currentKey());
        });
    }
}
