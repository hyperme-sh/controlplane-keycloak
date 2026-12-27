package sh.hyperme.startup;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.io.IOException;
import java.net.URI;
import java.time.Instant;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordForm;
import org.keycloak.common.Profile;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.light.LightweightUserAdapter;
import org.keycloak.services.Urls;
import org.keycloak.theme.Theme;

final class SiweForm extends UsernamePasswordForm {
    static final String SUBJECT = "s3rch.siwe.subject";
    private static final String NONCE = "s3rch.siwe.nonce";

    SiweForm(KeycloakSession session) { super(session); }

    private static String origin(AuthenticationFlowContext context) {
        var auth = context.getAuthenticationSession();
        if (!Profile.isFeatureEnabled(Profile.Feature.TRANSIENT_USERS)
                || !"controlplane".equals(context.getRealm().getName())
                || !"authenticate".equals(context.getFlowPath()) || context.getUser() != null
                || !"s3rch-web".equals(auth.getClient().getClientId())
                || !"openid-connect".equals(auth.getProtocol())
                || !"S256".equals(auth.getClientNote("code_challenge_method"))
                || auth.getClientNote("code_challenge") == null
                || !auth.getClient().getRedirectUris().contains(auth.getRedirectUri())) return null;
        URI base = context.getUriInfo().getBaseUri();
        String origin = base.resolve("/").toString();
        if (!(origin + "realms/controlplane").equals(System.getenv("S3RCH_OAUTH_ISSUER"))
                || !"https".equals(base.getScheme()) || !base.getHost().equals(base.getRawAuthority())) return null;
        return "https://" + base.getHost();
    }

    @Override
    protected Response challenge(AuthenticationFlowContext context, MultivaluedMap<String, String> data) {
        if (origin(context) == null) return super.challenge(context, data);
        try {
            var theme = context.getSession().theme().getTheme(Theme.Type.LOGIN);
            var form = context.form();
            form.addScript(Urls.themeRoot(context.getUriInfo().getBaseUri()).getPath()
                    + "/login/" + theme.getName() + "/js/s3rch-siwe.js");
            return form.setFormData(data).createLoginUsernamePassword();
        } catch (IOException unavailable) {
            return super.challenge(context, data);
        }
    }

    static boolean sameOrigin(String issuer, String origin, String site) {
        // The default Keycloak no-referrer policy can serialize a form's Origin as null.
        return issuer != null && (issuer.equals(origin)
                || ("null".equals(origin) && "same-origin".equals(site)));
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        var data = context.getHttpRequest().getDecodedFormParameters();
        if (!data.containsKey("siwe")) {
            super.action(context);
            return;
        }
        String origin = origin(context);
        var headers = context.getHttpRequest().getHttpHeaders();
        if (!sameOrigin(origin, headers.getHeaderString("Origin"), headers.getHeaderString("Sec-Fetch-Site"))) {
            context.failure(AuthenticationFlowError.INVALID_CLIENT_SESSION);
            return;
        }
        var auth = context.getAuthenticationSession();
        var store = context.getSession().singleUseObjects();
        String tab = auth.getParentSession().getId() + ":" + auth.getTabId();
        String nonce = auth.getAuthNote(NONCE);
        auth.removeAuthNote(NONCE);
        if ("begin".equals(data.getFirst("siwe"))) {
            SiweChallenge challenge;
            try {
                challenge = SiweChallenge.issue(store, origin, data.getFirst("address"), tab, Instant.now());
            } catch (IllegalArgumentException invalid) {
                context.failure(AuthenticationFlowError.INVALID_CREDENTIALS);
                return;
            }
            auth.setAuthNote(NONCE, challenge.nonce());
            context.challenge(context.form().setAttribute("messageText", challenge.message())
                    .setAttribute("walletAddress", challenge.address()).createForm("s3rch-siwe.ftl"));
            return;
        }
        var challenge = SiweChallenge.consume(store, nonce, origin, tab, Instant.now());
        if (challenge == null || !"finish".equals(data.getFirst("siwe"))
                || !SiweProof.verify(challenge.message(), challenge.address(), data.getFirst("signature"))) {
            context.failure(AuthenticationFlowError.INVALID_CREDENTIALS);
            return;
        }
        String subject = challenge.subject();
        var user = new LightweightUserAdapter(context.getSession(), context.getRealm(), auth.getParentSession().getId());
        user.setUsername(subject);
        user.setEnabled(true);
        user.setCreatedTimestamp(System.currentTimeMillis());
        context.setUser(user);
        auth.setUserSessionNote(SUBJECT, subject);
        context.success("siwe");
    }
}
