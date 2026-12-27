package sh.hyperme.startup;

import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordFormFactory;
import org.keycloak.models.KeycloakSession;

/** Extend the standard form only where the issuer has opted in. */
public final class SiweFormFactory extends UsernamePasswordFormFactory {
    @Override public int order() { return 1; }

    @Override public Authenticator create(KeycloakSession session) {
        return "true".equals(System.getenv("S3RCH_SIWE_ENABLED"))
                ? new SiweForm(session) : super.create(session);
    }
}
