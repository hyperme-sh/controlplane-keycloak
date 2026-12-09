package sh.hyperme.startup;

import com.webauthn4j.WebAuthnAuthenticationManager;
import org.keycloak.credential.WebAuthnCredentialProvider;
import org.keycloak.credential.WebAuthnCredentialProviderFactory;
import org.keycloak.credential.CredentialInput;
import org.keycloak.credential.CredentialProvider;
import org.keycloak.credential.WebAuthnCredentialModelInput;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.credential.WebAuthnCredentialModel;

public final class ControlplaneWebAuthnCredentialProviderFactory extends WebAuthnCredentialProviderFactory {
    @Override
    public int order() { return 1; }

    @Override
    public CredentialProvider create(KeycloakSession session) {
        return new WebAuthnCredentialProvider(session, getMetadataService(), createOrGetObjectConverter()) {
            @Override
            public WebAuthnCredentialModel getCredentialModelFromCredentialInput(CredentialInput input, String label) {
                if ("controlplane".equals(session.getContext().getRealm().getName())
                        && input instanceof WebAuthnCredentialModelInput webAuthn) {
                    WebAuthnSigningPolicy.requireAllowed(webAuthn.getAttestedCredentialData().getCOSEKey());
                }
                return super.getCredentialModelFromCredentialInput(input, label);
            }

            @Override
            protected WebAuthnAuthenticationManager getWebAuthnAuthenticationManager() {
                var manager = super.getWebAuthnAuthenticationManager();
                return "controlplane".equals(session.getContext().getRealm().getName())
                        ? WebAuthnSigningPolicy.guard(manager) : manager;
            }
        };
    }
}
