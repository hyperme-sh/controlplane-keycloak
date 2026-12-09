package sh.hyperme.startup;

import com.webauthn4j.WebAuthnAuthenticationManager;
import com.webauthn4j.data.AuthenticationData;
import com.webauthn4j.data.AuthenticationParameters;
import com.webauthn4j.data.attestation.authenticator.COSEKey;
import com.webauthn4j.data.attestation.authenticator.Curve;
import com.webauthn4j.data.attestation.authenticator.EC2COSEKey;
import com.webauthn4j.data.attestation.authenticator.RSACOSEKey;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.verifier.exception.BadSignatureException;

final class WebAuthnSigningPolicy {
    private WebAuthnSigningPolicy() {}

    static void requireAllowed(COSEKey key) {
        if (key instanceof EC2COSEKey ec && Curve.SECP384R1.equals(ec.getCurve())
                && COSEAlgorithmIdentifier.ES384.equals(ec.getAlgorithm())) return;
        if (key instanceof RSACOSEKey && COSEAlgorithmIdentifier.RS256.equals(key.getAlgorithm())) return;
        throw new BadSignatureException("Unsupported WebAuthn credential signing algorithm");
    }

    static WebAuthnAuthenticationManager guard(WebAuthnAuthenticationManager keycloakManager) {
        return new WebAuthnAuthenticationManager() {
            @Override
            public AuthenticationData verify(AuthenticationData data, AuthenticationParameters parameters) {
                requireAllowed(parameters.getAuthenticator().getAttestedCredentialData().getCOSEKey());
                return keycloakManager.verify(data, parameters);
            }
        };
    }
}
