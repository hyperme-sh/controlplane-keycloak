package sh.hyperme.startup;

import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import com.webauthn4j.data.attestation.authenticator.RSACOSEKey;
import java.security.spec.ECGenParameterSpec;
import com.webauthn4j.data.attestation.authenticator.EC2COSEKey;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.verifier.exception.BadSignatureException;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class WebAuthnSigningPolicyTest {
    private ECPublicKey publicKey(String curve) throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        return (ECPublicKey) generator.generateKeyPair().getPublic();
    }

    @Test void checksBothCurveAndAlgorithm() throws Exception {
        var rsa = (RSAPublicKey) KeyPairGenerator.getInstance("RSA").generateKeyPair().getPublic();
        assertThrows(BadSignatureException.class, () -> WebAuthnSigningPolicy.requireAllowed(RSACOSEKey.create(rsa, COSEAlgorithmIdentifier.RS256)));
        var p256 = publicKey("secp256r1");
        var p384 = publicKey("secp384r1");
        assertDoesNotThrow(() -> WebAuthnSigningPolicy.requireAllowed(EC2COSEKey.create(p384, COSEAlgorithmIdentifier.ES384)));
        assertThrows(BadSignatureException.class, () -> WebAuthnSigningPolicy.requireAllowed(EC2COSEKey.create(p256, COSEAlgorithmIdentifier.ES256)));
        assertThrows(BadSignatureException.class, () -> WebAuthnSigningPolicy.requireAllowed(EC2COSEKey.create(p256, COSEAlgorithmIdentifier.ES384)));
    }
}
