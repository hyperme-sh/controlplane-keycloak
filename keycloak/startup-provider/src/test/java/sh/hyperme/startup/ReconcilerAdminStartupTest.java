package sh.hyperme.startup;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ReconcilerAdminStartupTest {
    private static Map<String, String> jwk(String kid) {
        return Map.of("kty", "EC", "crv", "P-384", "kid", kid,
                "alg", "ES384", "use", "sig", "x", "abc", "y", "def");
    }

    @Test void specUsesClientJwtWithInlineJwks() {
        var rep = ReconcilerAdminStartup.spec("spanopticon-reconciler", List.of(jwk("a")));
        assertEquals("client-jwt", rep.getClientAuthenticatorType());
        assertEquals("true", rep.getAttributes().get("use.jwks.string"));
        assertEquals("false", rep.getAttributes().get("use.jwks.url"));
        assertEquals("ES384", rep.getAttributes().get("token.endpoint.auth.signing.alg"));
        assertTrue(rep.getAttributes().get("jwks.string").contains("\"kid\":\"a\""));
    }

    @Test void loadPublicJwksParsesInlineObject() {
        var env = Map.of("SPANOPTICON_RECONCILER_PUBLIC_JWKS",
                "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-384\",\"kid\":\"k1\",\"alg\":\"ES384\",\"use\":\"sig\",\"x\":\"1\",\"y\":\"2\"}]}");
        assertEquals("k1", ReconcilerAdminStartup.loadPublicJwks(env).getFirst().get("kid"));
    }

    @Test void loadPublicJwksRejectsDuplicateKids() {
        var env = Map.of("SPANOPTICON_RECONCILER_PUBLIC_JWKS",
                "{\"keys\":[" + "{\"kty\":\"EC\",\"crv\":\"P-384\",\"kid\":\"x\",\"alg\":\"ES384\",\"use\":\"sig\",\"x\":\"1\",\"y\":\"2\"},"
                        + "{\"kty\":\"EC\",\"crv\":\"P-384\",\"kid\":\"x\",\"alg\":\"ES384\",\"use\":\"sig\",\"x\":\"3\",\"y\":\"4\"}]}");
        assertThrows(IllegalStateException.class, () -> ReconcilerAdminStartup.loadPublicJwks(env));
    }
}