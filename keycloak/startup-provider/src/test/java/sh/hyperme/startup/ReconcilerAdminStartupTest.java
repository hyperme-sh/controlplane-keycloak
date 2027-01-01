package sh.hyperme.startup;

import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;
import java.util.HashMap;
import java.util.function.BiFunction;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ClientScopeModel;
import org.keycloak.models.RoleModel;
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

    @Test void assertClientScopeSafeRejectsRoleEmittingMappers() {
        var mapper = new ProtocolMapperModel();
        mapper.setProtocolMapper("oidc-hardcoded-role-mapper");
        var scope = fixture(ClientScopeModel.class, (method, args) -> switch (method) {
            case "getScopeMappingsStream" -> Stream.<RoleModel>empty();
            case "getProtocolMappersStream" -> Stream.of(mapper);
            default -> throw new AssertionError(method);
        });
        assertThrows(IllegalStateException.class, () -> ReconcilerAdminStartup.assertClientScopeSafe(scope));
    }

    @Test void auditLinkedDefaultScopesAcceptsServiceAccountScope() {
        var scope = fixture(ClientScopeModel.class, (method, args) -> switch (method) {
            case "getScopeMappingsStream" -> Stream.<RoleModel>empty();
            case "getProtocolMappersStream" -> Stream.<ProtocolMapperModel>empty();
            default -> throw new AssertionError(method);
        });
        var defaults = new HashMap<String, ClientScopeModel>();
        defaults.put("basic", scope);
        defaults.put("kc-admin-api", scope);
        defaults.put("service_account", scope);
        var client = fixture(ClientModel.class, (method, args) -> switch (method) {
            case "getClientScopes" -> Boolean.TRUE.equals(args[0]) ? defaults : Map.of();
            default -> throw new AssertionError(method);
        });
        ReconcilerAdminStartup.auditLinkedDefaultScopes(client);
    }

    @Test void assertClientMapperShapeRejectsRoleEmittingMappersWithoutServiceAccount() {
        var mapper = new ProtocolMapperModel();
        mapper.setProtocolMapper("oidc-hardcoded-role-mapper");
        var client = fixture(ClientModel.class, (method, args) -> switch (method) {
            case "getProtocolMappersStream" -> Stream.of(mapper);
            case "getClientScopes" -> Boolean.TRUE.equals(args[0]) ? Map.of() : Map.of();
            default -> throw new AssertionError(method);
        });
        assertThrows(IllegalStateException.class, () -> ReconcilerAdminStartup.assertClientMapperShape(client));
    }

    private static <T> T fixture(Class<T> type, BiFunction<String, Object[], Object> calls) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
                (instance, method, args) -> calls.apply(method.getName(), args)));
    }
}