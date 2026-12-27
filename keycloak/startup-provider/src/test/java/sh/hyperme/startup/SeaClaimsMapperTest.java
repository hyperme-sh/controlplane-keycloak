package sh.hyperme.startup;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.Flow;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.keycloak.util.JsonSerialization;

import static org.junit.jupiter.api.Assertions.*;

class SeaClaimsMapperTest {
    private static final String ISSUER = "https://auth.example/realms/controlplane";
    private static final String ORIGIN = "https://acl.example";
    private static final String TENANT = "00000000-0000-4000-8000-000000000001";
    private static final String SOURCE = "00000000-0000-4000-8000-000000000002";
    private static final String OWNER = "a".repeat(64) + "." + "b".repeat(64);
    private static final String CURRENT = "c".repeat(64) + "." + "d".repeat(64);
    private static final SeaLookup.Query QUERY = new SeaLookup.Query(TENANT, SOURCE, ISSUER, "member", 100);

    private static Map<String, Object> answer() {
        return new HashMap<>(Map.of("version", 1, "tenant", TENANT, "source", SOURCE, "evaluatedAt", 100,
                "credential", QUERY.credential(), "principal", OWNER, "currentKey", CURRENT));
    }

    @Test void issuesOnlyResolvedKeysAndClearsStaleClaims() throws IOException {
        var response = JsonSerialization.writeValueAsBytes(answer());
        var result = QUERY.decode(response, 100);
        var claims = new HashMap<String, Object>();
        SeaClaimsMapper.apply(claims, result);
        assertEquals(Map.of("principal", OWNER, "currentKey", CURRENT), claims);
        SeaClaimsMapper.apply(claims, Optional.empty());
        assertTrue(claims.isEmpty());
        assertTrue(QUERY.decode(response, 101).isEmpty());
    }

    @Test void refusesForeignOrMalformedMappings() throws IOException {
        for (var field : answer().keySet()) {
            var response = answer();
            response.put(field, "other");
            assertTrue(QUERY.decode(JsonSerialization.writeValueAsBytes(response), 100).isEmpty(), field);
        }
        var extra = answer();
        extra.put("history", Map.of());
        assertTrue(QUERY.decode(JsonSerialization.writeValueAsBytes(extra), 100).isEmpty());
        assertTrue(QUERY.decode(new byte[4097], 100).isEmpty());
        assertThrows(IOException.class, () -> QUERY.decode("null {}".getBytes(java.nio.charset.StandardCharsets.UTF_8), 100));
    }

    @Test void bindsTheServerSelectedTenantAndIssuer() throws IOException {
        assertEquals(Map.of("kind", "oidc", "iss", ISSUER, "tenant", TENANT, "sub", "member"), QUERY.credential());
        var request = QUERY.request(ORIGIN, "fixture");
        assertEquals(ORIGIN + "/api/v1/acl/sociacl/credential-source/read", request.uri().toString());
        assertEquals(TENANT, request.headers().firstValue("X-Tenant-ID").orElseThrow());
        assertTrue(SeaLookup.read(ISSUER, "member", Map.of()).isEmpty());
        for (var invalid : new String[]{"http://acl.example", ORIGIN + "/path", ORIGIN + "?next=1",
                "https://user@acl.example", ORIGIN + "#x"}) {
            assertThrows(IllegalArgumentException.class, () -> QUERY.request(invalid, "fixture"));
        }
    }

    @Test void saturatedIssuerSkipsLookupAndAlwaysReleasesSlots() throws Exception {
        var entered = new CountDownLatch(2);
        var finish = new CountDownLatch(1);
        var pair = Optional.of(new SeaLookup.Keys(OWNER, CURRENT));
        try (var workers = Executors.newFixedThreadPool(3)) {
            try {
                for (int i = 0; i < 2; i++) {
                    workers.submit(() -> SeaLookup.limited(() -> {
                        entered.countDown();
                        try {
                            finish.await();
                        } catch (InterruptedException interrupted) {
                            Thread.currentThread().interrupt();
                        }
                        return pair;
                    }));
                }
                assertTrue(entered.await(5, TimeUnit.SECONDS));
                var skipped = workers.submit(() -> SeaLookup.limited(() -> fail("lookup started while saturated")));
                assertTrue(skipped.get(5, TimeUnit.SECONDS).isEmpty());
            } finally {
                finish.countDown();
            }
        }
        assertThrows(IllegalStateException.class, () -> SeaLookup.limited(() -> {
            throw new IllegalStateException("provider unavailable");
        }));
        assertEquals(pair, SeaLookup.limited(() -> SeaLookup.limited(() -> pair)));
    }

    private record Response(int statusCode, HttpHeaders headers, HttpClient.Version version)
            implements HttpResponse.ResponseInfo {}

    private static final class Stream implements Flow.Subscription {
        boolean cancelled;
        @Override public void request(long count) { assertTrue(count > 0); }
        @Override public void cancel() { cancelled = true; }
    }

    @Test void acceptsStreamedJsonOnlyWithinTheByteLimit() throws Exception {
        for (var version : HttpClient.Version.values()) {
            var fields = new HashMap<String, List<String>>();
            fields.put("Content-Type", List.of("application/json"));
            if (version == HttpClient.Version.HTTP_1_1) fields.put("Transfer-Encoding", List.of("chunked"));
            var response = new Response(200, HttpHeaders.of(fields, (k, v) -> true), version);
            var body = SeaLookup.bounded(response);
            var stream = new Stream();
            body.onSubscribe(stream);
            byte[] json = JsonSerialization.writeValueAsBytes(answer());
            body.onNext(List.of(ByteBuffer.wrap(json, 0, 10)));
            body.onNext(List.of(ByteBuffer.wrap(json, 10, json.length - 10)));
            body.onComplete();
            assertTrue(QUERY.decode(body.getBody().toCompletableFuture().join(), 100).isPresent());
            assertFalse(stream.cancelled);

            var oversized = SeaLookup.bounded(response);
            oversized.onSubscribe(stream);
            oversized.onNext(List.of(ByteBuffer.allocate(4096)));
            assertFalse(stream.cancelled);
            oversized.onNext(List.of(ByteBuffer.allocate(1)));
            assertTrue(stream.cancelled);
            assertEquals(0, oversized.getBody().toCompletableFuture().join().length);
        }
    }

    @Test void attestationIsRestrictedToTheTestIssuer() {
        var access = new org.keycloak.representations.AccessToken();
        access.setScope("openid");
        access.issuer("https://auth.hyperme.sh/realms/controlplane");
        for (String grant : List.of("oracles:attest", "s3rch:test-fixtures")) {
            SeaClaimsMapper.grantBrowserScopes(access, grant);
            assertEquals("openid", access.getScope());
            assertFalse(access.hasAudience("s3rch-web"));
        }

        access.issuer("https://auth.test.hyperme.sh/realms/controlplane");
        SeaClaimsMapper.grantBrowserScopes(access, "oracles:attest");
        assertEquals("openid oracles:attest", access.getScope());
        assertTrue(access.hasAudience("s3rch-web"));
    }

    @Test void fixtureScopesRequireTheExactTestIssuer() {
        var access = new org.keycloak.representations.AccessToken();
        access.setScope("openid");
        String scopes = "room-webhooks:subscribe social:account social:post payments:sandbox:intent";
        SeaClaimsMapper.grantBrowserScopes(access, "s3rch:test-fixtures");
        assertEquals("openid", access.getScope());
        access.issuer("https://auth.hyperme.sh/realms/controlplane");
        SeaClaimsMapper.grantBrowserScopes(access, scopes);
        assertEquals("openid", access.getScope());
        access.issuer("https://auth.test.hyperme.sh/realms/controlplane");
        SeaClaimsMapper.grantBrowserScopes(access, "social:post room-webhooks:receive");
        assertEquals("openid", access.getScope());
        SeaClaimsMapper.grantBrowserScopes(access, scopes);
        assertEquals("openid " + scopes, access.getScope());
        SeaClaimsMapper.grantBrowserScopes(access, "s3rch:test-fixtures");
        assertTrue(List.of(access.getScope().split(" ")).contains("oracles:attest"));
        assertTrue(access.getScope().contains("social:revoke"));
        assertFalse(access.getScope().contains("room-webhooks:receive"));
        assertFalse(access.getScope().contains("s3rch:test-fixtures"));
    }

    @Test void browserScopesAreExplicitAndCannotIncludeServicePermissions() {
        var access = new org.keycloak.representations.AccessToken();
        access.setScope("openid");
        access.addAudience("account");
        for (String invalid : List.of("", "turn:allocate acl:identity:credential-source",
                "storage:replays:consume", "storage:vault:read", "acl:statements:test-signup", "*")) {
            SeaClaimsMapper.grantBrowserScopes(access, invalid);
            assertEquals("openid", access.getScope());
            assertFalse(access.hasAudience("s3rch-web"));
        }
        SeaClaimsMapper.grantBrowserScopes(access, "turn:allocate acl:media:read turn:allocate");
        assertEquals("openid turn:allocate acl:media:read", access.getScope());
        assertTrue(access.hasAudience("s3rch-web"));
        assertTrue(access.hasAudience("account"));
    }
}
