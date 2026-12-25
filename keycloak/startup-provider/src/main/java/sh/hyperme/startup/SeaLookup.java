package sh.hyperme.startup;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectReader;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Semaphore;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import org.keycloak.util.JsonSerialization;

/** The issuer only consumes the claims-only ACL binding. */
final class SeaLookup {
    // Match the two credential slots in ACL. Never queue token workers behind them.
    private static final Semaphore SLOTS = new Semaphore(2);
    private static final String PATH = "/api/v1/acl/sociacl/credential-source/read";
    private static final Pattern SEA = Pattern.compile("[A-Za-z0-9_-]{64}[.][A-Za-z0-9_-]{64}");
    private static final ObjectReader JSON = JsonSerialization.mapper.readerFor(JsonNode.class)
            .with(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
            .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private static final class Transport {
        static final HttpClient CLIENT = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(1)).followRedirects(HttpClient.Redirect.NEVER).build();
    }

    private SeaLookup() {}

    record Keys(String principal, String currentKey) {}
    record Query(String tenant, String source, String issuer, String subject, long at) {
        Map<String, String> credential() {
            return Map.of("kind", "oidc", "iss", issuer, "tenant", tenant, "sub", subject);
        }

        HttpRequest request(String origin, String apiKey) throws IOException {
            URI uri = URI.create(origin);
            if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getRawUserInfo() != null
                    || !uri.getRawPath().isEmpty() || uri.getRawQuery() != null || uri.getRawFragment() != null
                    || apiKey.isBlank()) throw new IllegalArgumentException("Invalid ACL configuration");
            byte[] body = JsonSerialization.writeValueAsBytes(Map.of("credential", credential(), "evaluatedAt", at));
            return HttpRequest.newBuilder(uri.resolve(PATH)).timeout(Duration.ofSeconds(2))
                    .header("X-Api-Key", apiKey).header("X-Tenant-ID", tenant)
                    .header("Content-Type", "application/json").header("Accept-Encoding", "identity")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        }

        Optional<Keys> decode(byte[] bytes, long now) throws IOException {
            if (bytes.length == 0 || bytes.length > 4096 || now != at) return Optional.empty();
            JsonNode body = JSON.readValue(bytes);
            if (body == null || !body.isObject() || body.size() != 7
                    || !body.path("version").isInt() || body.path("version").intValue() != 1
                    || !body.path("evaluatedAt").isIntegralNumber() || !body.path("evaluatedAt").canConvertToLong()
                    || body.path("evaluatedAt").longValue() != at
                    || !tenant.equals(body.path("tenant").textValue())
                    || !source.equals(body.path("source").textValue())
                    || !body.path("credential").equals(JsonSerialization.mapper.valueToTree(credential()))) {
                return Optional.empty();
            }
            String principal = body.path("principal").asText("");
            String current = body.path("currentKey").asText("");
            if (!SEA.matcher(principal).matches() || !SEA.matcher(current).matches()) return Optional.empty();
            return Optional.of(new Keys(principal, current));
        }
    }

    static Optional<Keys> read(String issuer, String subject, Map<String, String> env) {
        if (!issuer.equals(env.get("S3RCH_OAUTH_ISSUER")) || !issuer.startsWith("https://")
                || !issuer.endsWith("/realms/controlplane")) return Optional.empty();
        return limited(() -> lookup(issuer, subject, env));
    }

    static Optional<Keys> limited(Supplier<Optional<Keys>> lookup) {
        if (!SLOTS.tryAcquire()) return Optional.empty();
        try {
            return lookup.get();
        } finally {
            SLOTS.release();
        }
    }

    private static Optional<Keys> lookup(String issuer, String subject, Map<String, String> env) {
        try {
            Query query = new Query(uuid(env, "S3RCH_SPANOPTICON_TENANT_ID"), uuid(env, "S3RCH_ACL_SOURCE_ID"),
                    issuer, subject, Instant.now().getEpochSecond());
            HttpRequest request = query.request(env.getOrDefault("S3RCH_ACL_ORIGIN", ""),
                    env.getOrDefault("S3RCH_ACL_API_KEY", ""));
            var response = Transport.CLIENT.send(request, SeaLookup::bounded);
            return query.decode(response.body(), Instant.now().getEpochSecond());
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (IOException | IllegalArgumentException unavailable) {
            // No claim on missing configuration, conflicts or malformed responses.
        }
        return Optional.empty();
    }

    private static String uuid(Map<String, String> env, String key) {
        String value = env.getOrDefault(key, "");
        UUID id = UUID.fromString(value);
        if (!id.toString().equals(value) || id.equals(new UUID(0, 0))) throw new IllegalArgumentException(key);
        return value;
    }

    private static HttpResponse.BodySubscriber<byte[]> bounded(HttpResponse.ResponseInfo info) {
        var headers = info.headers();
        long length = headers.firstValueAsLong("Content-Length").orElse(-1);
        if (info.statusCode() != 200 || length < 1 || length > 4096
                || headers.firstValue("Transfer-Encoding").isPresent()
                || !headers.firstValue("Content-Type").orElse("").equalsIgnoreCase("application/json")
                || !headers.firstValue("Content-Encoding").orElse("identity").equalsIgnoreCase("identity")) {
            return HttpResponse.BodySubscribers.replacing(new byte[0]);
        }
        return HttpResponse.BodySubscribers.ofByteArray();
    }
}
