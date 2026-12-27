package sh.hyperme.startup;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import org.keycloak.models.SingleUseObjectProvider;

/** Only an opaque nonce lives in the authentication tab. The issuer owns every signed field. */
record SiweChallenge(String origin, String address, String nonce, Instant issued) {
    private static final String PREFIX = "s3rch-siwe:";

    static SiweChallenge issue(SingleUseObjectProvider store, String origin, String address,
                               String tab, Instant now) {
        String nonce = UUID.randomUUID().toString().replace("-", "");
        String canonical = SiweProof.checksum(address);
        store.put(PREFIX + nonce, 120, Map.of("origin", origin, "address", canonical,
                "tab", tab, "issued", Long.toString(now.getEpochSecond())));
        return new SiweChallenge(origin, canonical, nonce, Instant.ofEpochSecond(now.getEpochSecond()));
    }

    static SiweChallenge consume(SingleUseObjectProvider store, String nonce, String origin,
                                 String tab, Instant now) {
        if (nonce == null) return null;
        // Atomic across nodes, including concurrent submissions from duplicate tabs.
        var entry = store.remove(PREFIX + nonce);
        if (entry == null || !origin.equals(entry.get("origin")) || !tab.equals(entry.get("tab"))) return null;
        Instant issued;
        try {
            issued = Instant.ofEpochSecond(Long.parseLong(entry.get("issued")));
        } catch (NumberFormatException | java.time.DateTimeException invalid) {
            return null;
        }
        return SiweProof.fresh(issued, now) ? new SiweChallenge(origin, entry.get("address"), nonce, issued) : null;
    }

    String message() {
        return SiweProof.message(origin, address, nonce, issued);
    }

    String subject() {
        try {
            byte[] input = ("s3rch-web/siwe/1/" + address).getBytes(StandardCharsets.UTF_8);
            return "siwe-" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(input));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
