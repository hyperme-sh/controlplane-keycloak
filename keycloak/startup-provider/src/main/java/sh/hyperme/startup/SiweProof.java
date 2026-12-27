package sh.hyperme.startup;

import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.SignatureException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.regex.Pattern;
import org.web3j.crypto.ECDSASignature;
import org.web3j.crypto.Keys;
import org.web3j.crypto.Sign;

/** The issuer constructs the exact ERC-4361 text signed with personal_sign. */
final class SiweProof {
    private static final Pattern ADDRESS = Pattern.compile("0x[0-9a-fA-F]{40}");
    private static final Pattern NONCE = Pattern.compile("[a-zA-Z0-9]{8,128}");
    private static final Pattern SIGNATURE = Pattern.compile("0x[0-9a-fA-F]{128}(?:00|01|1[bBcC])");
    private static final Duration VALIDITY = Duration.ofSeconds(120);

    private SiweProof() {}

    static String checksum(String address) {
        if (address == null || !ADDRESS.matcher(address).matches()) {
            throw new IllegalArgumentException("Invalid wallet address");
        }
        String canonical = Keys.toChecksumAddress(address);
        if (!canonical.equals(address) && !address.toLowerCase(Locale.ROOT).equals(address)) {
            throw new IllegalArgumentException("Invalid wallet checksum");
        }
        return canonical;
    }

    static boolean fresh(Instant issued, Instant now) {
        return !now.isBefore(issued) && Duration.between(issued, now).compareTo(VALIDITY) < 0;
    }

    /** Origin comes from the configured issuer. The authentication session owns the nonce. */
    static String message(String origin, String address, String nonce, Instant issued) {
        URI uri = URI.create(origin);
        if (uri.getHost() == null || !origin.equals("https://" + uri.getHost())
                || nonce == null || !NONCE.matcher(nonce).matches()) {
            throw new IllegalArgumentException("Invalid wallet challenge");
        }
        Instant start = issued.truncatedTo(ChronoUnit.SECONDS);
        return uri.getHost() + " wants you to sign in with your Ethereum account:\n"
                + checksum(address) + "\n\nSign in to s3r.ch.\n\nURI: " + origin + "/realms/controlplane"
                + "\nVersion: 1\nChain ID: 1\nNonce: " + nonce
                + "\nIssued At: " + start + "\nExpiration Time: " + start.plus(VALIDITY);
    }

    static boolean verify(String message, String address, String signature) {
        if (message == null || signature == null || !SIGNATURE.matcher(signature).matches()) return false;
        try {
            String expected = checksum(address);
            var data = Sign.signatureDataFromHex(signature);
            var r = new BigInteger(1, data.getR());
            var s = new BigInteger(1, data.getS());
            if (r.signum() == 0 || r.compareTo(Sign.CURVE_PARAMS.getN()) >= 0 || s.signum() == 0
                    || !new ECDSASignature(r, s).isCanonical()) return false;
            var signer = Sign.signedPrefixedMessageToKey(message.getBytes(StandardCharsets.UTF_8), data);
            return expected.equals(Keys.toChecksumAddress(Keys.getAddress(signer)));
        } catch (SignatureException | IllegalArgumentException | ArithmeticException | IllegalStateException invalid) {
            return false;
        }
    }
}
