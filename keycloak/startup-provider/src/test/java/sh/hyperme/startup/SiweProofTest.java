package sh.hyperme.startup;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import org.web3j.crypto.Keys;
import org.web3j.crypto.Sign;

import static org.junit.jupiter.api.Assertions.*;

class SiweProofTest {
    private static final String ORIGIN = "https://auth.test.hyperme.sh";
    private static final String ADDRESS = "0x52908400098527886E0F7030069857D2E4169EE7";
    private static final String NONCE = "b91d06024cba40288705b6235ba0d1a5";
    private static final Instant ISSUED = Instant.parse("2026-12-27T12:59:00Z");

    @Test void usesCanonicalSiweFieldsAndWalletChecksum() {
        assertEquals("""
                auth.test.hyperme.sh wants you to sign in with your Ethereum account:
                0x52908400098527886E0F7030069857D2E4169EE7

                Sign in to s3r.ch.

                URI: https://auth.test.hyperme.sh/realms/controlplane
                Version: 1
                Chain ID: 1
                Nonce: b91d06024cba40288705b6235ba0d1a5
                Issued At: 2026-12-27T12:59:00Z
                Expiration Time: 2026-12-27T13:01:00Z""",
                SiweProof.message(ORIGIN, ADDRESS.toLowerCase(Locale.ROOT), NONCE, ISSUED));
    }

    @Test void bindsSignerAndExactServerChallenge() throws Exception {
        var pair = Keys.createEcKeyPair();
        String wallet = Keys.toChecksumAddress(Keys.getAddress(pair));
        String message = SiweProof.message(ORIGIN, wallet, NONCE, ISSUED);
        var signed = Sign.signPrefixedMessage(message.getBytes(StandardCharsets.UTF_8), pair);
        var hex = HexFormat.of();
        String rs = "0x" + hex.formatHex(signed.getR()) + hex.formatHex(signed.getS());
        String signature = rs + hex.formatHex(signed.getV());
        assertTrue(SiweProof.verify(message, wallet, signature));
        assertTrue(SiweProof.verify(message, wallet, rs + (signed.getV()[0] == 27 ? "00" : "01")));
        assertFalse(SiweProof.verify(message, ADDRESS, signature));
        assertFalse(SiweProof.verify(message.replace(NONCE, NONCE + "A"), wallet, signature));
        assertFalse(SiweProof.verify(message.replace("auth.test.", "auth."), wallet, signature));
        assertFalse(SiweProof.verify(message.replace("Chain ID: 1", "Chain ID: 2"), wallet, signature));
        assertFalse(SiweProof.verify(message, wallet, rs + "1d"));
    }

    @Test void expiresAtTheSignedBoundary() {
        assertFalse(SiweProof.fresh(ISSUED, ISSUED.minusNanos(1)));
        assertTrue(SiweProof.fresh(ISSUED, ISSUED));
        assertTrue(SiweProof.fresh(ISSUED, ISSUED.plusSeconds(120).minusNanos(1)));
        assertFalse(SiweProof.fresh(ISSUED, ISSUED.plusSeconds(120)));
    }

    @Test void refusesMalformedPublicInputs() {
        assertThrows(IllegalArgumentException.class, () -> SiweProof.checksum(ADDRESS.replace("E0", "e0")));
        assertThrows(IllegalArgumentException.class, () -> SiweProof.checksum(ADDRESS + "\n"));
        assertThrows(IllegalArgumentException.class, () -> SiweProof.message(ORIGIN, ADDRESS, NONCE + "\n", ISSUED));
        assertThrows(IllegalArgumentException.class, () -> SiweProof.message(ORIGIN + "/other", ADDRESS, NONCE, ISSUED));
        String message = SiweProof.message(ORIGIN, ADDRESS, NONCE, ISSUED);
        assertFalse(SiweProof.verify(message, ADDRESS, null));
        assertFalse(SiweProof.verify(message, ADDRESS, "0x" + "00".repeat(64) + "1b"));
        assertFalse(SiweProof.verify(message, ADDRESS, "0x" + "ff".repeat(64) + "1c"));
        assertFalse(SiweProof.verify(message, ADDRESS, "0x" + "zz".repeat(64) + "1b"));
    }
}
