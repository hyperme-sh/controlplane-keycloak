package sh.hyperme.startup;

import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.keycloak.models.SingleUseObjectProvider;

import static org.junit.jupiter.api.Assertions.*;

class SiweChallengeTest {
    private static final String SITE = "https://auth.test.hyperme.sh";
    private static final String WALLET = "0x52908400098527886e0f7030069857d2e4169ee7";
    private static final Instant NOW = Instant.ofEpochSecond(12345678);
    private final Map<Object, Object> items = new HashMap<>();
    private final SingleUseObjectProvider store = (SingleUseObjectProvider) Proxy.newProxyInstance(
            getClass().getClassLoader(), new Class<?>[]{SingleUseObjectProvider.class}, (proxy, method, args) ->
            switch (method.getName()) {
                case "put" -> {
                    assertEquals(120L, args[1]);
                    yield items.put(args[0], args[2]);
                }
                case "remove" -> items.remove(args[0]);
                default -> throw new AssertionError(method);
            });

    private SiweChallenge issue() {
        return SiweChallenge.issue(store, SITE, WALLET, "tab", NOW);
    }

    @Test void refusesReplayAndExpiredChallengesEvenIfCacheRetainsThem() {
        var issued = issue();
        assertEquals(issued, SiweChallenge.consume(store, issued.nonce(), SITE, "tab", NOW.plusSeconds(119)));
        assertNull(SiweChallenge.consume(store, issued.nonce(), SITE, "tab", NOW));
        assertNull(SiweChallenge.consume(store, issue().nonce(), SITE, "tab", NOW.plusSeconds(120)));
    }

    @Test void malformedCachedTimeCannotAuthenticate() {
        var challenge = issue();
        items.replaceAll((key, value) -> Map.of("origin", SITE, "tab", "tab", "issued", "invalid"));
        assertNull(SiweChallenge.consume(store, challenge.nonce(), SITE, "tab", NOW));
    }

    @Test void formPostsRequireSameOriginEvenWithNoReferrer() {
        assertTrue(SiweForm.sameOrigin(SITE, SITE, null));
        assertTrue(SiweForm.sameOrigin(SITE, "null", "same-origin"));
        assertFalse(SiweForm.sameOrigin(SITE, "null", "cross-site"));
        assertFalse(SiweForm.sameOrigin(SITE, "null", null));
        assertFalse(SiweForm.sameOrigin(SITE, "https://other.invalid", "same-site"));
        assertFalse(SiweForm.sameOrigin(null, "null", "same-origin"));
    }

    @Test void refusesOtherOriginsAndTabs() {
        assertNull(SiweChallenge.consume(store, issue().nonce(), "https://other.invalid", "tab", NOW));
        assertNull(SiweChallenge.consume(store, issue().nonce(), SITE, "other", NOW));
    }

    @Test void subjectRequiresTheWalletSessionNoteAndMatchingTransientUser() {
        String wallet = issue().subject();
        assertEquals(wallet, SeaClaimsMapper.checkedSubject(true, wallet, wallet));
        assertNull(SeaClaimsMapper.checkedSubject(false, wallet, null));
        assertThrows(IllegalStateException.class, () -> SeaClaimsMapper.checkedSubject(true, "other", wallet));
        assertThrows(IllegalStateException.class, () -> SeaClaimsMapper.checkedSubject(false, wallet, wallet));
    }

    @Test void onlyTheWalletDeterminesItsOwnIssuerSubject() {
        var first = issue();
        var second = issue();
        assertNotEquals(first.nonce(), second.nonce());
        assertEquals(first.subject(), second.subject());
        assertTrue(first.subject().matches("siwe-[0-9a-f]{64}"));
        assertNotEquals(first.subject(), SiweChallenge.issue(store, SITE, "0x" + "1".repeat(40), "tab", NOW).subject());
    }
}
