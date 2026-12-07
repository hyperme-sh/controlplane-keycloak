package sh.hyperme.startup;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.representations.JsonWebToken;
import static org.junit.jupiter.api.Assertions.*;

class OwnerProofMapperTest {
    private static final String DIRECTORY = "00000000-0000-4000-8000-000000000001";
    private static final String ACCOUNT = "00000000-0000-4000-8000-000000000002";
    private static final String CLIENT = "00000000-0000-4000-8000-000000000003";
    private static final String SUBJECT = "fixture-pairwise-subject";
    private static final String ISSUER = "https://login.microsoftonline.com/" + DIRECTORY + "/v2.0";
    private static final Map<String, String> EXPECTED = Map.of("directory", DIRECTORY, "account", ACCOUNT, "audience", CLIENT);

    private JsonWebToken token() {
        var t = new JsonWebToken().issuer(ISSUER).audience(CLIENT).subject(SUBJECT).iat(1000L).exp(4600L);
        t.setOtherClaims("tid", DIRECTORY);
        t.setOtherClaims("oid", ACCOUNT);
        t.setOtherClaims("nonce", "fixture-nonce");
        t.setOtherClaims("preferred_username", "owner@example.invalid");
        return t;
    }

    @Test void exportsOnlyOwnerFields() throws Exception {
        var proof = OwnerProofMapper.select(token(), SUBJECT, EXPECTED, 1010);
        assertEquals(new OwnerProofMapper.Proof(1, ISSUER, CLIENT, DIRECTORY, ACCOUNT, SUBJECT, "owner@example.invalid"), proof);
        var json = org.keycloak.util.JsonSerialization.writeValueAsString(proof);
        assertFalse(json.contains("nonce"));
        assertEquals(proof, org.keycloak.util.JsonSerialization.readValue(json, OwnerProofMapper.Proof.class));
    }

    @Test void refusesStaleOrMismatchedClaims() {
        assertNull(OwnerProofMapper.select(token(), SUBJECT, EXPECTED, 1700));
        assertNull(OwnerProofMapper.select(token(), ACCOUNT, EXPECTED, 1010));
        assertNull(OwnerProofMapper.select(token().issuer("https://other.invalid"), SUBJECT, EXPECTED, 1010));
        assertNull(OwnerProofMapper.select(token().audience(ACCOUNT), SUBJECT, EXPECTED, 1010));
        for (String claim : new String[]{"tid", "oid", "nonce", "preferred_username"}) {
            var t = token();
            t.setOtherClaims(claim, "");
            assertNull(OwnerProofMapper.select(t, SUBJECT, EXPECTED, 1010), claim);
        }
    }

    @Test void requiresTheEnabledSiteAppAndMicrosoftKeys() {
        var p = new IdentityProviderModel();
        p.setAlias(OwnerProofMapper.SITE);
        p.setEnabled(true);
        p.setProviderId("oidc");
        p.setConfig(new java.util.HashMap<>(Map.of("clientId", CLIENT, "issuer", ISSUER,
                "validateSignature", "true", "useJwksUrl", "true",
                "jwksUrl", "https://login.microsoftonline.com/common/discovery/v2.0/keys",
                "tokenUrl", "https://login.microsoftonline.com/common/oauth2/v2.0/token")));
        assertTrue(OwnerProofMapper.trustedProvider(p, DIRECTORY, CLIENT));
        assertFalse(OwnerProofMapper.trustedProvider(p, DIRECTORY, ACCOUNT));
        p.getConfig().put("validateSignature", "false");
        assertFalse(OwnerProofMapper.trustedProvider(p, DIRECTORY, CLIENT));
    }
}
