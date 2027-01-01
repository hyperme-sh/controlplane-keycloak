package sh.hyperme.startup;

import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class PortalStartupTest {
    @Test void packagedPlanContainsOnlyPortalAndNoRegistrationCredentials() {
        var plan = PortalStartup.load();
        assertEquals("controlplane", plan.realm().getRealm());
        assertEquals(1, plan.realm().getClients().size());
        assertEquals("controlplane-frontend", plan.realm().getClients().getFirst().getClientId());
        assertEquals(PortalTerms.ATTRIBUTE, plan.profile().getName());
        var aliases = Set.of("microsoft-hyperme", "google", "github");
        assertEquals(aliases, Arrays.stream(plan.brokers()).map(b -> b.getAlias()).collect(Collectors.toSet()));
        assertEquals(aliases, Arrays.stream(plan.mappers()).map(m -> m.getIdentityProviderAlias()).collect(Collectors.toSet()));
        for (var rep : plan.brokers()) {
            assertFalse(rep.getConfig().containsKey("clientSecret"));
            assertFalse(rep.getConfig().containsKey("clientId"));
            assertThrows(IllegalStateException.class, () -> PortalStartup.bind(rep, Map.of()));
        }
    }

    @Test void productionBrowserIsSeparateFromPortalImport() {
        var browser = PortalStartup.load().browser();
        assertEquals("s3rch-web", browser.getClientId());
        assertFalse(browser.isEnabled());
        assertTrue(browser.isPublicClient());
        assertEquals("S256", browser.getAttributes().get("pkce.code.challenge.method"));
        assertEquals(Set.of("https://s3r.ch", "https://www.s3r.ch"), Set.copyOf(browser.getWebOrigins()));
        assertEquals(26, Set.copyOf(browser.getRedirectUris()).size());
        for (String uri : browser.getRedirectUris()) {
            assertTrue(uri.startsWith("https://s3r.ch/") || uri.startsWith("https://www.s3r.ch/"));
            assertFalse(uri.contains("*"));
        }
        assertEquals(Set.of("s3rch-sea-enrollment", "s3rch-sea-claims"),
                browser.getProtocolMappers().stream().map(m -> m.getName()).collect(Collectors.toSet()));
    }

    @Test void microsoftUsesDedicatedRegistrationAndConfiguredWorkIssuer() {
        var rep = Arrays.stream(PortalStartup.load().brokers())
                .filter(b -> b.getAlias().equals("microsoft-hyperme")).findFirst().orElseThrow();
        String directory = "00000000-0000-4000-8000-000000000001";
        PortalStartup.bind(rep, Map.of("KC_IDP_MICROSOFT_HYPERME_CLIENT_ID", "dedicated",
                "KC_IDP_MICROSOFT_HYPERME_CLIENT_SECRET", "fixture",
                "PORTAL_MICROSOFT_TENANT", "common", "PORTAL_MICROSOFT_WORK_DIRECTORIES", directory));
        assertEquals("dedicated", rep.getConfig().get("clientId"));
        assertTrue(rep.getConfig().get("issuer").contains("/" + directory + "/v2.0"));
    }
}
