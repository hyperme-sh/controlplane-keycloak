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

    @Test void portalHintsSelectVisibleProvidersWithDistinctRegistrations() {
        var providers = Map.of("microsoft-hyperme", "oidc", "google", "google", "github", "github");
        var env = Map.of(
                "KC_IDP_MICROSOFT_HYPERME_CLIENT_ID", "microsoft-hyperme",
                "KC_IDP_MICROSOFT_HYPERME_CLIENT_SECRET", "fixture-ms",
                "KC_IDP_GOOGLE_CLIENT_ID", "google", "KC_IDP_GOOGLE_CLIENT_SECRET", "fixture-google",
                "KC_IDP_GITHUB_CLIENT_ID", "github", "KC_IDP_GITHUB_CLIENT_SECRET", "fixture-github",
                "PORTAL_MICROSOFT_TENANT", "common",
                "PORTAL_MICROSOFT_WORK_DIRECTORIES", "00000000-0000-4000-8000-000000000001");
        for (var broker : PortalStartup.load().brokers()) {
            PortalStartup.bind(broker, env);
            assertEquals(providers.get(broker.getAlias()), broker.getProviderId());
            assertTrue(broker.isEnabled());
            assertFalse(broker.isHideOnLogin());
            assertEquals(broker.getAlias(), broker.getConfig().get("clientId"));
        }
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
