package sh.hyperme.startup;

import java.lang.reflect.Proxy;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ProtocolMapperModel;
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

    @Test void repeatedCleanupRetainsSeaButRemovesGroupsAndGrantOverrides() {
        var plan = PortalStartup.load();
        var attrs = new java.util.HashMap<>(Map.of("oauth2.device.authorization.grant.enabled", "true",
                "access.token.lifespan", "9999", "startup.otp.label.s3r.ch", "s3r.ch"));
        var mappers = new java.util.ArrayList<ProtocolMapperModel>();
        for (String name : java.util.List.of("groups", "s3rch-sea-claims")) {
            var mapper = new ProtocolMapperModel();
            mapper.setId(name);
            mapper.setName(name);
            mapper.setProtocol("openid-connect");
            mappers.add(mapper);
        }
        var client = (ClientModel) Proxy.newProxyInstance(ClientModel.class.getClassLoader(),
                new Class<?>[]{ClientModel.class}, (instance, method, args) -> switch (method.getName()) {
                    case "getAttribute" -> attrs.get(args[0]);
                    case "removeAttribute" -> attrs.remove(args[0]);
                    case "getProtocolMappersStream" -> mappers.stream();
                    case "removeProtocolMapper" -> mappers.remove(args[0]);
                    default -> throw new AssertionError(method);
                });
        PortalStartup.cleanBrowser(client, plan);
        PortalStartup.cleanBrowser(client, plan);
        assertEquals(Map.of("startup.otp.label.s3r.ch", "s3r.ch"), attrs);
        assertEquals(1, mappers.size());
        assertEquals("s3rch-sea-claims", mappers.getFirst().getName());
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
