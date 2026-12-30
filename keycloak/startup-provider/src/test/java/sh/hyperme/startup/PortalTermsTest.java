package sh.hyperme.startup;

import jakarta.ws.rs.core.MultivaluedHashMap;
import java.lang.reflect.Proxy;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.BiFunction;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

import static org.junit.jupiter.api.Assertions.*;

final class PortalTermsTest {
    private final PortalTerms action = new PortalTerms();
    private final Set<String> pending = new HashSet<>();
    private final MultivaluedHashMap<String, String> form = new MultivaluedHashMap<>();
    private String timestamp;
    private String result;

    private static <T> T fixture(Class<T> type, BiFunction<String, Object[], Object> calls) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
            (instance, method, args) -> calls.apply(method.getName(), args)));
    }

    private RequiredActionContext login(String client) {
        var user = fixture(UserModel.class, (method, args) -> {
            if ("getFirstAttribute".equals(method)) {
                if (PortalTerms.USER_ATTRIBUTE.equals(args[0])) return "1700000000";
                if (PortalTerms.ATTRIBUTE.equals(args[0])) return timestamp;
            }
            if ("setSingleAttribute".equals(method)) {
                assertEquals(PortalTerms.ATTRIBUTE, args[0]);
                timestamp = (String) args[1];
            }
            return null;
        });
        var session = fixture(AuthenticationSessionModel.class, (method, args) -> switch (method) {
            case "getClient" -> fixture(ClientModel.class, (name, values) -> client);
            case "addRequiredAction" -> pending.add((String) args[0]);
            default -> throw new AssertionError(method);
        });
        return fixture(RequiredActionContext.class, (method, args) -> switch (method) {
            case "getRealm" -> fixture(RealmModel.class, (name, values) -> "controlplane");
            case "getAuthenticationSession" -> session;
            case "getUser" -> user;
            case "getHttpRequest" -> fixture(HttpRequest.class, (name, values) -> form);
            case "success", "failure" -> result = method;
            default -> throw new AssertionError(method);
        });
    }

    @Test void refusalDoesNotFollowTheUserToAnotherSite() {
        var portal = login("controlplane-frontend");
        action.evaluateTriggers(portal);
        assertEquals(Set.of("hypermesh-portal-terms-v1"), pending);
        form.add("cancel", "yes");
        action.processAction(portal);
        assertEquals("failure", result);
        assertNull(timestamp);
        pending.clear();
        action.evaluateTriggers(login("s3rch-web"));
        assertTrue(pending.isEmpty());
        action.evaluateTriggers(login("controlplane-frontend"));
        assertTrue(pending.contains(PortalTerms.ACTION));
    }

    @Test void onlyExplicitAcceptanceStoresThePortalTimestamp() {
        var portal = login("controlplane-frontend");
        action.processAction(portal);
        assertEquals("failure", result);
        assertNull(timestamp);
        form.add("accept", "yes");
        action.processAction(portal);
        assertEquals("success", result);
        assertNotNull(timestamp);
        assertTrue(timestamp.matches("[1-9][0-9]{0,18}"));
        action.evaluateTriggers(login("controlplane-frontend"));
        assertTrue(pending.isEmpty());
    }

    @Test void invalidTimestampsRequireConfirmation() {
        for (String value : List.of("", "0", "-1", "invalid", "9999999999999999999")) {
            timestamp = value;
            pending.clear();
            action.evaluateTriggers(login("controlplane-frontend"));
            assertTrue(pending.contains(PortalTerms.ACTION));
        }
    }
}
