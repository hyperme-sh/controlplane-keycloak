package sh.hyperme.startup;

import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.requiredactions.TermsAndConditions;
import org.keycloak.services.messages.Messages;

/** Evaluate after local or broker authentication, including returning SSO users. */
public final class PortalTerms extends TermsAndConditions {
    @Override public void postInit(org.keycloak.models.KeycloakSessionFactory factory) {
        super.postInit(factory);
        PortalStartup.register(factory);
        ReconcilerAdminStartup.register(factory);
    }

    static final String ACTION = "hypermesh-portal-terms-v1";
    static final String ATTRIBUTE = "hypermesh_portal_terms_v1";

    @Override public String getId() { return ACTION; }
    @Override public String getDisplayText() { return "Hypermesh Portal terms and 18+"; }

    private static boolean portal(RequiredActionContext context) {
        return "controlplane".equals(context.getRealm().getName())
            && "controlplane-frontend".equals(context.getAuthenticationSession().getClient().getClientId());
    }

    static boolean accepted(String value) {
        if (value == null || !value.matches("[1-9][0-9]{0,18}")) return false;
        try {
            return Long.parseLong(value) > 0;
        } catch (NumberFormatException overflow) {
            return false;
        }
    }

    @Override public void evaluateTriggers(RequiredActionContext context) {
        if (!portal(context)) return;
        var user = context.getUser();
        if (user.getServiceAccountClientLink() != null || "service".equals(user.getFirstAttribute("account_type"))) return;
        if (!accepted(user.getFirstAttribute(ATTRIBUTE))) {
            context.getAuthenticationSession().addRequiredAction(ACTION);
        }
    }

    @Override public void requiredActionChallenge(RequiredActionContext context) {
        if (!portal(context)) {
            context.ignore();
            return;
        }
        context.challenge(context.form().createForm("hypermesh-terms.ftl"));
    }

    @Override public void processAction(RequiredActionContext context) {
        var form = context.getHttpRequest().getDecodedFormParameters();
        if (!portal(context) || form.containsKey("cancel") || !"yes".equals(form.getFirst("accept"))) {
            context.failure(Messages.TERMS_AND_CONDITIONS_DECLINED);
            return;
        }
        context.getUser().setSingleAttribute(ATTRIBUTE, Long.toString(java.time.Instant.now().getEpochSecond()));
        context.success();
    }
}
