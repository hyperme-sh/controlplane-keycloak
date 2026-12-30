package sh.hyperme.startup;

import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.requiredactions.TermsAndConditions;
import org.keycloak.services.messages.Messages;

/** Evaluate after local or broker authentication, including returning SSO users. */
public final class PortalTerms extends TermsAndConditions {
    @Override public int order() { return 1; }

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
        if (!accepted(user.getFirstAttribute(USER_ATTRIBUTE))) {
            context.getAuthenticationSession().addRequiredAction(PROVIDER_ID);
        }
    }

    @Override public void requiredActionChallenge(RequiredActionContext context) {
        if (!portal(context)) {
            super.requiredActionChallenge(context);
            return;
        }
        context.challenge(context.form().createForm("hypermesh-terms.ftl"));
    }

    @Override public void processAction(RequiredActionContext context) {
        if (portal(context)) {
            var form = context.getHttpRequest().getDecodedFormParameters();
            if (form.containsKey("cancel") || !"yes".equals(form.getFirst("accept"))) {
                context.failure(Messages.TERMS_AND_CONDITIONS_DECLINED);
                return;
            }
        }
        super.processAction(context);
    }
}
