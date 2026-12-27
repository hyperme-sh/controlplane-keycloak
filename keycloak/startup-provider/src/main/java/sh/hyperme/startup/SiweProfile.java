package sh.hyperme.startup;

import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.requiredactions.VerifyUserProfile;
import org.keycloak.models.light.LightweightUserAdapter;

/** A transient wallet has no editable local account or contact profile. */
public final class SiweProfile extends VerifyUserProfile {
    @Override public int order() { return 1; }

    @Override public void evaluateTriggers(RequiredActionContext context) {
        var auth = context.getAuthenticationSession();
        var user = context.getUser();
        if (LightweightUserAdapter.isLightweightUser(user)
                && "s3rch-web".equals(auth.getClient().getClientId())
                && user.getUsername() != null
                && user.getUsername().equals(auth.getUserSessionNotes().get(SiweForm.SUBJECT))) return;
        super.evaluateTriggers(context);
    }
}
