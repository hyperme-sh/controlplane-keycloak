ARG KEYCLOAK_BASE
FROM ${KEYCLOAK_BASE}

COPY --chown=1000:0 --chmod=0555 keycloak-aca /opt/keycloak/bin/keycloak-aca
COPY --chown=1000:0 --chmod=0444 startup-owner-provider.jar /opt/keycloak/providers/startup-owner-provider.jar
USER 1000
ENTRYPOINT ["/opt/keycloak/bin/keycloak-aca"]
COPY --chown=1000:0 themes /opt/keycloak/themes
