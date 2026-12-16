package io.mosip.certify.core.constants;

public class WarningConstants {

    private WarningConstants() {
    }

    public static final String BEARER_CREDENTIAL_CONFIGURED = "bearer_credential_configured";
    public static final String BEARER_CREDENTIAL_CONFIGURED_MESSAGE = "cryptographicBindingMethodsSupported and "
            + "proofTypesSupported are omitted or empty, so this configuration is a Bearer Credential: it will be "
            + "issued without a holder-binding proof from the wallet.";

    public static final String HOLDER_BINDING_REMOVED = "holder_binding_removed";
    public static final String HOLDER_BINDING_REMOVED_MESSAGE = "Holder binding was removed from this configuration: "
            + "cryptographicBindingMethodsSupported and proofTypesSupported are omitted or empty, so it is now a "
            + "Bearer Credential and will be issued without a holder-binding proof from the wallet.";
}
