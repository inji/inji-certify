package io.mosip.certify.api.util;

public enum Action {
    VC_ISSUANCE("vci-service"),

    PROOF_VALIDATION("proof-validation"),

    BEARER_CREDENTIAL_PROOF_SKIPPED("proof-validation"),

    NONCE_VALIDATION("nonce-validation"),

    IACA_KEY_REVOCATION("iaca-key-revocation");

    String module;

    Action(String module) {
        this.module = module;
    }

    public String getModule() {
        return this.module;
    }
}
