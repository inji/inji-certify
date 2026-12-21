package io.mosip.certify.utils;

import io.mosip.kernel.core.exception.BaseUncheckedException;
import io.mosip.kernel.keymanagerservice.constant.KeymanagerErrorConstant;

/**
 * What a keymanager error code means to Certify. Every keymanager code that Certify handles on its own is read here,
 * so a new code, or a code whose meaning changes, is handled the same way everywhere. Each caller decides what the
 * meaning leads to: a startup hint, an API error code or an HTTP status.
 */
public enum KeymanagerError {

    /** KER-KMS-012: no key was ever generated for the application id and reference id. */
    NO_KEY_GENERATED(KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE),

    /**
     * KER-KMS-003: keys exist, but there is not exactly one current key. Normally there is none: the key was revoked
     * without a replacement, expired, or reached its pre-expire period. More than one means the key_alias table is
     * inconsistent.
     */
    NO_SINGLE_CURRENT_KEY(KeymanagerErrorConstant.NO_UNIQUE_ALIAS),

    /** KER-KMS-002: the key_policy_def table has no row for the application id. */
    NO_KEY_POLICY(KeymanagerErrorConstant.APPLICATIONID_NOT_VALID),

    /**
     * KER-KMS-010: the call does not accept this application id and reference id. From the IACA calls: the pair is
     * not the IACA root or a Document Signer key.
     */
    UNSUPPORTED_KEY(KeymanagerErrorConstant.REFERENCE_ID_NOT_SUPPORTED),

    /**
     * KER-KMS-005: the request is invalid, for example an unknown revocation reason, or the
     * mosip.kernel.keymanager.iaca.* configuration is.
     */
    INVALID_REQUEST(KeymanagerErrorConstant.INVALID_REQUEST),

    /** Any other code, or none. */
    OTHER(null);

    private final String errorCode;

    KeymanagerError(KeymanagerErrorConstant constant) {
        this.errorCode = constant == null ? null : constant.getErrorCode();
    }

    public static KeymanagerError of(String errorCode) {
        if (errorCode != null) {
            for (KeymanagerError error : values()) {
                if (errorCode.equals(error.errorCode)) {
                    return error;
                }
            }
        }
        return OTHER;
    }

    public static KeymanagerError of(BaseUncheckedException e) {
        return of(e == null ? null : e.getErrorCode());
    }

    /** There is no current key to use: none was ever generated, or none is current now. */
    public boolean isNoCurrentKey() {
        return this == NO_KEY_GENERATED || this == NO_SINGLE_CURRENT_KEY;
    }
}
