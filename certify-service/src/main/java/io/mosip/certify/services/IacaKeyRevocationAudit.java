package io.mosip.certify.services;

import io.mosip.certify.api.dto.AuditDTO;
import io.mosip.certify.api.spi.AuditPlugin;
import io.mosip.certify.api.util.Action;
import io.mosip.certify.api.util.ActionStatus;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.stereotype.Component;

/**
 * Audits the revocations of an IACA root or Document Signer key, successful and failed. The endpoint takes no access
 * token, so the audit names no caller.
 */
@Slf4j
@Component
public class IacaKeyRevocationAudit {

    // The longest valid value, a reason code, has 22 characters
    private static final int MAX_VALUE_LENGTH = 64;

    private final AuditPlugin auditWrapper;

    public IacaKeyRevocationAudit(AuditPlugin auditWrapper) {
        this.auditWrapper = auditWrapper;
    }

    /** The key to revoke and the reason, as requested, made safe to log and audit. */
    public static AuditDTO requestedKey(String applicationId, String referenceId, String reasonCode) {
        AuditDTO audit = new AuditDTO();
        audit.setApplicationId(sanitize(applicationId));
        audit.setReferenceId(sanitize(referenceId));
        audit.setReasonCode(sanitize(reasonCode));
        return audit;
    }

    /**
     * Strips the control characters and line separators, so a request value cannot start a new log or audit line, and
     * caps the length.
     */
    static String sanitize(String value) {
        return value == null ? null
                : StringUtils.truncate(value.replaceAll("[\\p{Cc}\\p{Zl}\\p{Zp}]", ""), MAX_VALUE_LENGTH);
    }

    /**
     * An audit plugin that fails must not turn a committed revocation into an error, nor replace the error of a failed
     * one.
     */
    public void audit(ActionStatus status, AuditDTO audit, Throwable t) {
        try {
            auditWrapper.logAudit(null, Action.IACA_KEY_REVOCATION, status, audit, t);
        } catch (RuntimeException auditFailure) {
            log.error("Could not audit the IACA key revocation with status {}", status, auditFailure);
        }
    }
}
