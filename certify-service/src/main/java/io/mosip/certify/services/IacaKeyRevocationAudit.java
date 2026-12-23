package io.mosip.certify.services;

import io.mosip.certify.api.dto.AuditDTO;
import io.mosip.certify.api.spi.AuditPlugin;
import io.mosip.certify.api.util.Action;
import io.mosip.certify.api.util.ActionStatus;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * Audits the requests to revoke an IACA root or Document Signer key: revocations, failed revocations and requests
 * denied for a missing or invalid access token or a missing scope.
 */
@Slf4j
@Component
public class IacaKeyRevocationAudit {

    private final AuditPlugin auditWrapper;

    public IacaKeyRevocationAudit(AuditPlugin auditWrapper) {
        this.auditWrapper = auditWrapper;
    }

    /** The key the caller asked to revoke and the reason the caller gave, as the audit records them. */
    public static AuditDTO requestedKey(String applicationId, String referenceId, String reasonCode) {
        AuditDTO audit = new AuditDTO();
        audit.setApplicationId(applicationId);
        audit.setReferenceId(referenceId);
        audit.setReasonCode(reasonCode);
        return audit;
    }

    /**
     * An audit plugin that fails must not turn a committed revocation into an error, which would skip the cache
     * eviction, nor replace the error of a failed or denied one. The caller is null when the request has no valid
     * access token.
     */
    public void audit(String caller, ActionStatus status, AuditDTO audit, Throwable t) {
        try {
            auditWrapper.logAudit(caller, Action.IACA_KEY_REVOCATION, status, audit, t);
        } catch (RuntimeException auditFailure) {
            log.error("Could not audit the IACA key revocation by {} with status {}", caller, status, auditFailure);
        }
    }
}
