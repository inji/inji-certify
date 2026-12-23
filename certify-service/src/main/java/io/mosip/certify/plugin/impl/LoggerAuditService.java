package io.mosip.certify.plugin.impl;

import io.mosip.certify.api.dto.AuditDTO;
import org.slf4j.MDC;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;


import io.mosip.certify.api.spi.AuditPlugin;
import io.mosip.certify.api.util.Action;
import io.mosip.certify.api.util.ActionStatus;
import jakarta.validation.constraints.NotNull;
import lombok.extern.slf4j.Slf4j;

@ConditionalOnProperty(value = "mosip.certify.integration.audit-plugin", havingValue = "LoggerAuditService")
@Component
@Slf4j
public class LoggerAuditService implements AuditPlugin {

	@Async
    @Override
    public void logAudit(@NotNull Action action, @NotNull ActionStatus status, @NotNull AuditDTO auditDTO, Throwable t) {
        audit(null, action, status, auditDTO, t);
    }
    
    @Async
    @Override
	public void logAudit(String username, Action action, ActionStatus status, AuditDTO auditDTO, Throwable t) {
    	audit(username, action, status, auditDTO, t);
	}

    private void addAuditDetailsToMDC(AuditDTO auditDTO) {
        if(auditDTO != null) {
            MDC.put("transactionId", auditDTO.getTransactionId());
        }
    }
    
    public void audit(String username, Action action, ActionStatus status, AuditDTO auditDTO, Throwable t) {
    	addAuditDetailsToMDC(auditDTO);
        try {
            // Every status keeps the caller, so a failed action is attributed as a successful one is
            String message = username != null ? "Sessionuser: " + username + " with action: " + action.name()
                    : action.name();
            if(t != null) {
                log.error(message, t);
                return;
            }

            switch (status) {
                case ERROR:
                    log.error(message);
                    break;
                default:
                    log.info(message);
            }
        } finally {
            MDC.clear();
        }
    }
}
