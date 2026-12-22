package io.mosip.certify.plugin.impl;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.mosip.certify.api.dto.AuditDTO;
import io.mosip.certify.api.util.Action;
import io.mosip.certify.api.util.ActionStatus;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

public class LoggerAuditServiceTest {

    private final LoggerAuditService service = new LoggerAuditService();
    private final Logger logger = (Logger) LoggerFactory.getLogger(LoggerAuditService.class);
    private final ListAppender<ILoggingEvent> logs = new ListAppender<>();

    @Before
    public void captureLogs() {
        logs.start();
        logger.addAppender(logs);
    }

    @After
    public void releaseLogs() {
        logger.detachAppender(logs);
    }

    private ILoggingEvent onlyLog() {
        assertEquals(1, logs.list.size());
        return logs.list.get(0);
    }

    private AuditDTO auditDTO() {
        AuditDTO dto = new AuditDTO();
        dto.setTransactionId("txn-1");
        dto.setClientId("client-1");
        dto.setIdType("VID");
        return dto;
    }

    @Test
    public void should_clearMdc_when_auditLoggedWithoutUser() {
        service.logAudit(Action.VC_ISSUANCE, ActionStatus.SUCCESS, auditDTO(), null);
        assertNull(MDC.get("transactionId"));
    }

    @Test
    public void should_clearMdc_when_auditLoggedWithUser() {
        service.logAudit("user-1", Action.PROOF_VALIDATION, ActionStatus.SUCCESS, auditDTO(), null);
        assertNull(MDC.get("transactionId"));
    }

    @Test
    public void should_logError_when_auditStatusIsError() {
        service.logAudit("user-1", Action.NONCE_VALIDATION, ActionStatus.ERROR, auditDTO(), null);
        assertNull(MDC.get("transactionId"));
    }

    @Test
    public void should_logErrorAndReturn_when_throwableProvided() {
        service.logAudit(Action.VC_ISSUANCE, ActionStatus.SUCCESS, auditDTO(), new RuntimeException("boom"));
        assertNull(MDC.get("transactionId"));
    }

    @Test
    public void should_notThrow_when_auditDtoIsNull() {
        service.audit("user-1", Action.VC_ISSUANCE, ActionStatus.SUCCESS, null, null);
        assertNull(MDC.get("transactionId"));
    }

    @Test
    public void should_logActionOnly_when_userIsNull() {
        service.audit(null, Action.VC_ISSUANCE, ActionStatus.SUCCESS, auditDTO(), null);
        assertNull(MDC.get("transactionId"));
    }

    @Test
    public void should_logTheCallerWithTheThrowable_when_auditedActionFailed() {
        RuntimeException failure = new RuntimeException("boom");
        service.audit("iaca-admin", Action.IACA_KEY_REVOCATION, ActionStatus.ERROR, auditDTO(), failure);

        ILoggingEvent event = onlyLog();
        assertEquals(Level.ERROR, event.getLevel());
        assertEquals("Sessionuser: iaca-admin with action: IACA_KEY_REVOCATION", event.getFormattedMessage());
        assertNotNull(event.getThrowableProxy());
        assertEquals("boom", event.getThrowableProxy().getMessage());
    }

    @Test
    public void should_logTheCaller_when_statusIsErrorWithoutThrowable() {
        service.audit("iaca-admin", Action.IACA_KEY_REVOCATION, ActionStatus.ERROR, auditDTO(), null);

        ILoggingEvent event = onlyLog();
        assertEquals(Level.ERROR, event.getLevel());
        assertEquals("Sessionuser: iaca-admin with action: IACA_KEY_REVOCATION", event.getFormattedMessage());
    }

    @Test
    public void should_logOnlyTheAction_when_failureHasNoCaller() {
        service.audit(null, Action.VC_ISSUANCE, ActionStatus.ERROR, auditDTO(), new RuntimeException("boom"));

        assertEquals("VC_ISSUANCE", onlyLog().getFormattedMessage());
    }

    @Test
    public void should_separateTheCallerFromTheAction_when_auditSucceeded() {
        service.audit("user-1", Action.PROOF_VALIDATION, ActionStatus.SUCCESS, auditDTO(), null);

        ILoggingEvent event = onlyLog();
        assertEquals(Level.INFO, event.getLevel());
        assertEquals("Sessionuser: user-1 with action: PROOF_VALIDATION", event.getFormattedMessage());
    }
}
