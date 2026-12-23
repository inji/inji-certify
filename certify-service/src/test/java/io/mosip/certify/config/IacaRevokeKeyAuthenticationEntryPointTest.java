package io.mosip.certify.config;

import io.mosip.certify.api.dto.AuditDTO;
import io.mosip.certify.api.spi.AuditPlugin;
import io.mosip.certify.api.util.Action;
import io.mosip.certify.api.util.ActionStatus;
import io.mosip.certify.services.IacaKeyRevocationAudit;
import org.junit.Before;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

public class IacaRevokeKeyAuthenticationEntryPointTest {

    private static final String REVOKE_DS_KEY = """
            {"request": {"applicationId": "CERTIFY_ISO_MDL", "referenceId": "EC_SECP256R1_SIGN",
                         "reasonCode": "KEY_COMPROMISE", "autoGenNewKey": true}}""";

    private AuditPlugin auditWrapper;
    private AuthenticationEntryPoint delegate;
    private IacaRevokeKeyAuthenticationEntryPoint entryPoint;
    private final AuthenticationException noToken = new InsufficientAuthenticationException("Full authentication is required");

    @Before
    public void setUp() {
        auditWrapper = mock(AuditPlugin.class);
        delegate = mock(AuthenticationEntryPoint.class);
        entryPoint = new IacaRevokeKeyAuthenticationEntryPoint(delegate, new IacaKeyRevocationAudit(auditWrapper));
    }

    private static MockHttpServletRequest request(String method, String servletPath, String body) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, "/v1/certify" + servletPath);
        request.setContextPath("/v1/certify");
        request.setServletPath(servletPath);
        if (body != null) {
            request.setContentType("application/json");
            request.setContent(body.getBytes(StandardCharsets.UTF_8));
        }
        return request;
    }

    private AuditDTO audited() {
        ArgumentCaptor<AuditDTO> audit = ArgumentCaptor.forClass(AuditDTO.class);
        verify(auditWrapper).logAudit(isNull(), eq(Action.IACA_KEY_REVOCATION), eq(ActionStatus.ERROR), audit.capture(),
                eq(noToken));
        return audit.getValue();
    }

    @Test
    public void should_auditTheRequestedKeyWithoutACaller_when_revokeKeyHasNoValidToken() throws Exception {
        MockHttpServletRequest request = request("PUT", "/iaca/revoke-key", REVOKE_DS_KEY);
        MockHttpServletResponse response = new MockHttpServletResponse();

        entryPoint.commence(request, response, noToken);

        AuditDTO audit = audited();
        assertEquals("CERTIFY_ISO_MDL", audit.getApplicationId());
        assertEquals("EC_SECP256R1_SIGN", audit.getReferenceId());
        assertEquals("KEY_COMPROMISE", audit.getReasonCode());
        verify(delegate).commence(request, response, noToken);
    }

    @Test
    public void should_notAudit_when_anotherUrlHasNoValidToken() throws Exception {
        MockHttpServletRequest request = request("POST", "/issuance/credential", "{}");
        MockHttpServletResponse response = new MockHttpServletResponse();

        entryPoint.commence(request, response, noToken);

        verifyNoInteractions(auditWrapper);
        verify(delegate).commence(request, response, noToken);
    }

    @Test
    public void should_notAudit_when_revokeKeyIsCalledWithAnotherMethod() throws Exception {
        MockHttpServletRequest request = request("GET", "/iaca/revoke-key", null);

        entryPoint.commence(request, new MockHttpServletResponse(), noToken);

        verifyNoInteractions(auditWrapper);
    }

    @Test
    public void should_auditWithoutAKey_when_bodyIsNotJson() throws Exception {
        entryPoint.commence(request("PUT", "/iaca/revoke-key", "applicationId=IACA_ROOT"),
                new MockHttpServletResponse(), noToken);

        assertNull(audited().getApplicationId());
    }

    @Test
    public void should_auditWithoutAKey_when_bodyIsEmpty() throws Exception {
        entryPoint.commence(request("PUT", "/iaca/revoke-key", null), new MockHttpServletResponse(), noToken);

        assertNull(audited().getApplicationId());
    }

    @Test
    public void should_auditWithoutAKey_when_bodyIsTooLongToParse() throws Exception {
        String padded = REVOKE_DS_KEY.replace("\"autoGenNewKey\"", "\"pad\": \"" + "x".repeat(5000) + "\", \"autoGenNewKey\"");

        entryPoint.commence(request("PUT", "/iaca/revoke-key", padded), new MockHttpServletResponse(), noToken);

        assertNull(audited().getApplicationId());
    }

    @Test
    public void should_keepTheKeyFieldsThatAreText_when_oneIsNotText() throws Exception {
        entryPoint.commence(request("PUT", "/iaca/revoke-key", """
                {"request": {"applicationId": "IACA_ROOT", "referenceId": 7}}"""), new MockHttpServletResponse(), noToken);

        AuditDTO audit = audited();
        assertEquals("IACA_ROOT", audit.getApplicationId());
        assertNull(audit.getReferenceId());
    }

    @Test
    public void should_stillAnswerTheRequest_when_theAuditPluginFails() throws Exception {
        doThrow(new IllegalStateException("audit store is down")).when(auditWrapper)
                .logAudit(any(), any(), any(), any(), any());
        MockHttpServletRequest request = request("PUT", "/iaca/revoke-key", REVOKE_DS_KEY);
        MockHttpServletResponse response = new MockHttpServletResponse();

        entryPoint.commence(request, response, noToken);

        verify(delegate).commence(request, response, noToken);
    }
}
