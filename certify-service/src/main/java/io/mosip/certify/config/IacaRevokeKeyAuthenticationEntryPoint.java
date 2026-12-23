package io.mosip.certify.config;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.mosip.certify.api.dto.AuditDTO;
import io.mosip.certify.api.util.ActionStatus;
import io.mosip.certify.services.IacaKeyRevocationAudit;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpMethod;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.io.IOException;
import java.io.InputStream;

/**
 * Audits a request to revoke an IACA key that has no valid access token, then answers it as the wrapped entry point
 * does. Such a request stops in the security filter chain and never reaches IacaKeyController, which audits the
 * others. The caller is unknown; the requested key is read from the body, which nothing has read yet.
 */
@Slf4j
public class IacaRevokeKeyAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private static final RequestMatcher REVOKE_KEY = new AntPathRequestMatcher("/**/iaca/revoke-key", HttpMethod.PUT.name());
    // A revoke request is about 200 bytes; a longer body is not parsed, and the audit then has no requested key
    private static final int MAX_BODY_BYTES = 4096;
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    private final AuthenticationEntryPoint delegate;
    private final IacaKeyRevocationAudit revocationAudit;

    public IacaRevokeKeyAuthenticationEntryPoint(AuthenticationEntryPoint delegate, IacaKeyRevocationAudit revocationAudit) {
        this.delegate = delegate;
        this.revocationAudit = revocationAudit;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException authException)
            throws IOException, ServletException {
        if (REVOKE_KEY.matches(request)) {
            AuditDTO audit = requestedKey(request);
            log.warn("IACA key revocation denied: {} (applicationId: {}, referenceId: {})", authException.getMessage(),
                    audit.getApplicationId(), audit.getReferenceId());
            revocationAudit.audit(null, ActionStatus.ERROR, audit, authException);
        }
        delegate.commence(request, response, authException);
    }

    private static AuditDTO requestedKey(HttpServletRequest request) {
        try (InputStream body = request.getInputStream()) {
            byte[] bytes = body.readNBytes(MAX_BODY_BYTES + 1);
            if (bytes.length == 0 || bytes.length > MAX_BODY_BYTES) {
                return new AuditDTO();
            }
            JsonNode key = OBJECT_MAPPER.readTree(bytes).path("request");
            return IacaKeyRevocationAudit.requestedKey(text(key, "applicationId"), text(key, "referenceId"),
                    text(key, "reasonCode"));
        } catch (IOException | RuntimeException e) {
            log.debug("The body of the denied IACA key revocation could not be read", e);
            return new AuditDTO();
        }
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.path(field);
        return value.isTextual() ? value.asText() : null;
    }
}
