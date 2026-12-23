package io.mosip.certify.controller;

import io.mosip.certify.api.dto.AuditDTO;
import io.mosip.certify.api.util.ActionStatus;
import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.dto.ResponseWrapper;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.core.util.CommonUtil;
import io.mosip.certify.services.IacaKeyRevocationAudit;
import io.mosip.certify.services.IacaRootMonitor;
import io.mosip.certify.utils.KeymanagerError;
import io.mosip.kernel.core.exception.BaseUncheckedException;
import io.mosip.kernel.core.http.RequestWrapper;
import io.mosip.kernel.keymanagerservice.constant.RevocationReason;
import io.mosip.kernel.keymanagerservice.dto.RevokeIACAKeyRequestDto;
import io.mosip.kernel.keymanagerservice.dto.RevokeIACAKeyResponseDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Arrays;
import java.util.List;

/**
 * Admin operations on the ISO/IEC 18013-5 IACA root key and the Document Signer (DS) keys it issues.
 */
@Slf4j
@RestController
@RequestMapping("/iaca")
public class IacaKeyController {

    private static final String SCOPE_AUTHORITY_PREFIX = "SCOPE_";
    // The caches that hold certificates read from keymanager: /.well-known/jwks.json and the ldp_vc signing key
    private static final List<String> CERTIFICATE_CACHES = List.of(Constants.JWKS_CACHE, Constants.CERTIFICATE_DATA_CACHE);
    // The audit's transactionId holds the serial number of the revoked certificate
    private static final String REVOKED_SERIAL_ID_TYPE = "revokedCertificateSerialNumber";

    private final KeymanagerService keymanagerService;
    private final CacheManager cacheManager;
    private final IacaRootMonitor iacaRootMonitor;
    private final IacaKeyRevocationAudit revocationAudit;

    @Value("${mosip.certify.mdoc.iaca.revoke-key-scope:revoke_iaca_key}")
    private String revokeKeyScope;

    // The access token claim that names the caller in the audit; the token subject when the claim is absent
    @Value("${mosip.certify.audit.claim-name:preferred_username}")
    private String auditClaimName;

    public IacaKeyController(KeymanagerService keymanagerService, CacheManager cacheManager,
                             IacaRootMonitor iacaRootMonitor, IacaKeyRevocationAudit revocationAudit) {
        this.keymanagerService = keymanagerService;
        this.cacheManager = cacheManager;
        this.iacaRootMonitor = iacaRootMonitor;
        this.revocationAudit = revocationAudit;
    }

    /**
     * Revokes the current IACA root key or DS key. The key stops being current, and the next CRL lists the revoked
     * DS certificate. Revoking the root also revokes every current DS key it issued.
     * <p>
     * Keymanager writes the reason code into the CRL entry as an extension, which ISO/IEC 18013-5 Table B.9 does not
     * allow. Until keymanager stops doing so, the requested reason is validated here, logged with the caller and passed
     * to the audit plugin, and keymanager is sent UNSPECIFIED, which leaves the CRL entry without a reason.
     * <p>
     * A request denied for a missing access token or a missing scope is audited too, with the requested key. A request
     * without a valid access token normally stops in SecurityConfig, whose entry point audits it.
     */
    @PutMapping(value = "/revoke-key", produces = "application/json")
    public ResponseWrapper<RevokeIACAKeyResponseDto> revokeKey(
            @RequestBody RequestWrapper<RevokeIACAKeyRequestDto> requestWrapper) {
        RevokeIACAKeyRequestDto request = requestWrapper.getRequest();
        AuditDTO audit = request == null ? new AuditDTO() : IacaKeyRevocationAudit.requestedKey(
                request.getApplicationId(), request.getReferenceId(), request.getReasonCode());

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        String caller;
        try {
            caller = caller(requireRevokeKeyScope(authentication));
        } catch (AuthenticationException | AccessDeniedException e) {
            String deniedCaller = isAuthenticated(authentication) ? caller(authentication) : null;
            log.warn("IACA key revocation denied for {}: {} (applicationId: {}, referenceId: {})", deniedCaller,
                    e.getMessage(), audit.getApplicationId(), audit.getReferenceId());
            revocationAudit.audit(deniedCaller, ActionStatus.ERROR, audit, e);
            throw e;
        }

        RevokeIACAKeyResponseDto revoked;
        try {
            if (request == null || StringUtils.isBlank(request.getApplicationId())) {
                throw new CertifyException(ErrorConstants.INVALID_REQUEST, "applicationId is required");
            }
            RevocationReason reason = requestedReason(request.getReasonCode());
            audit.setReasonCode(reason.name());
            log.info("IACA key revocation requested by {} for applicationId: {}, referenceId: {}, reasonCode: {}",
                    caller, request.getApplicationId(), request.getReferenceId(), reason);

            revoked = revoke(request);
            audit.setTransactionId(revoked == null ? null : revoked.getRevokedCertificateSerialNumber());
            audit.setIdType(REVOKED_SERIAL_ID_TYPE);
            log.info("IACA key revoked by {}: applicationId: {}, referenceId: {}, revoked certificate serial: {}, "
                            + "reasonCode: {} (not written into the CRL)", caller, request.getApplicationId(),
                    request.getReferenceId(), audit.getTransactionId(), reason);
            revocationAudit.audit(caller, ActionStatus.SUCCESS, audit, null);
        } catch (CertifyException e) {
            revocationAudit.audit(caller, ActionStatus.ERROR, audit, e);
            throw e;
        }
        return afterRevocation(request, revoked);
    }

    /**
     * Validates the reason the caller gave as keymanager does (blank is UNSPECIFIED, case is ignored), since keymanager
     * is only ever sent UNSPECIFIED.
     */
    private static RevocationReason requestedReason(String reasonCode) {
        try {
            return RevocationReason.fromName(reasonCode);
        } catch (IllegalArgumentException e) {
            throw new CertifyException(ErrorConstants.INVALID_REQUEST, "Unsupported reasonCode: " + reasonCode
                    + ". Use one of " + Arrays.toString(RevocationReason.values()) + ".");
        }
    }

    private RevokeIACAKeyResponseDto revoke(RevokeIACAKeyRequestDto request) {
        RevokeIACAKeyRequestDto keymanagerRequest = new RevokeIACAKeyRequestDto();
        keymanagerRequest.setApplicationId(request.getApplicationId());
        keymanagerRequest.setReferenceId(request.getReferenceId());
        keymanagerRequest.setAutoGenNewKey(request.getAutoGenNewKey());
        keymanagerRequest.setReasonCode(RevocationReason.UNSPECIFIED.name());
        try {
            return keymanagerService.revokeIACAKey(keymanagerRequest);
        } catch (BaseUncheckedException e) {
            log.error("IACA key revocation failed: {}", e.getErrorCode(), e);
            throw new CertifyException(toCertifyErrorCode(KeymanagerError.of(e)), e.getErrorText(), e);
        } catch (RuntimeException e) {
            // For example a database error inside keymanager: keep its detail in the log, out of the response
            log.error("IACA key revocation failed", e);
            throw new CertifyException(ErrorConstants.IACA_KEY_REVOCATION_FAILED, "The key could not be revoked", e);
        }
    }

    private ResponseWrapper<RevokeIACAKeyResponseDto> afterRevocation(RevokeIACAKeyRequestDto request,
                                                                       RevokeIACAKeyResponseDto revoked) {
        ResponseWrapper<RevokeIACAKeyResponseDto> responseWrapper = new ResponseWrapper<>();
        responseWrapper.setResponse(revoked);
        evictCertificateCaches();
        if (Boolean.TRUE.equals(request.getAutoGenNewKey())) {
            // The replacement of the root is a new root. So is the root keymanager generates to issue the
            // replacement of a Document Signer key when no root is current.
            iacaRootMonitor.warnAboutNewRoots("by a key revocation with autoGenNewKey");
        }
        responseWrapper.setResponseTime(CommonUtil.getUTCDateTime());
        return responseWrapper;
    }

    /**
     * Drops the cached certificates after a revocation. Best effort: the key is already revoked at this point, so a
     * cache that cannot be cleared is logged and does not fail the request, and with the simple cache type only this
     * instance's caches are cleared. The CRL is what tells a verifier that a certificate is revoked.
     */
    private void evictCertificateCaches() {
        for (String cacheName : CERTIFICATE_CACHES) {
            try {
                Cache cache = cacheManager.getCache(cacheName);
                if (cache != null) {
                    cache.clear();
                }
            } catch (RuntimeException e) {
                log.warn("The {} cache could not be cleared after the IACA key revocation; it expires on its own", cacheName, e);
            }
        }
    }

    /**
     * SecurityConfig only checks that a request outside mosip.certify.security.ignore-auth-urls carries a valid access
     * token, and a wallet's token is one. Revocation therefore also needs the dedicated scope.
     */
    private Authentication requireRevokeKeyScope(Authentication authentication) {
        if (!isAuthenticated(authentication)) {
            throw new AuthenticationCredentialsNotFoundException("An access token is required to revoke an IACA key");
        }
        String requiredAuthority = SCOPE_AUTHORITY_PREFIX + revokeKeyScope;
        boolean granted = StringUtils.isNotBlank(revokeKeyScope) && authentication.getAuthorities().stream()
                .anyMatch(authority -> requiredAuthority.equals(authority.getAuthority()));
        if (!granted) {
            throw new AccessDeniedException("The access token does not carry the scope to revoke an IACA key");
        }
        return authentication;
    }

    private static boolean isAuthenticated(Authentication authentication) {
        return authentication != null && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken);
    }

    /** The caller named in the audit and log: the mosip.certify.audit.claim-name claim, else the token subject. */
    private String caller(Authentication authentication) {
        if (authentication instanceof JwtAuthenticationToken jwtAuthentication) {
            String claim = StringUtils.isBlank(auditClaimName) ? null
                    : jwtAuthentication.getToken().getClaimAsString(auditClaimName);
            return StringUtils.isNotBlank(claim) ? claim : jwtAuthentication.getToken().getSubject();
        }
        return authentication.getName();
    }

    private static String toCertifyErrorCode(KeymanagerError error) {
        if (error.isNoCurrentKey()) {
            // There is not exactly one current key to revoke
            return ErrorConstants.IACA_KEY_NOT_FOUND;
        }
        switch (error) {
            case UNSUPPORTED_KEY:
                // The pair is not the IACA root or a DS key
                return ErrorConstants.INVALID_IACA_KEY;
            case INVALID_REQUEST:
                // For example an unknown reasonCode
                return ErrorConstants.INVALID_REQUEST;
            default:
                return ErrorConstants.IACA_KEY_REVOCATION_FAILED;
        }
    }
}
