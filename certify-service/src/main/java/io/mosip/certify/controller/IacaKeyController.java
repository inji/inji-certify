package io.mosip.certify.controller;

import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.dto.ResponseWrapper;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.core.util.CommonUtil;
import io.mosip.certify.services.IacaRootMonitor;
import io.mosip.kernel.core.exception.BaseUncheckedException;
import io.mosip.kernel.core.http.RequestWrapper;
import io.mosip.kernel.keymanagerservice.constant.KeymanagerErrorConstant;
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
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * Admin operations on the ISO/IEC 18013-5 IACA root key and the mDL Document Signer (DS) keys it issues.
 */
@Slf4j
@RestController
@RequestMapping("/iaca")
public class IacaKeyController {

    private static final String SCOPE_AUTHORITY_PREFIX = "SCOPE_";
    // The caches that hold certificates read from keymanager: /.well-known/jwks.json, the ldp_vc signing key, and
    // /.well-known/qr-signing-cert, which serves the Document Signer certificate for a request pinned to its thumbprint
    private static final List<String> CERTIFICATE_CACHES = List.of("jwks", "certificatedatacache", "qrSigningCert");

    private final KeymanagerService keymanagerService;
    private final CacheManager cacheManager;
    private final IacaRootMonitor iacaRootMonitor;

    @Value("${mosip.certify.mdoc.iaca.revoke-key-scope:revoke_iaca_key}")
    private String revokeKeyScope;

    public IacaKeyController(KeymanagerService keymanagerService, CacheManager cacheManager,
                             IacaRootMonitor iacaRootMonitor) {
        this.keymanagerService = keymanagerService;
        this.cacheManager = cacheManager;
        this.iacaRootMonitor = iacaRootMonitor;
    }

    /**
     * Revokes the current IACA root key or DS key. The key stops being current, and the next CRL lists the revoked
     * DS certificate. Revoking the root also revokes every current DS key it issued.
     */
    @PutMapping(value = "/revoke-key", produces = "application/json")
    public ResponseWrapper<RevokeIACAKeyResponseDto> revokeKey(
            @RequestBody RequestWrapper<RevokeIACAKeyRequestDto> requestWrapper) {
        requireRevokeKeyScope();

        RevokeIACAKeyRequestDto request = requestWrapper.getRequest();
        if (request == null || StringUtils.isBlank(request.getApplicationId())) {
            throw new CertifyException(ErrorConstants.INVALID_REQUEST, "applicationId is required");
        }
        log.info("IACA key revocation requested for applicationId: {}, referenceId: {}, reasonCode: {}",
                request.getApplicationId(), request.getReferenceId(), request.getReasonCode());

        ResponseWrapper<RevokeIACAKeyResponseDto> responseWrapper = new ResponseWrapper<>();
        try {
            responseWrapper.setResponse(keymanagerService.revokeIACAKey(request));
        } catch (BaseUncheckedException e) {
            log.error("IACA key revocation failed: {}", e.getErrorCode(), e);
            throw new CertifyException(toCertifyErrorCode(e.getErrorCode()), e.getErrorText(), e);
        } catch (RuntimeException e) {
            // For example a database error inside keymanager: keep its detail in the log, out of the response
            log.error("IACA key revocation failed", e);
            throw new CertifyException(ErrorConstants.IACA_KEY_REVOCATION_FAILED, "The key could not be revoked", e);
        }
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
    private void requireRevokeKeyScope() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            throw new AuthenticationCredentialsNotFoundException("An access token is required to revoke an IACA key");
        }
        String requiredAuthority = SCOPE_AUTHORITY_PREFIX + revokeKeyScope;
        boolean granted = StringUtils.isNotBlank(revokeKeyScope) && authentication.getAuthorities().stream()
                .anyMatch(authority -> requiredAuthority.equals(authority.getAuthority()));
        if (!granted) {
            throw new AccessDeniedException("The access token does not carry the scope to revoke an IACA key");
        }
    }

    private static String toCertifyErrorCode(String keymanagerErrorCode) {
        if (KeymanagerErrorConstant.REFERENCE_ID_NOT_SUPPORTED.getErrorCode().equals(keymanagerErrorCode)) {
            // The pair is not the IACA root or a DS key
            return ErrorConstants.INVALID_IACA_KEY;
        }
        if (KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode().equals(keymanagerErrorCode)
                || KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorCode().equals(keymanagerErrorCode)) {
            // There is not exactly one current key to revoke
            return ErrorConstants.IACA_KEY_NOT_FOUND;
        }
        if (KeymanagerErrorConstant.INVALID_REQUEST.getErrorCode().equals(keymanagerErrorCode)) {
            // For example an unknown reasonCode
            return ErrorConstants.INVALID_REQUEST;
        }
        return ErrorConstants.IACA_KEY_REVOCATION_FAILED;
    }
}
