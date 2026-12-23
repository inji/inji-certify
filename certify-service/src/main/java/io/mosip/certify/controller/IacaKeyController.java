package io.mosip.certify.controller;

import io.mosip.certify.api.dto.AuditDTO;
import io.mosip.certify.api.util.ActionStatus;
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
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Arrays;

/**
 * Admin operations on the ISO/IEC 18013-5 IACA root key and the Document Signer (DS) keys it issues.
 */
@Slf4j
@RestController
@RequestMapping("/iaca")
public class IacaKeyController {

    // The audit's transactionId holds the serial number of the revoked certificate
    private static final String REVOKED_SERIAL_ID_TYPE = "revokedCertificateSerialNumber";

    private final KeymanagerService keymanagerService;
    private final IacaRootMonitor iacaRootMonitor;
    private final IacaKeyRevocationAudit revocationAudit;

    public IacaKeyController(KeymanagerService keymanagerService, IacaRootMonitor iacaRootMonitor,
                             IacaKeyRevocationAudit revocationAudit) {
        this.keymanagerService = keymanagerService;
        this.iacaRootMonitor = iacaRootMonitor;
        this.revocationAudit = revocationAudit;
    }

    /**
     * Revokes the current IACA root key or DS key. The key stops being current, and the next CRL lists the revoked
     * DS certificate. Revoking the root also revokes every current DS key it issued.
     * <p>
     * Keymanager writes the reason code into the CRL entry as an extension, which ISO/IEC 18013-5 Table B.9 does not
     * allow. Until keymanager stops doing so, the requested reason is validated here, logged and passed to the audit
     * plugin, and keymanager is sent UNSPECIFIED, which leaves the CRL entry without a reason.
     * <p>
     * Like /credential-configurations, the endpoint takes no access token (mosip.certify.security.ignore-auth-urls), so
     * it must only be reachable from the admin network.
     */
    @PutMapping(value = "/revoke-key", produces = "application/json")
    public ResponseWrapper<RevokeIACAKeyResponseDto> revokeKey(
            @RequestBody RequestWrapper<RevokeIACAKeyRequestDto> requestWrapper) {
        RevokeIACAKeyRequestDto request = requestWrapper.getRequest();
        AuditDTO audit = request == null ? new AuditDTO() : IacaKeyRevocationAudit.requestedKey(
                request.getApplicationId(), request.getReferenceId(), request.getReasonCode());

        RevokeIACAKeyResponseDto revoked;
        try {
            if (request == null || StringUtils.isBlank(request.getApplicationId())) {
                throw new CertifyException(ErrorConstants.INVALID_REQUEST, "applicationId is required");
            }
            RevocationReason reason = requestedReason(request.getReasonCode(), audit.getReasonCode());
            audit.setReasonCode(reason.name());
            log.info("IACA key revocation requested for applicationId: {}, referenceId: {}, reasonCode: {}",
                    audit.getApplicationId(), audit.getReferenceId(), reason);

            revoked = revoke(request);
            audit.setTransactionId(revoked == null ? null : revoked.getRevokedCertificateSerialNumber());
            audit.setIdType(REVOKED_SERIAL_ID_TYPE);
            log.info("IACA key revoked: applicationId: {}, referenceId: {}, revoked certificate serial: {}, "
                            + "reasonCode: {} (not written into the CRL)", audit.getApplicationId(),
                    audit.getReferenceId(), audit.getTransactionId(), reason);
            revocationAudit.audit(ActionStatus.SUCCESS, audit, null);
        } catch (CertifyException e) {
            revocationAudit.audit(ActionStatus.ERROR, audit, e);
            throw e;
        }
        return afterRevocation(request, revoked);
    }

    /**
     * Validates the requested reason as keymanager does (blank is UNSPECIFIED, case is ignored), since keymanager is
     * only ever sent UNSPECIFIED. The message, which is logged too, names the sanitized reason.
     */
    private static RevocationReason requestedReason(String reasonCode, String sanitizedReasonCode) {
        try {
            return RevocationReason.fromName(reasonCode);
        } catch (IllegalArgumentException e) {
            throw new CertifyException(ErrorConstants.INVALID_REQUEST, "Unsupported reasonCode: " + sanitizedReasonCode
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
        if (Boolean.TRUE.equals(request.getAutoGenNewKey())) {
            // The replacement of the root is a new root. So is the root keymanager generates to issue the
            // replacement of a Document Signer key when no root is current.
            iacaRootMonitor.warnAboutNewRoots("by a key revocation with autoGenNewKey");
        }
        responseWrapper.setResponseTime(CommonUtil.getUTCDateTime());
        return responseWrapper;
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
