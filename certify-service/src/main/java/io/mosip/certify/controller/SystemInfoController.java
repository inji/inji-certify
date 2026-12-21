package io.mosip.certify.controller;

import io.mosip.certify.api.spi.AuditPlugin;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.constants.VCIErrorConstants;
import io.mosip.certify.core.dto.ResponseWrapper;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.core.util.CommonUtil;
import io.mosip.certify.utils.X509CertificateUtil;
import io.mosip.kernel.core.http.RequestWrapper;
import io.mosip.kernel.core.util.DateUtils2;
import io.mosip.kernel.keymanagerservice.dto.AllCertificatesDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.CSRGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.CertificateDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateResponseDto;
import io.mosip.kernel.keymanagerservice.dto.UploadCertificateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.UploadCertificateResponseDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import io.mosip.kernel.partnercertservice.dto.CACertificateRequestDto;
import io.mosip.kernel.partnercertservice.dto.CACertificateResponseDto;
import io.mosip.kernel.partnercertservice.service.spi.PartnerCertificateManagerService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.*;

import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Objects;
import java.util.Optional;

/**
 * Controller GET Certify service certificates
 */
@Slf4j
@RestController
@RequestMapping("/system-info")
public class SystemInfoController {

    private final KeymanagerService keymanagerService;

    private final PartnerCertificateManagerService partnerCertificateManagerService;
    
    private final AuditPlugin auditWrapper;
    
    @Value("${mosip.certify.audit.claim-name:preferred_username}")
    private String claimName;

    public SystemInfoController(KeymanagerService keymanagerService,
                                PartnerCertificateManagerService partnerCertificateManagerService,
                                AuditPlugin auditWrapper) {
        this.keymanagerService = keymanagerService;
        this.partnerCertificateManagerService = partnerCertificateManagerService;
        this.auditWrapper = auditWrapper;
    }

    /**
     * Returns the newest certificate of the key that has not expired. A revoked key is expired from its revocation on.
     * <p>
     * The lookup only reads: unlike KeymanagerService.getCertificate, it never generates a key, so this endpoint, which
     * needs no access token, cannot rotate a key or create one. During a key's pre-expire period it returns that key
     * until keymanager generates the next one, at startup or when the key is next used to sign.
     */
    @GetMapping(value = "/certificate", produces = "application/json")
    public ResponseWrapper<KeyPairGenerateResponseDto> getCertificate(
            @Valid @NotBlank(message = VCIErrorConstants.INVALID_REQUEST) @RequestParam("applicationId") String applicationId,
            @RequestParam("referenceId") Optional<String> referenceId) {
        ResponseWrapper<KeyPairGenerateResponseDto> responseWrapper = new ResponseWrapper<>();
        responseWrapper.setResponse(newestValidCertificate(applicationId, referenceId));
        responseWrapper.setResponseTime(CommonUtil.getUTCDateTime());
        return responseWrapper;
    }

    private KeyPairGenerateResponseDto newestValidCertificate(String applicationId, Optional<String> referenceId) {
        // Keymanager keeps the key times in UTC
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
        AllCertificatesDataResponseDto certificates = keymanagerService.getAllCertificates(applicationId, referenceId);
        CertificateDataResponseDto newest = certificates == null || certificates.getAllCertificates() == null ? null :
                Arrays.stream(certificates.getAllCertificates())
                        .filter(Objects::nonNull)
                        .filter(certificate -> certificate.getCertificateData() != null
                                && certificate.getExpiryAt() != null && certificate.getExpiryAt().isAfter(now))
                        .max(Comparator.comparing(CertificateDataResponseDto::getIssuedAt,
                                        Comparator.nullsFirst(Comparator.<LocalDateTime>naturalOrder()))
                                .thenComparing(CertificateDataResponseDto::getExpiryAt))
                        .orElse(null);
        if (newest == null) {
            log.warn("Certificate requested for applicationId: {}, referenceId: {}, but the key has no valid certificate",
                    applicationId, referenceId.orElse(""));
            throw new CertifyException(ErrorConstants.KEY_NOT_FOUND,
                    "No valid certificate found for the applicationId and referenceId");
        }

        X509Certificate certificate;
        try {
            certificate = X509CertificateUtil.parse(newest.getCertificateData());
        } catch (Exception e) {
            throw new CertifyException(ErrorConstants.UNKNOWN_ERROR, "Failed to read the stored certificate", e);
        }
        // The same response KeymanagerService.getCertificate gives: issuedAt and expiryAt are the certificate's
        // notBefore and notAfter, read with keymanager's own conversion, as keymanager also wrote them
        KeyPairGenerateResponseDto response = new KeyPairGenerateResponseDto();
        response.setCertificate(newest.getCertificateData());
        response.setIssuedAt(DateUtils2.parseDateToLocalDateTime(certificate.getNotBefore()));
        response.setExpiryAt(DateUtils2.parseDateToLocalDateTime(certificate.getNotAfter()));
        response.setTimestamp(now);
        return response;
    }

    @PostMapping(value = "/uploadCertificate", produces = "application/json")
    public ResponseWrapper<UploadCertificateResponseDto> uploadSignedCertificate(
            @Valid @RequestBody RequestWrapper<UploadCertificateRequestDto> requestWrapper) {
        ResponseWrapper<UploadCertificateResponseDto> responseWrapper = new ResponseWrapper<>();
        UploadCertificateRequestDto uploadCertificateRequestDto = requestWrapper.getRequest();
        try {
        	responseWrapper.setResponse(keymanagerService.uploadCertificate(uploadCertificateRequestDto));
        } catch (CertifyException ex) {
            throw ex;
        }
        responseWrapper.setResponseTime(CommonUtil.getUTCDateTime());
        return responseWrapper;
    }

    @PostMapping(value = "/generate-csr", produces = "application/json")
    public ResponseWrapper<KeyPairGenerateResponseDto> generateCSR(
            @Valid @RequestBody RequestWrapper<CSRGenerateRequestDto> requestWrapper) {

        ResponseWrapper<KeyPairGenerateResponseDto> responseWrapper = new ResponseWrapper<>();
        CSRGenerateRequestDto csrGenerateRequestDto = requestWrapper.getRequest();
        log.info("CSR Generation request received for applicationId: {}, referenceId: {}", csrGenerateRequestDto.getApplicationId(), csrGenerateRequestDto.getReferenceId());
        try {
            responseWrapper.setResponse(keymanagerService.generateCSR(csrGenerateRequestDto));
        } catch (CertifyException ex) {
            log.error("Error during CSR generation: {}", ex.getMessage(), ex);
            throw ex;
        }

        responseWrapper.setResponseTime(CommonUtil.getUTCDateTime());
        return responseWrapper;
    }

    @PostMapping(value = "/upload-ca-certificate", produces = "application/json")
    public ResponseWrapper<CACertificateResponseDto> uploadCACertificate(
            @Valid @RequestBody RequestWrapper<CACertificateRequestDto> requestWrapper) {

        ResponseWrapper<CACertificateResponseDto> responseWrapper = new ResponseWrapper<>();
        CACertificateRequestDto caCertificateRequestDto = requestWrapper.getRequest();
        log.info("Upload CA Certificate request received for partnerDomain: {}", caCertificateRequestDto.getPartnerDomain());
        try {
            responseWrapper.setResponse(partnerCertificateManagerService.uploadCACertificate(caCertificateRequestDto));
        } catch (CertifyException ex) {
            log.error("Error during CA certificate upload: {}", ex.getMessage(), ex);
            throw ex;
        }

        responseWrapper.setResponseTime(CommonUtil.getUTCDateTime());
        return responseWrapper;
    }
}
