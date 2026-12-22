package io.mosip.certify.controller;

import io.mosip.certify.core.constants.Constants;
import io.mosip.kernel.keymanagerservice.dto.AllCertificatesDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.CertificateDataResponseDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * Serves the ISO/IEC 18013-5 IACA root certificate, the trust anchor of the mdocs Certify issues.
 * <p>
 * An mdoc carries only its Document Signer certificate, so a verifier gets the root here, without an account.
 */
@Slf4j
@RestController
public class IacaCertificateController {

    public static final MediaType APPLICATION_X_PEM_FILE = MediaType.parseMediaType("application/x-pem-file");

    private final KeymanagerService keymanagerService;

    public IacaCertificateController(KeymanagerService keymanagerService) {
        this.keymanagerService = keymanagerService;
    }

    /**
     * Returns every IACA root that has not expired, as a PEM bundle with the newest first: normally one, and two
     * while a new root takes over from the previous one. A revoked root is expired from its revocation on.
     * <p>
     * The lookup only reads: unlike KeymanagerService.getCertificate, it never generates a root, so this public
     * endpoint cannot create a key. A failure is answered with a bare status and no body, as for the CRL.
     */
    @GetMapping("/.well-known/iaca/certificate")
    public ResponseEntity<byte[]> getIacaRootCertificates() {
        try {
            AllCertificatesDataResponseDto roots = keymanagerService.getAllCertificates(Constants.IACA_ROOT, Optional.empty());
            // Keymanager keeps the expiry in UTC
            LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
            String pemBundle = roots == null || roots.getAllCertificates() == null ? "" :
                    Arrays.stream(roots.getAllCertificates())
                            .filter(Objects::nonNull)
                            .filter(root -> root.getCertificateData() != null
                                    && root.getExpiryAt() != null && root.getExpiryAt().isAfter(now))
                            // Newest issued first: a new root can expire before the previous one if the IACA_ROOT
                            // validity in key_policy_def was shortened between them
                            .sorted(Comparator.comparing(CertificateDataResponseDto::getIssuedAt,
                                            Comparator.nullsFirst(Comparator.<LocalDateTime>naturalOrder()))
                                    .thenComparing(CertificateDataResponseDto::getExpiryAt).reversed())
                            .map(root -> root.getCertificateData().strip() + "\n")
                            .collect(Collectors.joining());
            if (pemBundle.isEmpty()) {
                // No root was generated (mosip.certify.mdoc.iaca.enabled is off), or the last one is revoked or expired
                log.warn("IACA root certificate requested, but there is no valid IACA root");
                return ResponseEntity.notFound().build();
            }
            // The Content-Type is set here, not with produces, so every Accept value gets the certificate
            return ResponseEntity.ok().contentType(APPLICATION_X_PEM_FILE)
                    .body(pemBundle.getBytes(StandardCharsets.US_ASCII));
        } catch (RuntimeException e) {
            log.error("Failed to get the IACA root certificate", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }
}
