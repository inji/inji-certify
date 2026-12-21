package io.mosip.certify.controller;

import io.mosip.kernel.core.exception.BaseUncheckedException;
import io.mosip.kernel.keymanagerservice.constant.KeymanagerErrorConstant;
import io.mosip.kernel.keymanagerservice.dto.IACACrlResponseDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Base64;

/**
 * Serves the Certificate Revocation List (CRL) of the ISO/IEC 18013-5 IACA root.
 * <p>
 * The IACA root and mDL Document Signer certificates carry this endpoint's public URL in their CRL Distribution
 * Points extension (mosip.kernel.keymanager.iaca.crl-distribution-url), so a verifier fetches it without an account.
 */
@Slf4j
@RestController
@RequestMapping("/crl")
public class IacaCrlController {

    public static final MediaType APPLICATION_PKIX_CRL = MediaType.parseMediaType("application/pkix-crl");

    private final KeymanagerService keymanagerService;

    public IacaCrlController(KeymanagerService keymanagerService) {
        this.keymanagerService = keymanagerService;
    }

    /**
     * Returns the current CRL, DER encoded. Keymanager issues a new one when the stored CRL is close to its
     * nextUpdate or a key was revoked since, so a revocation shows on the next request.
     * <p>
     * A failure is answered with a bare status and no body: the caller expects a CRL file, not Certify's JSON
     * error wrapper, which the exception advice sends with status 200.
     */
    @GetMapping("/iaca.crl")
    public ResponseEntity<byte[]> getIacaCrl() {
        try {
            IACACrlResponseDto crl = keymanagerService.getIACACrl();
            // Keymanager returns the DER bytes as unpadded URL-safe base64
            byte[] der = Base64.getUrlDecoder().decode(crl.getCrl());
            // The Content-Type is set here, not with produces, so every Accept value gets the CRL
            return ResponseEntity.ok().contentType(APPLICATION_PKIX_CRL).body(der);
        } catch (BaseUncheckedException e) {
            if (KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorCode().equals(e.getErrorCode())) {
                // No IACA root was ever generated (mosip.certify.mdoc.iaca.enabled is off): there is no CRL
                log.warn("IACA CRL requested, but no IACA root key is generated");
                return ResponseEntity.notFound().build();
            }
            if (KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode().equals(e.getErrorCode())) {
                // No IACA root is current: it was revoked without a replacement, or it reached its pre-expiry period.
                // The next root generation (at startup, or with the next Document Signer key) brings the CRL back.
                log.warn("IACA CRL requested, but keymanager finds no single current IACA root: {}", e.getErrorCode());
                return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build();
            }
            log.error("Failed to get the IACA CRL from keymanager: {}", e.getErrorCode(), e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        } catch (RuntimeException e) {
            log.error("Failed to get the IACA CRL", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }
}
