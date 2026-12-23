package io.mosip.certify.controller;

import io.mosip.certify.utils.KeymanagerError;
import io.mosip.kernel.core.exception.BaseUncheckedException;
import io.mosip.kernel.keymanagerservice.dto.IACACrlResponseDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.ByteArrayInputStream;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.concurrent.TimeUnit;

/**
 * Serves the Certificate Revocation List (CRL) of the ISO/IEC 18013-5 IACA root.
 * <p>
 * The IACA root and Document Signer certificates carry this endpoint's public URL in their CRL Distribution
 * Points extension (mosip.kernel.keymanager.iaca.crl-distribution-url), so a verifier fetches it without an account.
 */
@Slf4j
@RestController
@RequestMapping("/crl")
public class IacaCrlController {

    public static final MediaType APPLICATION_PKIX_CRL = MediaType.parseMediaType("application/pkix-crl");

    private final KeymanagerService keymanagerService;

    // Keymanager replaces the stored CRL once it is this close to its nextUpdate
    @Value("${mosip.kernel.keymanager.iaca.crl.refresh-before-hours:24}")
    private long crlRefreshBeforeHours;

    // The longest a verifier or proxy may keep a cached CRL, so the longest a revocation can stay hidden from it
    @Value("${mosip.certify.mdoc.iaca.crl.max-age-seconds:3600}")
    private long crlMaxAgeSeconds;

    public IacaCrlController(KeymanagerService keymanagerService) {
        this.keymanagerService = keymanagerService;
    }

    /**
     * Returns the current CRL, DER encoded. Keymanager issues a new one when the stored CRL is close to its
     * nextUpdate or a key was revoked since, so a revocation shows on the next request.
     * <p>
     * Cache-Control lets verifiers and proxies keep the CRL for mosip.certify.mdoc.iaca.crl.max-age-seconds, so repeated
     * fetches do not reach the database and keymanager, and concurrent regenerations, which can fail on keymanager's
     * CRL number constraint, are rarer. A cached copy does not show a revocation made since it was fetched.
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
            return ResponseEntity.ok().contentType(APPLICATION_PKIX_CRL).cacheControl(cacheControl(der)).body(der);
        } catch (BaseUncheckedException e) {
            switch (KeymanagerError.of(e)) {
                case NO_KEY_GENERATED:
                    // No IACA root was ever generated (mosip.certify.mdoc.iaca.enabled is off): there is no CRL
                    log.warn("IACA CRL requested, but no IACA root key is generated");
                    return ResponseEntity.notFound().build();
                case NO_SINGLE_CURRENT_KEY:
                    // No IACA root is current: it was revoked without a replacement, or it reached its pre-expiry
                    // period. The next root generation (at startup, or with the next Document Signer key) brings the
                    // CRL back.
                    log.warn("IACA CRL requested, but keymanager finds no single current IACA root: {}", e.getErrorCode());
                    return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build();
                default:
                    break;
            }
            log.error("Failed to get the IACA CRL from keymanager: {}", e.getErrorCode(), e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        } catch (RuntimeException e) {
            log.error("Failed to get the IACA CRL", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    /**
     * public, max-age: mosip.certify.mdoc.iaca.crl.max-age-seconds, or the seconds until the CRL's nextUpdate minus
     * mosip.kernel.keymanager.iaca.crl.refresh-before-hours if that is sooner, at least 0. A CRL without a nextUpdate, or one that cannot be read, gets max-age=0.
     */
    private CacheControl cacheControl(byte[] der) {
        long maxAgeSeconds = 0;
        try {
            X509CRL crl = (X509CRL) CertificateFactory.getInstance("X.509").generateCRL(new ByteArrayInputStream(der));
            if (crl.getNextUpdate() != null) {
                Instant refreshAt = crl.getNextUpdate().toInstant().minus(Duration.ofHours(crlRefreshBeforeHours));
                long secondsToRefresh = Duration.between(Instant.now(), refreshAt).getSeconds();
                maxAgeSeconds = Math.max(0, Math.min(crlMaxAgeSeconds, secondsToRefresh));
            } else {
                log.warn("The IACA CRL has no nextUpdate, so it is served with max-age=0");
            }
        } catch (GeneralSecurityException | RuntimeException e) {
            log.warn("The nextUpdate of the IACA CRL could not be read, so it is served with max-age=0", e);
        }
        return CacheControl.maxAge(maxAgeSeconds, TimeUnit.SECONDS).cachePublic();
    }
}
