package io.mosip.certify.services;

import io.mosip.certify.core.constants.Constants;
import io.mosip.kernel.keymanagerservice.dto.AllCertificatesDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.CertificateDataResponseDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.math.BigInteger;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Logs a warning for every IACA root that keymanager generates while Certify runs. Verifiers trust a root only once
 * they are given it, so an mdoc signed under a root they don't have does not verify.
 * <p>
 * Keymanager generates a root at startup, when a key is revoked with autoGenNewKey, and whenever it generates a
 * Document Signer key while no root is current, for example during mdoc issuance after the root was revoked
 * without a replacement or has expired. The last case happens inside keymanager, so it is detected from the
 * Document Signer certificate an mdoc is signed with: a new root always comes with a new Document Signer key.
 * <p>
 * Each instance remembers the roots it has seen since it started, so with several instances the warning can be
 * logged by more than one of them.
 */
@Slf4j
@Component
public class IacaRootMonitor {

    private final KeymanagerService keymanagerService;

    // The roots already seen, as PEM without whitespace: keymanager formats one certificate with different line breaks
    private final Set<String> knownRoots = new HashSet<>();
    private boolean baselineRecorded;
    private final AtomicReference<BigInteger> lastDocumentSignerSerial = new AtomicReference<>();

    public IacaRootMonitor(KeymanagerService keymanagerService) {
        this.keymanagerService = keymanagerService;
    }

    /**
     * Records the roots keymanager holds now, without a warning. Called at startup, before the root is generated.
     */
    public synchronized void recordCurrentRoots() {
        readRoots().ifPresent(roots -> {
            roots.forEach(root -> knownRoots.add(withoutWhitespace(root.getCertificateData())));
            baselineRecorded = true;
        });
    }

    /**
     * Logs a warning for each root keymanager holds now that was not seen before, and returns those roots. When the
     * roots could not be read at startup, the first successful read only records them.
     *
     * @param occasion when the root was generated, e.g. "at startup", completing "A new IACA root certificate was
     *                 generated ..."
     */
    public synchronized List<CertificateDataResponseDto> warnAboutNewRoots(String occasion) {
        Optional<List<CertificateDataResponseDto>> roots = readRoots();
        if (roots.isEmpty()) {
            return List.of();
        }
        boolean hadRoots = !knownRoots.isEmpty();
        List<CertificateDataResponseDto> newRoots = new ArrayList<>();
        for (CertificateDataResponseDto root : roots.get()) {
            if (knownRoots.add(withoutWhitespace(root.getCertificateData()))) {
                newRoots.add(root);
            }
        }
        if (!baselineRecorded) {
            baselineRecorded = true;
            return List.of();
        }
        for (CertificateDataResponseDto root : newRoots) {
            log.warn("A new IACA root certificate was generated {}{}, valid until {} UTC. Give it to the verifiers as "
                            + "their trust anchor: an mdoc signed with a Document Signer key that this root issued does "
                            + "not verify against an earlier root.",
                    occasion, hadRoots ? " in place of the previous one" : "", root.getExpiryAt());
        }
        return newRoots;
    }

    /**
     * Called with the Document Signer certificate an mdoc is signed with. Keymanager generates a root only together
     * with a Document Signer key, so the roots are read again only when this certificate changes.
     */
    public void checkDocumentSigner(X509Certificate documentSignerCertificate) {
        BigInteger serial = documentSignerCertificate.getSerialNumber();
        if (!serial.equals(lastDocumentSignerSerial.getAndSet(serial))) {
            warnAboutNewRoots("during mdoc issuance");
        }
    }

    /**
     * Null-free root certificates. Empty when they cannot be read: the lookup only feeds a log message, so it must
     * not fail the caller.
     */
    private Optional<List<CertificateDataResponseDto>> readRoots() {
        try {
            AllCertificatesDataResponseDto roots = keymanagerService.getAllCertificates(Constants.IACA_ROOT, Optional.empty());
            if (roots == null || roots.getAllCertificates() == null) {
                return Optional.of(List.of());
            }
            return Optional.of(Arrays.stream(roots.getAllCertificates())
                    .filter(Objects::nonNull)
                    .filter(root -> root.getCertificateData() != null)
                    .toList());
        } catch (RuntimeException e) {
            // Forget the Document Signer certificate, so the next mdoc it signs reads the roots again
            lastDocumentSignerSerial.set(null);
            log.warn("Could not read the IACA root certificates, so a newly generated IACA root may not be reported", e);
            return Optional.empty();
        }
    }

    private static String withoutWhitespace(String pem) {
        return pem.replaceAll("\\s", "");
    }
}
