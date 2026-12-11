package io.mosip.certify.core.spi;

import io.mosip.certify.core.dto.PublicCertificateDTO;

import java.util.Map;
import java.util.Optional;

public interface PublicKeyService {

    Map<String, Object> getJwks();

    /**
     * @return true when {@code accept} allows one of the RFC 9360 x5u media types.
     */
    boolean isSupportedAccept(String accept);

    /**
     * Read-only: never creates a key. Only the app/ref pairs Certify signs with are served.
     *
     * @param thumbprint base64url SHA-256 of the certificate to serve (the x5t in the QR), or null
     * for the key Certify currently signs with
     * @return the certificate in the media type negotiated from {@code accept},
     * or empty when the pair is not a signing key or has no matching valid certificate.
     */
    Optional<PublicCertificateDTO> getCertificate(String applicationId, String referenceId, String thumbprint, String accept);

    /**
     * @return the thumbprint of the certificate Certify currently signs QRs with for this pair,
     * or empty when the key does not exist yet.
     */
    Optional<String> getSigningCertificateThumbprint(String applicationId, String referenceId);
}