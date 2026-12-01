package io.mosip.certify.core.spi;

import io.mosip.certify.core.dto.PublicCertificateDTO;

import java.util.Map;
import java.util.Optional;

public interface PublicKeyService {

    Map<String, Object> getJwks();

    /**
     * @return the certificate in the media type negotiated from {@code accept},
     * or empty when none of the RFC 9360 x5u media types is acceptable.
     */
    Optional<PublicCertificateDTO> getCertificate(String applicationId, String referenceId, String accept);
}