package io.mosip.certify.utils;

import io.mosip.certify.core.constants.VCFormats;
import io.mosip.certify.core.dto.CredentialConfigurationSupported;
import io.mosip.certify.core.dto.CredentialRequest;
import io.mosip.certify.core.dto.ProofType;
import org.junit.Test;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class VCIssuanceUtilTest {

    private CredentialConfigurationSupported config(String format, List<String> bindingMethods, Map<String, Object> proofTypes) {
        CredentialConfigurationSupported config = new CredentialConfigurationSupported();
        config.setFormat(format);
        config.setCryptographicBindingMethodsSupported(bindingMethods);
        config.setProofTypesSupported(proofTypes);
        return config;
    }

    private static final Map<String, Object> JWT_PROOF_TYPES =
            Map.of("jwt", Map.of("proof_signing_alg_values_supported", List.of("ES256")));

    @Test
    public void should_requireProof_when_bindingMethodsAndProofTypesPresent() {
        assertTrue(VCIssuanceUtil.requiresProof(config(VCFormats.LDP_VC, List.of("did:jwk"), JWT_PROOF_TYPES)));
    }

    @Test
    public void should_notRequireProof_when_bindingMethodsAndProofTypesAbsentOrEmpty() {
        assertFalse(VCIssuanceUtil.requiresProof(config(VCFormats.LDP_VC, null, null)));
        assertFalse(VCIssuanceUtil.requiresProof(config(VCFormats.DC_SD_JWT, List.of(), Collections.emptyMap())));
    }

    /**
     * The API never stores only one of the two attributes, but a row edited to declare only one still
     * requires a proof rather than being treated as a Bearer Credential.
     */
    @Test
    public void should_requireProof_when_onlyOneOfBindingMethodsAndProofTypesPresent() {
        assertTrue(VCIssuanceUtil.requiresProof(config(VCFormats.LDP_VC, null, JWT_PROOF_TYPES)));
        assertTrue(VCIssuanceUtil.requiresProof(config(VCFormats.DC_SD_JWT, List.of(), JWT_PROOF_TYPES)));
        assertTrue(VCIssuanceUtil.requiresProof(config(VCFormats.LDP_VC, List.of("did:jwk"), null)));
        assertTrue(VCIssuanceUtil.requiresProof(config(VCFormats.DC_SD_JWT, List.of("did:jwk"), Collections.emptyMap())));
    }

    @Test
    public void should_requireProof_when_msoMdocHasNoBindingMetadata() {
        assertTrue(VCIssuanceUtil.requiresProof(config(VCFormats.MSO_MDOC, null, null)));
    }

    @Test
    public void should_reportNoProofs_when_noProofCarried() {
        assertFalse(VCIssuanceUtil.hasProofs(request(null)));
        assertFalse(VCIssuanceUtil.hasProofs(request(Collections.emptyMap())));
        assertFalse(VCIssuanceUtil.hasProofs(request(Map.of(ProofType.JWT, List.of()))));
    }

    @Test
    public void should_reportProofs_when_proofCarried() {
        assertTrue(VCIssuanceUtil.hasProofs(request(Map.of(ProofType.JWT, List.of("proof")))));
    }

    private static CredentialRequest request(Map<ProofType, List<String>> proofs) {
        CredentialRequest request = new CredentialRequest();
        request.setProofs(proofs);
        return request;
    }
}
