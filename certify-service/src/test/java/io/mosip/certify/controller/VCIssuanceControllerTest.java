package io.mosip.certify.controller;

import io.mosip.certify.services.IacaRootMonitor;

import com.fasterxml.jackson.databind.ObjectMapper;
import foundation.identity.jsonld.JsonLDObject;
import io.mosip.certify.api.spi.AuditPlugin;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.constants.VCIErrorConstants;
import io.mosip.certify.core.dto.*;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.config.AppConfig;
import io.mosip.certify.core.spi.VCIssuanceService;
import io.mosip.certify.services.VCICacheService;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.junit4.SpringRunner;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * The controller on its own, with AccessTokenValidationFilter bypassed on purpose.
 *
 * <p>These tests post to {@code /issuance/credential} without the {@code /v1/certify} servlet
 * path, so the request URI does not match {@code mosip.certify.authn.filter-urls} and the filter
 * does not run. Authentication state comes from the mocked {@link ParsedAccessToken} instead.
 * The filter path is covered by {@link VCIssuanceControllerDpopDisabledTest}.
 */
@RunWith(SpringRunner.class)
@WebMvcTest(value = VCIssuanceController.class)
@Import(VCIssuanceControllerTest.ApplicationObjectMapper.class)
public class VCIssuanceControllerTest {

    /**
     * Binds requests with the application's own ObjectMapper, as the running service does, rather
     * than the web slice's default one, so the test reflects production behaviour for unknown fields.
     */
    @TestConfiguration
    static class ApplicationObjectMapper {
        @Bean
        ObjectMapper objectMapper() {
            return new AppConfig(Mockito.mock(KeymanagerService.class), Mockito.mock(IacaRootMonitor.class)).objectMapper();
        }
    }

    ObjectMapper objectMapper = new ObjectMapper();

    @Autowired
    MockMvc mockMvc;

    @MockBean
    AuditPlugin auditWrapper;


    @MockBean
    ParsedAccessToken parsedAccessToken;

    // Its presence is what keeps DPoP enabled for this class, as on a default deployment.
    // VCIssuanceControllerDpopDisabledTest leaves it out to test the disabled mode.
    @MockBean
    io.mosip.certify.dpop.DpopProofValidator dpopProofValidator;

    @MockBean
    VCIssuanceService vcIssuanceService;

    @MockBean
    VCICacheService vciCacheService;

    @Test
    public void getVerifiableCredential_withValidDetails_thenPass() throws Exception {
        CredentialRequest credentialRequest = new CredentialRequest();
        credentialRequest.setProofs(Map.of(ProofType.JWT,List.of("dummy_jwt_proof")));
        credentialRequest.setCredentialConfigId("TestId");

        CredentialResponse credentialResponse = new CredentialResponse<JsonLDObject>();
        CredentialResponse.CredentialWrapper credentialWrapper = new CredentialResponse.CredentialWrapper<JsonLDObject>();
        credentialWrapper.setCredential(new JsonLDObject());
        credentialResponse.setCredentials(List.of(credentialWrapper));
        Mockito.when(vcIssuanceService.getCredential(credentialRequest)).thenReturn(credentialResponse);

        mockMvc.perform(post("/issuance/credential")
                        .content(objectMapper.writeValueAsBytes(credentialRequest))
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.credentials").exists());
    }

    @Test
    public void should_returnUnknownCredentialConfiguration_when_configIdIsNotOffered() throws Exception {
        CredentialRequest credentialRequest = new CredentialRequest();
        credentialRequest.setCredentialConfigId("not-a-real-config");
        credentialRequest.setProofs(Map.of(ProofType.JWT, List.of("dummy_jwt_proof")));
        Mockito.when(vcIssuanceService.getCredential(credentialRequest)).thenThrow(new CertifyException(
                VCIErrorConstants.UNKNOWN_CREDENTIAL_CONFIGURATION,
                "The requested credential configuration is unknown: this credential issuer does not offer the given credential_configuration_id."));

        mockMvc.perform(post("/issuance/credential")
                        .content(objectMapper.writeValueAsBytes(credentialRequest))
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value(VCIErrorConstants.UNKNOWN_CREDENTIAL_CONFIGURATION))
                .andExpect(jsonPath("$.error_description").value(
                        "The requested credential configuration is unknown: this credential issuer does not offer the given credential_configuration_id."));
    }

    @Test
    public void getVerifiableCredential_withInvalidProof_thenFail() throws Exception {
        CredentialRequest credentialRequest = new CredentialRequest();
        credentialRequest.setCredentialConfigId("TestId");

        // proofs are optional at the DTO level; the issuance service rejects them when holder binding is required
        credentialRequest.setProofs(null);
        CertifyException missingProofs = new CertifyException(VCIErrorConstants.INVALID_PROOF, "Proofs are required for this credential configuration.");
        Mockito.when(vcIssuanceService.getCredential(credentialRequest)).thenThrow(missingProofs);
        mockMvc.perform(post("/issuance/credential")
                        .content(objectMapper.writeValueAsBytes(credentialRequest))
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value(VCIErrorConstants.INVALID_PROOF));

        CredentialRequest unsupportedProofRequest = new CredentialRequest();
        unsupportedProofRequest.setCredentialConfigId("TestId");
        unsupportedProofRequest.setProofs(Map.of(ProofType.JWT, List.of("dummy_jwt_proof")));
        CertifyException certifyException = new CertifyException(ErrorConstants.UNSUPPORTED_PROOF_TYPE,"The proof type is not supported.");
        Mockito.when(vcIssuanceService.getCredential(unsupportedProofRequest)).thenThrow(certifyException);
        mockMvc.perform(post("/issuance/credential")
                        .content(objectMapper.writeValueAsBytes(unsupportedProofRequest))
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value(ErrorConstants.UNSUPPORTED_PROOF_TYPE));
    }

    @Test
    public void getVerifiableCredential_withInvalidNonceException_thenFail() throws Exception {
        CredentialDefinition credentialDefinition = new CredentialDefinition();
        credentialDefinition.setType(Arrays.asList("VerifiableCredential", "SampleVerifiableCredential_ldp"));
        credentialDefinition.setContext(Arrays.asList("https://www.w3.org/2018/credentials/v1"));
        CredentialRequest credentialRequest = new CredentialRequest();
        credentialRequest.setCredentialConfigId("TestId");
        credentialRequest.setProofs(Map.of(ProofType.JWT,List.of("dummy_jwt_proof")));

        CertifyException exception = new CertifyException("invalid_nonce", "c_nonce is invalid or expired");
        Mockito.when(vcIssuanceService.getCredential(credentialRequest)).thenThrow(exception);

        mockMvc.perform(post("/issuance/credential")
                        .content(objectMapper.writeValueAsBytes(credentialRequest))
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value(exception.getErrorCode()))
                .andExpect(jsonPath("$.error_description").value(exception.getMessage()));
    }

    @Test
    public void should_ignoreUnknownField_when_requestIsValid() throws Exception {
        CredentialResponse credentialResponse = new CredentialResponse<JsonLDObject>();
        CredentialResponse.CredentialWrapper credentialWrapper = new CredentialResponse.CredentialWrapper<JsonLDObject>();
        credentialWrapper.setCredential(new JsonLDObject());
        credentialResponse.setCredentials(List.of(credentialWrapper));
        Mockito.when(vcIssuanceService.getCredential(Mockito.any())).thenReturn(credentialResponse);

        // OpenID4VCI §8.2: an unrecognised request parameter must be ignored, not rejected.
        String bodyWithUnknownField = "{\"credential_configuration_id\":\"TestId\"," +
                "\"proofs\":{\"jwt\":[\"dummy_jwt_proof\"]}," +
                "\"some_unknown_param\":\"x\"}";

        mockMvc.perform(post("/issuance/credential")
                        .content(bodyWithUnknownField)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.credentials").exists());
        ArgumentCaptor<CredentialRequest> captor = ArgumentCaptor.forClass(CredentialRequest.class);
        Mockito.verify(vcIssuanceService).getCredential(captor.capture());
        CredentialRequest processed = captor.getValue();
        assertEquals("TestId", processed.getCredentialConfigId());
        assertEquals(List.of("dummy_jwt_proof"), processed.getProofs().get(ProofType.JWT));
    }

    @Test
    public void should_passBothIdsAsNullToTheService_when_onlyAnUnknownFieldIsSent() throws Exception {
        Mockito.when(vcIssuanceService.getCredential(Mockito.any())).thenThrow(
                new CertifyException(VCIErrorConstants.INVALID_CREDENTIAL_REQUEST, "credential_configuration_id is required."));
        String body = "{\"proofs\":{\"jwt\":[\"dummy_jwt_proof\"]}," +
                "\"some_unknown_param\":\"x\"}";

        mockMvc.perform(post("/issuance/credential")
                        .content(body)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value(VCIErrorConstants.INVALID_CREDENTIAL_REQUEST))
                .andExpect(jsonPath("$.error_description").value("credential_configuration_id is required."));
        ArgumentCaptor<CredentialRequest> captor = ArgumentCaptor.forClass(CredentialRequest.class);
        Mockito.verify(vcIssuanceService).getCredential(captor.capture());
        assertNull(captor.getValue().getCredentialConfigId());
        assertNull(captor.getValue().getCredentialIdentifier());
        assertEquals(List.of("dummy_jwt_proof"), captor.getValue().getProofs().get(ProofType.JWT));
    }

    @Test
    public void should_returnUnknownCredentialIdentifier_when_onlyCredentialIdentifierIsSent() throws Exception {
        Mockito.when(vcIssuanceService.getCredential(Mockito.any())).thenThrow(
                new CertifyException(VCIErrorConstants.UNKNOWN_CREDENTIAL_IDENTIFIER, "The requested credential identifier is unknown: this credential issuer does not return credential_identifiers in its token response, so credential_configuration_id must be used."));
        String body = "{\"credential_identifier\":\"unknown:1177\"," +
                "\"proofs\":{\"jwt\":[\"dummy_jwt_proof\"]}}";

        mockMvc.perform(post("/issuance/credential")
                        .content(body)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value(VCIErrorConstants.UNKNOWN_CREDENTIAL_IDENTIFIER))
                .andExpect(jsonPath("$.error_description").value("The requested credential identifier is unknown: this credential issuer does not return credential_identifiers in its token response, so credential_configuration_id must be used."));
        ArgumentCaptor<CredentialRequest> captor = ArgumentCaptor.forClass(CredentialRequest.class);
        Mockito.verify(vcIssuanceService).getCredential(captor.capture());
        assertEquals("unknown:1177", captor.getValue().getCredentialIdentifier());
        assertNull(captor.getValue().getCredentialConfigId());
    }

    @Test
    public void should_parseBothFieldsAndReturnTheServiceError_when_bothAreSent() throws Exception {
        Mockito.when(vcIssuanceService.getCredential(Mockito.any())).thenThrow(
                new CertifyException(VCIErrorConstants.INVALID_CREDENTIAL_REQUEST, "credential_identifier and credential_configuration_id must not both be present."));
        String body = "{\"credential_identifier\":\"unknown:1177\"," +
                "\"credential_configuration_id\":\"TestId\"," +
                "\"proofs\":{\"jwt\":[\"dummy_jwt_proof\"]}}";

        mockMvc.perform(post("/issuance/credential")
                        .content(body)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value(VCIErrorConstants.INVALID_CREDENTIAL_REQUEST))
                .andExpect(jsonPath("$.error_description").value("credential_identifier and credential_configuration_id must not both be present."));
        ArgumentCaptor<CredentialRequest> captor = ArgumentCaptor.forClass(CredentialRequest.class);
        Mockito.verify(vcIssuanceService).getCredential(captor.capture());
        assertEquals("unknown:1177", captor.getValue().getCredentialIdentifier());
        assertEquals("TestId", captor.getValue().getCredentialConfigId());
    }

    @Test
    public void should_rejectEmptyProofs_when_unknownFieldPresent() throws Exception {
        // Proofs are optional for a Bearer Credential, so the controller no longer rejects
        // empty proofs itself: the issuance service decides, and answers invalid_proof when one is required.
        // An unknown field must not get in the way of that.
        Mockito.when(vcIssuanceService.getCredential(Mockito.any())).thenThrow(
                new CertifyException(VCIErrorConstants.INVALID_PROOF, "Proofs are required for this credential configuration."));
        String body = "{\"credential_configuration_id\":\"TestId\"," +
                "\"proofs\":{}," +
                "\"some_unknown_param\":\"x\"}";

        mockMvc.perform(post("/issuance/credential")
                        .content(body)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value(VCIErrorConstants.INVALID_PROOF));

        ArgumentCaptor<CredentialRequest> captor = ArgumentCaptor.forClass(CredentialRequest.class);
        Mockito.verify(vcIssuanceService).getCredential(captor.capture());
        assertEquals("TestId", captor.getValue().getCredentialConfigId());
        assertTrue(captor.getValue().getProofs().isEmpty());
    }

    @Test
    public void should_returnInvalidRequest_when_credentialRequestJsonIsMalformed() throws Exception {
        mockMvc.perform(post("/issuance/credential")
                        .content("{invalid-json}")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"))
                .andExpect(jsonPath("$.error_description").value("Malformed JSON syntax error"));
    }
}