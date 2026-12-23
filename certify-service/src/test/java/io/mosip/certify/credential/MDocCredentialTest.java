package io.mosip.certify.credential;

import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import io.mosip.kernel.signature.service.CoseSignatureService;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.mosip.certify.api.dto.VCResult;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.constants.VCFormats;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.utils.MDocProcessor;
import io.mosip.certify.vcformatters.VCFormatter;
import io.mosip.kernel.signature.service.SignatureService;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.MockitoJUnitRunner;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.*;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * Comprehensive tests for MDocCredential
 * Tests cover:
 * - Format handling
 * - Credential creation workflow
 * - Proof generation with COSE signing
 * - Error handling and edge cases
 * - ISO 18013-5 compliance
 */
@RunWith(MockitoJUnitRunner.class)
public class MDocCredentialTest {

    private MDocCredential mDocCredential;

    @Mock
    private VCFormatter vcFormatter;

    @Mock
    private SignatureService signatureService;

    @Mock
    private ObjectMapper objectMapper;

    @Mock
    private MDocProcessor mDocProcessor;

    @Before
    public void setUp() {
        mDocCredential = new MDocCredential(vcFormatter, signatureService, mock(CoseSignatureService.class),
                mock(KeymanagerService.class), objectMapper, mDocProcessor);
        ReflectionTestUtils.setField(mDocCredential, "mdocIacaEnabled", true);
    }

    // ==================== Format Handling Tests ====================

    @Test
    public void should_returnTrue_when_canHandleMsoMdoc() {
        assertTrue("Should handle MSO_MDOC format",
                mDocCredential.canHandle(VCFormats.MSO_MDOC));
    }

    @Test
    public void should_returnFalse_when_canHandleOtherFormat() {
        assertFalse("Should not handle ldp_vc", mDocCredential.canHandle(VCFormats.LDP_VC));
        assertFalse("Should not handle dc+sd-jwt", mDocCredential.canHandle(VCFormats.DC_SD_JWT));
        assertFalse("Should not handle null", mDocCredential.canHandle(null));
    }

    // ==================== Credential Creation Tests ====================

    @Test
    public void should_createCredential_when_validInputProvided() throws Exception {
        String templateName = "mDocTemplate";
        Map<String, Object> templateParams = new HashMap<>();
        templateParams.put("name", "John Doe");
        templateParams.put("age", 30);
        templateParams.put("didUrl", "https://issuer.example.com");

        String templatedJSON = "{\"docType\":\"org.iso.18013.5.1.mDL\",\"nameSpaces\":{}}";
        Map<String, Object> finalMDoc = new HashMap<>();
        finalMDoc.put("_docType", "org.iso.18013.5.1.mDL");
        finalMDoc.put("nameSpaces", new HashMap<>());
        String expectedResult = "{\"_docType\":\"org.iso.18013.5.1.mDL\",\"nameSpaces\":{}}";

        when(vcFormatter.format(templateParams)).thenReturn(templatedJSON);
        when(mDocProcessor.processTemplatedJson(eq(templatedJSON), eq(templateParams), any())).thenReturn(finalMDoc);
        when(vcFormatter.getAppID(templateName)).thenReturn("CERTIFY_ISO_MDL");
        when(vcFormatter.getDocType(templateName)).thenReturn("org.iso.18013.5.1.mDL");
        when(objectMapper.writeValueAsString(finalMDoc)).thenReturn(expectedResult);

        String result = mDocCredential.createCredential(templateParams, templateName);

        assertNotNull("Result should not be null", result);
        assertEquals("Result should match expected JSON", expectedResult, result);

        verify(vcFormatter).format(templateParams);
        verify(mDocProcessor).processTemplatedJson(eq(templatedJSON), eq(templateParams), any());
        verify(objectMapper).writeValueAsString(finalMDoc);
    }

    @Test
    public void should_createCredential_when_complexTemplateProvided() throws Exception {
        String templateName = "complexTemplate";
        Map<String, Object> templateParams = new HashMap<>();
        templateParams.put("familyName", "Doe");
        templateParams.put("givenName", "John");
        templateParams.put("birthDate", "1990-08-25");

        String templatedJSON = "{\"docType\":\"org.iso.18013.5.1.mDL\",\"nameSpaces\":{\"org.iso.18013.5.1\":[]}}";
        Map<String, Object> finalMDoc = new HashMap<>();
        finalMDoc.put("_docType", "org.iso.18013.5.1.mDL");
        Map<String, Object> nameSpaces = new HashMap<>();
        nameSpaces.put("org.iso.18013.5.1", new ArrayList<>());
        finalMDoc.put("nameSpaces", nameSpaces);

        when(vcFormatter.format(templateParams)).thenReturn(templatedJSON);
        when(mDocProcessor.processTemplatedJson(eq(templatedJSON), eq(templateParams), any())).thenReturn(finalMDoc);
        when(vcFormatter.getAppID(templateName)).thenReturn("CERTIFY_ISO_MDL");
        when(vcFormatter.getDocType(templateName)).thenReturn("org.iso.18013.5.1.mDL");
        when(objectMapper.writeValueAsString(finalMDoc)).thenReturn("{}");

        String result = mDocCredential.createCredential(templateParams, templateName);

        assertNotNull("Result should not be null", result);
        verify(mDocProcessor).processTemplatedJson(eq(templatedJSON), eq(templateParams), any());
    }

    @Test
    public void should_rejectAnMdl_when_iacaIsDisabled() {
        // an mDL configuration stored before Add and Update checked the IACA flag, e.g. seeded by certify_init.sql
        ReflectionTestUtils.setField(mDocCredential, "mdocIacaEnabled", false);
        String templateName = "mDocTemplate";
        when(vcFormatter.getDocType(templateName)).thenReturn("org.iso.18013.5.1.mDL");

        CertifyException exception = assertThrows(CertifyException.class,
                () -> mDocCredential.createCredential(new HashMap<>(), templateName));

        assertEquals(ErrorConstants.MDOC_CREATION_FAILED, exception.getErrorCode());
        assertEquals("Failed to create mDoc credential: the issuer is not set up to sign this credential with its IACA Document Signer key",
                exception.getMessage());
        verify(vcFormatter, never()).format(anyMap());
        verifyNoInteractions(mDocProcessor);
    }

    @Test
    public void should_rejectAPhotoIdOnAnotherKey_when_iacaIsDisabled() {
        // like the mDL, a Photo ID needs the IACA root whatever key its configuration names
        ReflectionTestUtils.setField(mDocCredential, "mdocIacaEnabled", false);
        String templateName = "PhotoIDCredential";
        when(vcFormatter.getAppID(templateName)).thenReturn("CERTIFY_VC_SIGN_EC_R1");
        when(vcFormatter.getDocType(templateName)).thenReturn("org.iso.23220.photoid.1");

        CertifyException exception = assertThrows(CertifyException.class,
                () -> mDocCredential.createCredential(new HashMap<>(), templateName));

        assertEquals(ErrorConstants.MDOC_CREATION_FAILED, exception.getErrorCode());
        assertEquals("Failed to create mDoc credential: the issuer is not set up to sign this credential with its IACA Document Signer key",
                exception.getMessage());
        verify(vcFormatter, never()).format(anyMap());
        verifyNoInteractions(mDocProcessor);
    }

    @Test
    public void should_rejectAnMdocOnTheDocumentSignerKey_when_iacaIsDisabled() {
        // any mdoc on the Document Signer key: the IACA root issues its certificate
        ReflectionTestUtils.setField(mDocCredential, "mdocIacaEnabled", false);
        String templateName = "customTemplate";
        when(vcFormatter.getAppID(templateName)).thenReturn("CERTIFY_ISO_MDL");

        CertifyException exception = assertThrows(CertifyException.class,
                () -> mDocCredential.createCredential(new HashMap<>(), templateName));

        assertEquals(ErrorConstants.MDOC_CREATION_FAILED, exception.getErrorCode());
        assertEquals("Failed to create mDoc credential: the issuer is not set up to sign this credential with its IACA Document Signer key",
                exception.getMessage());
        verify(vcFormatter, never()).format(anyMap());
        verifyNoInteractions(mDocProcessor);
    }

    @Test
    public void should_rejectAnMdlOrPhotoIdOnAnotherKey_when_iacaIsEnabled() {
        // a stored configuration that the upgrade script did not move and Add and Update never checked
        for (String docType : List.of("org.iso.18013.5.1.mDL", "org.iso.23220.photoid.1")) {
            String templateName = "stored-" + docType;
            when(vcFormatter.getAppID(templateName)).thenReturn("CERTIFY_VC_SIGN_ED25519");
            when(vcFormatter.getDocType(templateName)).thenReturn(docType);

            CertifyException exception = assertThrows(docType, CertifyException.class,
                    () -> mDocCredential.createCredential(new HashMap<>(), templateName));

            assertEquals(ErrorConstants.MDOC_CREATION_FAILED, exception.getErrorCode());
            assertEquals("Failed to create mDoc credential: the issuer is not set up to sign this credential with its IACA Document Signer key",
                    exception.getMessage());
        }
        verify(vcFormatter, never()).format(anyMap());
        verifyNoInteractions(mDocProcessor);
    }

    @Test
    public void should_createAnotherMdoc_when_iacaIsDisabled() throws Exception {
        // an mdoc other than the mDL and the Photo ID, on another key than the Document Signer key, does not need it
        ReflectionTestUtils.setField(mDocCredential, "mdocIacaEnabled", false);
        String templateName = "customTemplate";
        Map<String, Object> templateParams = new HashMap<>();
        String templatedJSON = "{\"docType\":\"org.example.custom.document\",\"nameSpaces\":{}}";
        Map<String, Object> finalMDoc = new HashMap<>();
        finalMDoc.put("_docType", "org.example.custom.document");

        when(vcFormatter.format(templateParams)).thenReturn(templatedJSON);
        when(mDocProcessor.processTemplatedJson(eq(templatedJSON), eq(templateParams), any())).thenReturn(finalMDoc);
        when(vcFormatter.getDocType(templateName)).thenReturn("org.example.custom.document");
        when(vcFormatter.getAppID(templateName)).thenReturn("CERTIFY_VC_SIGN_EC_R1");
        when(objectMapper.writeValueAsString(finalMDoc)).thenReturn("{}");

        assertEquals("{}", mDocCredential.createCredential(templateParams, templateName));
    }

    @Test(expected = CertifyException.class)
    public void should_throwException_when_formatterFails() {
        String templateName = "badTemplate";
        Map<String, Object> templateParams = new HashMap<>();

        when(vcFormatter.format(templateParams))
                .thenThrow(new RuntimeException("Formatting failed"));

        mDocCredential.createCredential(templateParams, templateName);
    }

    @Test
    public void should_keepTemplateProcessingErrorCode_when_processorRejectsTemplate() {
        Map<String, Object> templateParams = new HashMap<>();
        String templatedJSON = "{\"docType\":\"org.iso.18013.5.1.mDL\"}";

        when(vcFormatter.format(templateParams)).thenReturn(templatedJSON);
        when(mDocProcessor.processTemplatedJson(eq(templatedJSON), eq(templateParams), any()))
                .thenThrow(new CertifyException(ErrorConstants.MDOC_TEMPLATE_PROCESSING_FAILED, "literal validityInfo date"));

        CertifyException exception = assertThrows(CertifyException.class,
                () -> mDocCredential.createCredential(templateParams, "mDocTemplate"));
        assertEquals(ErrorConstants.MDOC_TEMPLATE_PROCESSING_FAILED, exception.getErrorCode());
    }

    @Test
    public void should_throwMdocCreationFailed_when_processingFails() {
        Map<String, Object> templateParams = new HashMap<>();
        String templatedJSON = "{\"docType\":\"org.iso.18013.5.1.mDL\"}";

        when(vcFormatter.format(templateParams)).thenReturn(templatedJSON);
        when(mDocProcessor.processTemplatedJson(eq(templatedJSON), eq(templateParams), any()))
                .thenThrow(new RuntimeException("Processing failed"));

        CertifyException exception = assertThrows(CertifyException.class,
                () -> mDocCredential.createCredential(templateParams, "mDocTemplate"));
        assertEquals(ErrorConstants.MDOC_CREATION_FAILED, exception.getErrorCode());
    }

    @Test
    public void should_passTheSigningCertificateNotBefore_when_credentialIsCreated() throws Exception {
        String templateName = "mDocTemplate";
        Map<String, Object> templateParams = new HashMap<>();
        String templatedJSON = "{\"docType\":\"org.iso.18013.5.1.mDL\",\"nameSpaces\":{}}";
        ZonedDateTime certificateNotBefore = ZonedDateTime.of(2026, 7, 20, 8, 30, 15, 0, ZoneOffset.UTC);
        Map<String, Object> finalMDoc = new HashMap<>();

        when(vcFormatter.format(templateParams)).thenReturn(templatedJSON);
        when(vcFormatter.getAppID(templateName)).thenReturn("CERTIFY_VC_SIGN_EC_R1");
        when(vcFormatter.getRefID(templateName)).thenReturn("EC_SECP256R1_SIGN");
        when(mDocProcessor.signingCertificateNotBefore("CERTIFY_VC_SIGN_EC_R1", "EC_SECP256R1_SIGN"))
                .thenReturn(certificateNotBefore);
        when(mDocProcessor.processTemplatedJson(templatedJSON, templateParams, certificateNotBefore)).thenReturn(finalMDoc);
        when(objectMapper.writeValueAsString(finalMDoc)).thenReturn("{}");

        assertEquals("{}", mDocCredential.createCredential(templateParams, templateName));
        verify(mDocProcessor).processTemplatedJson(templatedJSON, templateParams, certificateNotBefore);
    }

    @Test
    public void should_reject_when_renderedDocTypeIsNotTheConfiguredOne() throws Exception {
        String templateName = "mDocTemplate";
        Map<String, Object> templateParams = new HashMap<>();
        String templatedJSON = "{\"docType\":\"org.example.custom.document\",\"nameSpaces\":{}}";
        Map<String, Object> finalMDoc = new HashMap<>();
        finalMDoc.put("_docType", "org.example.custom.document");

        when(vcFormatter.format(templateParams)).thenReturn(templatedJSON);
        when(mDocProcessor.processTemplatedJson(eq(templatedJSON), eq(templateParams), any())).thenReturn(finalMDoc);
        when(vcFormatter.getAppID(templateName)).thenReturn("CERTIFY_ISO_MDL");
        when(vcFormatter.getDocType(templateName)).thenReturn("org.iso.18013.5.1.mDL");

        CertifyException exception = assertThrows(CertifyException.class,
                () -> mDocCredential.createCredential(templateParams, templateName));

        assertEquals("mdoc_template_processing_failed", exception.getErrorCode());
        assertEquals("The rendered docType must be the configured doctype, org.iso.18013.5.1.mDL.", exception.getMessage());
        verify(objectMapper, never()).writeValueAsString(any());
    }

    @Test(expected = CertifyException.class)
    public void should_throwException_when_jsonSerializationFails() throws Exception {
        String templateName = "mDocTemplate";
        Map<String, Object> templateParams = new HashMap<>();
        String templatedJSON = "{\"docType\":\"org.iso.18013.5.1.mDL\"}";
        Map<String, Object> finalMDoc = new HashMap<>();

        when(vcFormatter.format(templateParams)).thenReturn(templatedJSON);
        when(mDocProcessor.processTemplatedJson(eq(templatedJSON), eq(templateParams), any())).thenReturn(finalMDoc);
        when(objectMapper.writeValueAsString(finalMDoc))
                .thenThrow(new RuntimeException("Serialization failed"));

        mDocCredential.createCredential(templateParams, templateName);
    }

    // ==================== Proof Generation Tests ====================

    @Test
    public void should_generateCorrectVCResult_when_addProofCalled() throws Exception {
        String vcToSign = "{\"_docType\":\"org.iso.18013.5.1.mDL\",\"nameSpaces\":{}}";
        String appID = "testApp";
        String refID = "testRef";
        String signAlgorithm = "ES256";
        String didUrl = "https://example.com/did";

        Map<String, Object> mDocJson = createTestMDocJson();
        Map<String, Object> saltedNamespaces = createTestSaltedNamespaces();
        Map<String, Object> taggedNamespaces = createTestTaggedNamespaces();
        Map<String, Object> mso = createTestMSO();
        byte[] signedMSO = new byte[]{1, 2, 3, 4};
        Map<String, Object> issuerSigned = createTestIssuerSigned();
        byte[] cborIssuerSigned = new byte[]{5, 6, 7, 8};

        try (MockedStatic<MDocProcessor> mockedStatic = mockStatic(MDocProcessor.class)) {
            when(objectMapper.readValue(vcToSign, Map.class)).thenReturn(mDocJson);
            when(mDocProcessor.getDigestAlgorithm()).thenReturn("SHA-384");
            mockedStatic.when(() -> MDocProcessor.addRandomSalts(mDocJson)).thenReturn(saltedNamespaces);
            mockedStatic.when(() -> MDocProcessor.calculateDigests(any(), eq(saltedNamespaces), any(), any()))
                    .thenReturn(taggedNamespaces);
            when(mDocProcessor.createMobileSecurityObject(eq(mDocJson), any(), any()))
                    .thenReturn(mso);
            when(mDocProcessor.signMSO(mso, appID, refID, signAlgorithm))
                    .thenReturn(signedMSO);
            mockedStatic.when(() -> MDocProcessor.createIssuerSignedStructure(taggedNamespaces, signedMSO))
                    .thenReturn(issuerSigned);
            mockedStatic.when(() -> MDocProcessor.encodeToCBOR(any()))
                    .thenReturn(cborIssuerSigned);

            VCResult<?> result = mDocCredential.addProof(
                    vcToSign, null, signAlgorithm, appID, refID, didUrl, "Ed25519Signature2020"
            );

            assertNotNull("Result should not be null", result);
            assertEquals("Format should be MSO_MDOC", VCFormats.MSO_MDOC, result.getFormat());
            assertNotNull("Credential should not be null", result.getCredential());
            assertTrue("Credential should be a String", result.getCredential() instanceof String);

            verify(mDocProcessor).signMSO(mso, appID, refID, signAlgorithm);
            // The algorithm is read once, and both the value digests and the MSO get it
            verify(mDocProcessor, times(1)).getDigestAlgorithm();
            mockedStatic.verify(() -> MDocProcessor.calculateDigests(any(), eq(saltedNamespaces), any(), eq("SHA-384")));
            verify(mDocProcessor).createMobileSecurityObject(eq(mDocJson), any(), eq("SHA-384"));
            // Issuer signed is CBOR encoded and base64 url encoded
            mockedStatic.verify(() -> MDocProcessor.encodeToCBOR(issuerSigned));
            byte[] decodedMdoc = Base64.getUrlDecoder().decode(result.getCredential().toString());
            assertArrayEquals(decodedMdoc, cborIssuerSigned);
        }
    }

    @Test
    public void should_failProof_when_signedIsOutsideTheCertificateInTheMsoHeader() throws Exception {
        String vcToSign = "{\"_docType\":\"org.iso.18013.5.1.mDL\"}";
        Map<String, Object> mDocJson = createTestMDocJson();
        Map<String, Object> saltedNamespaces = createTestSaltedNamespaces();
        Map<String, Object> taggedNamespaces = createTestTaggedNamespaces();
        Map<String, Object> mso = createTestMSO();
        byte[] signedMSO = new byte[]{1, 2, 3, 4};

        try (MockedStatic<MDocProcessor> mockedStatic = mockStatic(MDocProcessor.class)) {
            when(objectMapper.readValue(vcToSign, Map.class)).thenReturn(mDocJson);
            mockedStatic.when(() -> MDocProcessor.addRandomSalts(mDocJson)).thenReturn(saltedNamespaces);
            mockedStatic.when(() -> MDocProcessor.calculateDigests(any(), eq(saltedNamespaces), any(), any()))
                    .thenReturn(taggedNamespaces);
            when(mDocProcessor.createMobileSecurityObject(eq(mDocJson), any(), any())).thenReturn(mso);
            when(mDocProcessor.signMSO(mso, "appId", "refId", "ES256")).thenReturn(signedMSO);
            mockedStatic.when(() -> MDocProcessor.requireSignedWithinCertificate(mso, signedMSO))
                    .thenThrow(new IllegalStateException("signed is outside the certificate's validity"));

            CertifyException exception = assertThrows(CertifyException.class, () -> mDocCredential.addProof(
                    vcToSign, null, "ES256", "appId", "refId", "https://example.com/did", null));

            assertEquals("MDOC_PROOF_FAILED", exception.getErrorCode());
            mockedStatic.verify(() -> MDocProcessor.createIssuerSignedStructure(any(), any()), never());
        }
    }

    @Test
    public void should_returnBase64UrlEncodedCredential_when_addProofCalled() throws Exception {
        String vcToSign = "{\"_docType\":\"org.iso.18013.5.1.mDL\"}";
        Map<String, Object> mDocJson = createTestMDocJson();
        Map<String, Object> saltedNamespaces = createTestSaltedNamespaces();
        Map<String, Object> taggedNamespaces = createTestTaggedNamespaces();
        Map<String, Object> mso = createTestMSO();
        byte[] signedMSO = new byte[]{1, 2, 3};
        Map<String, Object> issuerSigned = createTestIssuerSigned();
        byte[] cborIssuerSigned = "test data for base64url encoding".getBytes();

        try (MockedStatic<MDocProcessor> mockedStatic = mockStatic(MDocProcessor.class)) {
            when(objectMapper.readValue(vcToSign, Map.class)).thenReturn(mDocJson);
            mockedStatic.when(() -> MDocProcessor.addRandomSalts(mDocJson)).thenReturn(saltedNamespaces);
            mockedStatic.when(() -> MDocProcessor.calculateDigests(any(), eq(saltedNamespaces), any(), any()))
                    .thenReturn(taggedNamespaces);
            when(mDocProcessor.createMobileSecurityObject(eq(mDocJson), any(), any())).thenReturn(mso);
            when(mDocProcessor.signMSO(eq(mso), anyString(), anyString(), anyString()))
                    .thenReturn(signedMSO);
            mockedStatic.when(() -> MDocProcessor.createIssuerSignedStructure(any(), any()))
                    .thenReturn(issuerSigned);
            mockedStatic.when(() -> MDocProcessor.encodeToCBOR(any())).thenReturn(cborIssuerSigned);

            VCResult<?> result = mDocCredential.addProof(
                    vcToSign, null, "ES256", "appID", "refID", "https://example.com/did", "Ed25519Signature2020"
            );

            assertNotNull("Credential should not be null", result.getCredential());
            String credential = (String) result.getCredential();

            // Verify it's Base64 URL encoded (no +, /, or = padding)
            assertFalse("Should not contain +", credential.contains("+"));
            assertFalse("Should not contain /", credential.contains("/"));
            assertFalse("Should not contain = padding", credential.contains("="));
        }
    }

    @Test
    public void should_handleDifferentSignatureAlgorithms_when_addProofCalled() throws Exception {
        String vcToSign = "{\"_docType\":\"org.iso.18013.5.1.mDL\"}";
        String[] algorithms = {"ES256", "ES384", "ES512"};

        for (String algorithm : algorithms) {
            Map<String, Object> mDocJson = createTestMDocJson();
            Map<String, Object> saltedNamespaces = createTestSaltedNamespaces();
            Map<String, Object> taggedNamespaces = createTestTaggedNamespaces();
            Map<String, Object> mso = createTestMSO();
            byte[] signedMSO = new byte[]{1, 2, 3};
            Map<String, Object> issuerSigned = createTestIssuerSigned();
            byte[] cborIssuerSigned = new byte[]{4, 5, 6};

            try (MockedStatic<MDocProcessor> mockedStatic = mockStatic(MDocProcessor.class)) {
                when(objectMapper.readValue(vcToSign, Map.class)).thenReturn(mDocJson);
                mockedStatic.when(() -> MDocProcessor.addRandomSalts(mDocJson)).thenReturn(saltedNamespaces);
                mockedStatic.when(() -> MDocProcessor.calculateDigests(any(), eq(saltedNamespaces), any(), any()))
                        .thenReturn(taggedNamespaces);
                when(mDocProcessor.createMobileSecurityObject(eq(mDocJson), any(), any())).thenReturn(mso);
                when(mDocProcessor.signMSO(eq(mso), anyString(), anyString(), eq(algorithm)))
                        .thenReturn(signedMSO);
                mockedStatic.when(() -> MDocProcessor.createIssuerSignedStructure(any(), any()))
                        .thenReturn(issuerSigned);
                mockedStatic.when(() -> MDocProcessor.encodeToCBOR(any())).thenReturn(cborIssuerSigned);

                VCResult<?> result = mDocCredential.addProof(
                        vcToSign, null, algorithm, "appID", "refID", "https://example.com/did", "Ed25519Signature2020"
                );

                assertNotNull("Result should not be null for " + algorithm, result);
                assertEquals("Format should be MSO_MDOC", VCFormats.MSO_MDOC, result.getFormat());
            }
        }
    }

    @Test
    public void should_handleNullHeaders_when_addProofCalled() throws Exception {
        String vcToSign = "{\"_docType\":\"org.iso.18013.5.1.mDL\"}";
        Map<String, Object> mDocJson = createTestMDocJson();
        Map<String, Object> saltedNamespaces = createTestSaltedNamespaces();
        Map<String, Object> taggedNamespaces = createTestTaggedNamespaces();
        Map<String, Object> mso = createTestMSO();
        byte[] signedMSO = new byte[]{1, 2, 3};
        Map<String, Object> issuerSigned = createTestIssuerSigned();
        byte[] cborIssuerSigned = new byte[]{4, 5, 6};

        try (MockedStatic<MDocProcessor> mockedStatic = mockStatic(MDocProcessor.class)) {
            when(objectMapper.readValue(vcToSign, Map.class)).thenReturn(mDocJson);
            mockedStatic.when(() -> MDocProcessor.addRandomSalts(mDocJson)).thenReturn(saltedNamespaces);
            mockedStatic.when(() -> MDocProcessor.calculateDigests(any(), eq(saltedNamespaces), any(), any()))
                    .thenReturn(taggedNamespaces);
            when(mDocProcessor.createMobileSecurityObject(eq(mDocJson), any(), any())).thenReturn(mso);
            when(mDocProcessor.signMSO(eq(mso), anyString(), anyString(), anyString()))
                    .thenReturn(signedMSO);
            mockedStatic.when(() -> MDocProcessor.createIssuerSignedStructure(any(), any()))
                    .thenReturn(issuerSigned);
            mockedStatic.when(() -> MDocProcessor.encodeToCBOR(any())).thenReturn(cborIssuerSigned);

            VCResult<?> result = mDocCredential.addProof(
                    vcToSign, null, "ES256", "appID", "refID", "https://example.com/did", "Ed25519Signature2020"
            );

            assertNotNull("Result should not be null", result);
            assertEquals("Format should be MSO_MDOC", VCFormats.MSO_MDOC, result.getFormat());
        }
    }

    // ==================== Error Handling Tests ====================

    @Test(expected = CertifyException.class)
    public void should_throwException_when_jsonParsingFails() throws Exception {
        String vcToSign = "invalid json";
        String appID = "testApp";
        String refID = "testRef";

        when(objectMapper.readValue(vcToSign, Map.class))
                .thenThrow(new RuntimeException("JSON parsing failed"));

        mDocCredential.addProof(
                vcToSign, null, "ES256", appID, refID, "https://example.com/did", "Ed25519Signature2020"
        );
    }

    @Test(expected = CertifyException.class)
    public void should_throwException_when_saltingFails() throws Exception {
        String vcToSign = "{\"_docType\":\"org.iso.18013.5.1.mDL\"}";
        Map<String, Object> mDocJson = createTestMDocJson();

        try (MockedStatic<MDocProcessor> mockedStatic = mockStatic(MDocProcessor.class)) {
            when(objectMapper.readValue(vcToSign, Map.class)).thenReturn(mDocJson);
            mockedStatic.when(() -> MDocProcessor.addRandomSalts(mDocJson))
                    .thenThrow(new RuntimeException("Salting failed"));

            mDocCredential.addProof(
                    vcToSign, null, "ES256", "appID", "refID", "https://example.com/did", "Ed25519Signature2020"
            );
        }
    }

    @Test(expected = CertifyException.class)
    public void should_throwException_when_digestCalculationFails() throws Exception {
        String vcToSign = "{\"_docType\":\"org.iso.18013.5.1.mDL\"}";
        Map<String, Object> mDocJson = createTestMDocJson();
        Map<String, Object> saltedNamespaces = createTestSaltedNamespaces();

        try (MockedStatic<MDocProcessor> mockedStatic = mockStatic(MDocProcessor.class)) {
            when(objectMapper.readValue(vcToSign, Map.class)).thenReturn(mDocJson);
            mockedStatic.when(() -> MDocProcessor.addRandomSalts(mDocJson)).thenReturn(saltedNamespaces);
            mockedStatic.when(() -> MDocProcessor.calculateDigests(any(), eq(saltedNamespaces), any(), any()))
                    .thenThrow(new RuntimeException("Digest calculation failed"));

            mDocCredential.addProof(
                    vcToSign, null, "ES256", "appID", "refID", "https://example.com/did", "Ed25519Signature2020"
            );
        }
    }

    @Test(expected = CertifyException.class)
    public void should_throwException_when_msoCreationFails() throws Exception {
        String vcToSign = "{\"_docType\":\"org.iso.18013.5.1.mDL\"}";
        Map<String, Object> mDocJson = createTestMDocJson();
        Map<String, Object> saltedNamespaces = createTestSaltedNamespaces();
        Map<String, Object> taggedNamespaces = createTestTaggedNamespaces();

        try (MockedStatic<MDocProcessor> mockedStatic = mockStatic(MDocProcessor.class)) {
            when(objectMapper.readValue(vcToSign, Map.class)).thenReturn(mDocJson);
            mockedStatic.when(() -> MDocProcessor.addRandomSalts(mDocJson)).thenReturn(saltedNamespaces);
            mockedStatic.when(() -> MDocProcessor.calculateDigests(any(), eq(saltedNamespaces), any(), any()))
                    .thenReturn(taggedNamespaces);
            when(mDocProcessor.createMobileSecurityObject(any(), any(), any()))
                    .thenThrow(new RuntimeException("MSO creation failed"));

            mDocCredential.addProof(
                    vcToSign, null, "ES256", "appID", "refID", "https://example.com/did", "Ed25519Signature2020"
            );
        }
    }

    @Test(expected = CertifyException.class)
    public void should_throwException_when_msoSigningFails() throws Exception {
        String vcToSign = "{\"_docType\":\"org.iso.18013.5.1.mDL\"}";
        Map<String, Object> mDocJson = createTestMDocJson();
        Map<String, Object> saltedNamespaces = createTestSaltedNamespaces();
        Map<String, Object> taggedNamespaces = createTestTaggedNamespaces();
        Map<String, Object> mso = createTestMSO();

        try (MockedStatic<MDocProcessor> mockedStatic = mockStatic(MDocProcessor.class)) {
            when(objectMapper.readValue(vcToSign, Map.class)).thenReturn(mDocJson);
            mockedStatic.when(() -> MDocProcessor.addRandomSalts(mDocJson)).thenReturn(saltedNamespaces);
            mockedStatic.when(() -> MDocProcessor.calculateDigests(any(), eq(saltedNamespaces), any(), any()))
                    .thenReturn(taggedNamespaces);
            when(mDocProcessor.createMobileSecurityObject(any(), any(), any())).thenReturn(mso);
            when(mDocProcessor.signMSO(any(), anyString(), anyString(), anyString()))
                    .thenThrow(new RuntimeException("MSO signing failed"));

            mDocCredential.addProof(
                    vcToSign, null, "ES256", "appID", "refID", "https://example.com/did", "Ed25519Signature2020"
            );
        }
    }

    @Test(expected = CertifyException.class)
    public void should_throwException_when_cborEncodingFails() throws Exception {
        String vcToSign = "{\"_docType\":\"org.iso.18013.5.1.mDL\"}";
        Map<String, Object> mDocJson = createTestMDocJson();
        Map<String, Object> saltedNamespaces = createTestSaltedNamespaces();
        Map<String, Object> taggedNamespaces = createTestTaggedNamespaces();
        Map<String, Object> mso = createTestMSO();
        byte[] signedMSO = new byte[]{1, 2, 3};
        Map<String, Object> issuerSigned = createTestIssuerSigned();

        try (MockedStatic<MDocProcessor> mockedStatic = mockStatic(MDocProcessor.class)) {
            when(objectMapper.readValue(vcToSign, Map.class)).thenReturn(mDocJson);
            mockedStatic.when(() -> MDocProcessor.addRandomSalts(mDocJson)).thenReturn(saltedNamespaces);
            mockedStatic.when(() -> MDocProcessor.calculateDigests(any(), eq(saltedNamespaces), any(), any()))
                    .thenReturn(taggedNamespaces);
            when(mDocProcessor.createMobileSecurityObject(any(), any(), any())).thenReturn(mso);
            when(mDocProcessor.signMSO(any(), anyString(), anyString(), anyString()))
                    .thenReturn(signedMSO);
            mockedStatic.when(() -> MDocProcessor.createIssuerSignedStructure(any(), any()))
                    .thenReturn(issuerSigned);
            mockedStatic.when(() -> MDocProcessor.encodeToCBOR(any()))
                    .thenThrow(new RuntimeException("CBOR encoding failed"));

            mDocCredential.addProof(
                    vcToSign, null, "ES256", "appID", "refID", "https://example.com/did", "Ed25519Signature2020"
            );
        }
    }

    @Test(expected = CertifyException.class)
    public void should_throwException_when_issuerSignedStructureFails() throws Exception {
        String vcToSign = "{\"_docType\":\"org.iso.18013.5.1.mDL\"}";
        Map<String, Object> mDocJson = createTestMDocJson();
        Map<String, Object> saltedNamespaces = createTestSaltedNamespaces();
        Map<String, Object> taggedNamespaces = createTestTaggedNamespaces();
        Map<String, Object> mso = createTestMSO();
        byte[] signedMSO = new byte[]{1, 2, 3};

        try (MockedStatic<MDocProcessor> mockedStatic = mockStatic(MDocProcessor.class)) {
            when(objectMapper.readValue(vcToSign, Map.class)).thenReturn(mDocJson);
            mockedStatic.when(() -> MDocProcessor.addRandomSalts(mDocJson)).thenReturn(saltedNamespaces);
            mockedStatic.when(() -> MDocProcessor.calculateDigests(any(), eq(saltedNamespaces), any(), any()))
                    .thenReturn(taggedNamespaces);
            when(mDocProcessor.createMobileSecurityObject(any(), any(), any())).thenReturn(mso);
            when(mDocProcessor.signMSO(any(), anyString(), anyString(), anyString()))
                    .thenReturn(signedMSO);
            mockedStatic.when(() -> MDocProcessor.createIssuerSignedStructure(any(), any()))
                    .thenThrow(new RuntimeException("IssuerSigned structure creation failed"));

            mDocCredential.addProof(
                    vcToSign, null, "ES256", "appID", "refID", "https://example.com/did", "Ed25519Signature2020"
            );
        }
    }

    // ==================== Helper Methods ====================

    private Map<String, Object> createTestMDocJson() {
        Map<String, Object> mDocJson = new HashMap<>();
        mDocJson.put("_docType", "org.iso.18013.5.1.mDL");
        mDocJson.put("nameSpaces", new HashMap<>());
        return mDocJson;
    }

    private Map<String, Object> createTestSaltedNamespaces() {
        Map<String, Object> saltedNamespaces = new HashMap<>();
        List<Map<String, Object>> elements = new ArrayList<>();

        Map<String, Object> element = new HashMap<>();
        element.put("digestID", 0);
        element.put("elementIdentifier", "family_name");
        element.put("elementValue", "Doe");
        element.put("random", new byte[24]);
        elements.add(element);

        saltedNamespaces.put("org.iso.18013.5.1", elements);
        return saltedNamespaces;
    }

    private Map<String, Object> createTestTaggedNamespaces() {
        Map<String, Object> taggedNamespaces = new HashMap<>();
        taggedNamespaces.put("org.iso.18013.5.1", new ArrayList<>());
        return taggedNamespaces;
    }

    private Map<String, Object> createTestMSO() {
        Map<String, Object> mso = new HashMap<>();
        mso.put("version", "1.0");
        mso.put("digestAlgorithm", "SHA-256");
        mso.put("docType", "org.iso.18013.5.1.mDL");
        mso.put("valueDigests", new HashMap<>());
        mso.put("deviceKeyInfo", new HashMap<>());
        return mso;
    }

    private Map<String, Object> createTestIssuerSigned() {
        Map<String, Object> issuerSigned = new HashMap<>();
        issuerSigned.put("nameSpaces", new HashMap<>());
        issuerSigned.put("issuerAuth", new byte[]{1, 2, 3});
        return issuerSigned;
    }

    @Test
    public void should_giveMissingSigningKeyAsTheReason_when_keyWasNeverGenerated() throws Exception {
        String templateName = "mDocTemplate";
        Map<String, Object> templateParams = new HashMap<>();
        when(vcFormatter.format(templateParams)).thenReturn("{\"docType\":\"org.iso.18013.5.1.mDL\"}");
        when(vcFormatter.getAppID(templateName)).thenReturn("CERTIFY_ISO_MDL");
        when(vcFormatter.getRefID(templateName)).thenReturn("EC_SECP256R1_SIGN");
        when(mDocProcessor.signingCertificateNotBefore("CERTIFY_ISO_MDL", "EC_SECP256R1_SIGN"))
                .thenThrow(new io.mosip.kernel.keymanagerservice.exception.KeymanagerServiceException(
                        "KER-KMS-012", "Key Generation Process is not completed."));

        CertifyException exception = assertThrows(CertifyException.class,
                () -> mDocCredential.createCredential(templateParams, templateName));

        assertEquals(ErrorConstants.MDOC_CREATION_FAILED, exception.getErrorCode());
        // The response goes to a wallet: it gives the reason, and names neither the key nor keymanager's error
        assertEquals("Failed to create mDoc credential: the issuer's signing key for this credential is not available",
                exception.getMessage());
    }

    @Test
    public void should_giveMissingSigningKeyAsTheReason_when_thereIsNoSingleCurrentKey() throws Exception {
        String templateName = "mDocTemplate";
        Map<String, Object> templateParams = new HashMap<>();
        when(vcFormatter.format(templateParams)).thenReturn("{\"docType\":\"org.iso.18013.5.1.mDL\"}");
        when(mDocProcessor.signingCertificateNotBefore(any(), any()))
                .thenThrow(new io.mosip.kernel.keymanagerservice.exception.NoUniqueAliasException(
                        "KER-KMS-003", "No unique alias is found"));

        CertifyException exception = assertThrows(CertifyException.class,
                () -> mDocCredential.createCredential(templateParams, templateName));

        assertEquals(ErrorConstants.MDOC_CREATION_FAILED, exception.getErrorCode());
        assertTrue(exception.getMessage().endsWith("the issuer's signing key for this credential is not available"));
    }

    @Test
    public void should_throwMdocCreationFailed_when_keymanagerFailsOtherwise() throws Exception {
        String templateName = "mDocTemplate";
        Map<String, Object> templateParams = new HashMap<>();
        when(vcFormatter.format(templateParams)).thenReturn("{\"docType\":\"org.iso.18013.5.1.mDL\"}");
        when(mDocProcessor.signingCertificateNotBefore(any(), any()))
                .thenThrow(new io.mosip.kernel.keymanagerservice.exception.KeymanagerServiceException(
                        "KER-KMS-007", "Exception occured in cypto library"));

        CertifyException exception = assertThrows(CertifyException.class,
                () -> mDocCredential.createCredential(templateParams, templateName));

        assertEquals(ErrorConstants.MDOC_CREATION_FAILED, exception.getErrorCode());
        assertEquals("Failed to create mDoc credential", exception.getMessage());
    }
}
