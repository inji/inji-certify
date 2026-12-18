package io.mosip.certify.credential;

import io.mosip.certify.api.dto.VCResult;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.utils.TestCertificateFactory;
import io.mosip.certify.credential.Credential;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateResponseDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import io.mosip.kernel.signature.dto.CWTSignRequestDto;
import io.mosip.kernel.signature.dto.CoseSignResponseDto;
import io.mosip.kernel.signature.dto.JWTSignatureResponseDto;
import io.mosip.kernel.signature.dto.JWSSignatureRequestDto;
import io.mosip.kernel.signature.service.CoseSignatureService;
import io.mosip.kernel.signature.service.SignatureService;
import io.mosip.certify.vcformatters.VCFormatter;
import org.junit.Before;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.Optional;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class CredentialTest {

    private VCFormatter mockFormatter;
    private SignatureService mockSignatureService;
    private CoseSignatureService mockCoseSignatureService;
    private KeymanagerService mockKeymanagerService;
    private Credential credential;
    private String signerPem;
    private String signerThumbprint;

    @Before
    public void setUp() throws Exception {
        mockFormatter = mock(VCFormatter.class);
        mockSignatureService = mock(SignatureService.class);
        mockCoseSignatureService = mock(CoseSignatureService.class);
        mockKeymanagerService = mock(KeymanagerService.class);
        signerPem = TestCertificateFactory.rsaPemValidUntil(LocalDateTime.now().plusDays(90));
        signerThumbprint = TestCertificateFactory.thumbprintOf(signerPem);
        when(mockKeymanagerService.getCertificate(any(), any())).thenReturn(keyPairResponse(signerPem));

        // Minimal subclass of Credential to allow testing
        credential = new Credential(mockFormatter, mockSignatureService, mockCoseSignatureService, mockKeymanagerService) {
            @Override
            public boolean canHandle(String format) {
                return false;
            }
        };
        ReflectionTestUtils.setField(credential, "maxQrValidityDays", 60);
    }

    @Test
    public void should_addProofAndReturnSignedCredential_when_signatureServiceSucceeds() {
        JWTSignatureResponseDto responseDto = new JWTSignatureResponseDto();
        responseDto.setJwtSignedData("signed.jwt.token");

        when(mockSignatureService.jwsSign(any(JWSSignatureRequestDto.class)))
                .thenReturn(responseDto);

        VCResult<?> result = credential.addProof(
                "unsignedVC",
                null,
                "RS256",
                "testAppId",
                "testRefId",
                "https://example.com/pubkey",
                "Ed25519Signature2020"
        );

        assertNotNull(result);
        assertEquals("vc", result.getFormat());
        assertEquals("signed.jwt.token", result.getCredential());
    }

    @Test
    public void should_returnSignedDataAndSendCorrectRequest_when_signingQr() {
        String payload = "payload-to-sign";
        String algorithm = "ES256";
        String appId = "app-1";
        String refId = "ref-1";
        String didUrl = "did:example:123";

        CoseSignResponseDto response = new CoseSignResponseDto();
        response.setSignedData("signed.cwt.data");

        when(mockCoseSignatureService.cwtSign(any(CWTSignRequestDto.class))).thenReturn(response);

        String result = credential.signQRData(payload, algorithm, appId, refId, didUrl, null);

        assertEquals("signed.cwt.data", result);

        ArgumentCaptor<CWTSignRequestDto> captor = ArgumentCaptor.forClass(CWTSignRequestDto.class);
        verify(mockCoseSignatureService, times(1)).cwtSign(captor.capture());
        CWTSignRequestDto sent = captor.getValue();

        assertNotNull(sent);
        assertEquals(payload, sent.getClaim169Payload());
        assertEquals(algorithm, sent.getAlgorithm());
        assertEquals(appId, sent.getApplicationId());
        assertEquals(refId, sent.getReferenceId());
        assertEquals(didUrl, sent.getIssuer());

        assertNotNull(sent.getProtectedHeader());
        assertTrue(Boolean.TRUE.equals(sent.getProtectedHeader().get("kid")));
    }

    @Test(expected = RuntimeException.class)
    public void should_propagateRuntimeException_when_coseSigningServiceFails() {
        when(mockCoseSignatureService.cwtSign(any(CWTSignRequestDto.class)))
                .thenThrow(new RuntimeException("cwt service failure"));

        credential.signQRData("p", "alg", "app", "ref", "did", null);
    }

    private static final String X5U_BASE_URL = "https://certify.example.com/v1/certify/.well-known/qr-signing-cert";

    private static KeyPairGenerateResponseDto keyPairResponse(String pem) {
        KeyPairGenerateResponseDto dto = new KeyPairGenerateResponseDto();
        dto.setCertificate(pem);
        return dto;
    }

    private CWTSignRequestDto signQrAndCaptureRequest(String appId, String refId, String x5uBaseUrl) {
        CoseSignResponseDto response = new CoseSignResponseDto();
        response.setSignedData("signed.cwt.data");
        when(mockCoseSignatureService.cwtSign(any(CWTSignRequestDto.class))).thenReturn(response);

        credential.signQRData("payload", "ES256", appId, refId, "did:example:123", x5uBaseUrl);

        ArgumentCaptor<CWTSignRequestDto> captor = ArgumentCaptor.forClass(CWTSignRequestDto.class);
        verify(mockCoseSignatureService, times(1)).cwtSign(captor.capture());
        return captor.getValue();
    }

    private Map<String, Object> signQrAndCaptureProtectedHeader(String appId, String refId, String x5uBaseUrl) {
        return signQrAndCaptureRequest(appId, refId, x5uBaseUrl).getProtectedHeader();
    }

    @Test
    public void should_pinX5uUrlToKeymanagerCertificate_whenEndpointIsConfigured() {
        Map<String, Object> header = signQrAndCaptureProtectedHeader("app-1", "ref-1", X5U_BASE_URL);

        assertEquals(X5U_BASE_URL + "?applicationId=app-1&referenceId=ref-1&x5t=" + signerThumbprint,
                header.get("certificateUrl"));
        assertTrue(Boolean.TRUE.equals(header.get("includeCertificateHash")));
        assertFalse(header.containsKey("x5c"));
    }

    @Test
    public void should_omitReferenceIdParam_whenRefIdIsBlank() {
        Map<String, Object> header = signQrAndCaptureProtectedHeader("app-1", "", X5U_BASE_URL);

        assertEquals(X5U_BASE_URL + "?applicationId=app-1&x5t=" + signerThumbprint, header.get("certificateUrl"));
    }

    @Test
    public void should_encodeIdsAsUriVariables_whenIdsContainSpecialCharacters() {
        Map<String, Object> header = signQrAndCaptureProtectedHeader("app 1", "ref&2", X5U_BASE_URL);

        assertEquals(X5U_BASE_URL + "?applicationId=app%201&referenceId=ref%262&x5t=" + signerThumbprint,
                header.get("certificateUrl"));
    }

    @Test
    public void should_useKidOnly_whenEndpointIsBlank() {
        Map<String, Object> header = signQrAndCaptureProtectedHeader("app-1", "ref-1", "   ");

        assertTrue(Boolean.TRUE.equals(header.get("kid")));
        assertFalse(header.containsKey("x5c"));
        assertFalse(header.containsKey("certificateUrl"));
        assertFalse(header.containsKey("includeCertificateHash"));
    }

    @Test
    public void should_requestKid_whenEndpointIsConfiguredOrAbsent() {
        assertTrue(Boolean.TRUE.equals(signQrAndCaptureProtectedHeader("app-1", "ref-1", null).get("kid")));
        reset(mockCoseSignatureService);
        assertTrue(Boolean.TRUE.equals(signQrAndCaptureProtectedHeader("app-1", "ref-1", X5U_BASE_URL).get("kid")));
    }

    @Test
    public void should_capValidityAtConfiguredMax_whenCertificateOutlivesMax() {
        assertEquals(Integer.valueOf(60), signQrAndCaptureRequest("app-1", "ref-1", X5U_BASE_URL).getExpireDays());
    }

    @Test
    public void should_followCertificateExpiry_whenCertificateExpiresBeforeMax() throws Exception {
        String pem = TestCertificateFactory.rsaPemValidUntil(LocalDateTime.now().plusDays(10));
        when(mockKeymanagerService.getCertificate(any(), any())).thenReturn(keyPairResponse(pem));

        // Rounded down: just under 10 days left means 9, so the QR never outlives the certificate.
        assertEquals(Integer.valueOf(9), signQrAndCaptureRequest("app-1", "ref-1", X5U_BASE_URL).getExpireDays());
    }

    @Test
    public void should_capQrValidityAtCertificateExpiry_whenEndpointIsAbsent() throws Exception {
        String pem = TestCertificateFactory.rsaPemValidUntil(LocalDateTime.now().plusDays(10));
        when(mockKeymanagerService.getCertificate(any(), any())).thenReturn(keyPairResponse(pem));

        assertEquals(Integer.valueOf(9), signQrAndCaptureRequest("app-1", "ref-1", null).getExpireDays());
    }

    @Test
    public void should_failBeforeSigning_whenCertificateExpiresInUnderADay() throws Exception {
        String pem = TestCertificateFactory.rsaPemValidUntil(LocalDateTime.now().plusHours(5));
        when(mockKeymanagerService.getCertificate(any(), any())).thenReturn(keyPairResponse(pem));

        assertThrows(CertifyException.class,
                () -> credential.signQRData("p", "ES256", "app-1", "ref-1", "did", X5U_BASE_URL));
        verify(mockCoseSignatureService, never()).cwtSign(any());
    }

    @Test
    public void should_failBeforeSigning_whenKeymanagerReturnsNoCertificate() {
        when(mockKeymanagerService.getCertificate(any(), any())).thenReturn(new KeyPairGenerateResponseDto());

        assertThrows(CertifyException.class,
                () -> credential.signQRData("p", "ES256", "app-1", "ref-1", "did", X5U_BASE_URL));
        verify(mockCoseSignatureService, never()).cwtSign(any());
    }

    @Test
    public void should_failBeforeSigning_whenKeymanagerThrows() {
        when(mockKeymanagerService.getCertificate(any(), any())).thenThrow(new IllegalStateException("hsm down"));

        assertThrows(CertifyException.class,
                () -> credential.signQRData("p", "ES256", "app-1", "ref-1", "did", X5U_BASE_URL));
        verify(mockCoseSignatureService, never()).cwtSign(any());
    }

    @Test
    public void should_pinNewCertificate_whenKeyRotatesDuringLookup() throws Exception {
        String oldPem = TestCertificateFactory.rsaPem("CN=old", LocalDateTime.now().minusDays(30), LocalDateTime.now().plusDays(30));
        String newPem = TestCertificateFactory.rsaPemValidUntil(LocalDateTime.now().plusDays(90));
        // Keymanager creates the new key inside getCertificate, as it does when signing.
        when(mockKeymanagerService.getCertificate("app-1", Optional.of("ref-1")))
                .thenReturn(keyPairResponse(oldPem)).thenReturn(keyPairResponse(newPem));
        CoseSignResponseDto response = new CoseSignResponseDto();
        response.setSignedData("signed.cwt.data");
        when(mockCoseSignatureService.cwtSign(any(CWTSignRequestDto.class))).thenReturn(response);

        credential.signQRData("p", "ES256", "app-1", "ref-1", "did", X5U_BASE_URL);
        credential.signQRData("p", "ES256", "app-1", "ref-1", "did", X5U_BASE_URL);

        ArgumentCaptor<CWTSignRequestDto> captor = ArgumentCaptor.forClass(CWTSignRequestDto.class);
        InOrder order = inOrder(mockKeymanagerService, mockCoseSignatureService);
        order.verify(mockKeymanagerService).getCertificate("app-1", Optional.of("ref-1"));
        order.verify(mockCoseSignatureService).cwtSign(any());
        order.verify(mockKeymanagerService).getCertificate("app-1", Optional.of("ref-1"));
        order.verify(mockCoseSignatureService).cwtSign(captor.capture());
        assertTrue(captor.getValue().getProtectedHeader().get("certificateUrl").toString()
                .endsWith("&x5t=" + TestCertificateFactory.thumbprintOf(newPem)));
    }

}
