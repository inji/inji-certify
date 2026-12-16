package io.mosip.certify.credential;

import io.mosip.certify.api.dto.VCResult;
import io.mosip.certify.credential.Credential;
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

import java.util.Map;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class CredentialTest {

    private VCFormatter mockFormatter;
    private SignatureService mockSignatureService;
    private CoseSignatureService mockCoseSignatureService;
    private Credential credential;

    @Before
    public void setUp() {
        mockFormatter = mock(VCFormatter.class);
        mockSignatureService = mock(SignatureService.class);
        mockCoseSignatureService = mock(CoseSignatureService.class);

        // Minimal subclass of Credential to allow testing
        credential = new Credential(mockFormatter, mockSignatureService, mockCoseSignatureService) {
            @Override
            public boolean canHandle(String format) {
                return false;
            }
        };
    }

    @Test
    public void testAddProofInBaseCredentialClass() {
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
    public void testSignQRData_ReturnsSignedDataAndSendsCorrectRequest() {
        String payload = "payload-to-sign";
        String algorithm = "ES256";
        String appId = "app-1";
        String refId = "ref-1";
        String didUrl = "did:example:123";

        CoseSignResponseDto response = new CoseSignResponseDto();
        response.setSignedData("signed.cwt.data");

        when(mockCoseSignatureService.cwtSign(any(CWTSignRequestDto.class))).thenReturn(response);

        String result = credential.signQRData(payload, algorithm, appId, refId, didUrl, null, null);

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
    public void testSignQRData_ServiceThrowsRuntimeException_IsPropagated() {
        when(mockCoseSignatureService.cwtSign(any(CWTSignRequestDto.class)))
                .thenThrow(new RuntimeException("cwt service failure"));

        credential.signQRData("p", "alg", "app", "ref", "did", null, null);
    }

    private static final String X5U_BASE_URL = "https://certify.example.com/v1/certify/.well-known/qr-signing-cert";

    // Runs signQRData and returns the protected-header map sent to keymanager.
    private Map<String, Object> signQrAndCaptureProtectedHeader(String appId, String refId, String x5uBaseUrl) {
        return signQrAndCaptureProtectedHeader(appId, refId, x5uBaseUrl, null);
    }

    private Map<String, Object> signQrAndCaptureProtectedHeader(String appId, String refId, String x5uBaseUrl, String thumbprint) {
        CoseSignResponseDto response = new CoseSignResponseDto();
        response.setSignedData("signed.cwt.data");
        when(mockCoseSignatureService.cwtSign(any(CWTSignRequestDto.class))).thenReturn(response);

        credential.signQRData("payload", "ES256", appId, refId, "did:example:123", x5uBaseUrl, thumbprint);

        ArgumentCaptor<CWTSignRequestDto> captor = ArgumentCaptor.forClass(CWTSignRequestDto.class);
        verify(mockCoseSignatureService, times(1)).cwtSign(captor.capture());
        return captor.getValue().getProtectedHeader();
    }

    @Test
    public void testSignQRData_X5uBaseUrl_AddsUrlWithIdsAndCertHashAndDropsX5c() {
        Map<String, Object> header = signQrAndCaptureProtectedHeader("app-1", "ref-1", X5U_BASE_URL);

        assertEquals(X5U_BASE_URL + "?applicationId=app-1&referenceId=ref-1", header.get("certificateUrl"));
        assertTrue(Boolean.TRUE.equals(header.get("includeCertificateHash")));
        assertFalse(header.containsKey("x5c"));
    }

    @Test
    public void testSignQRData_Thumbprint_PinsTheUrlToOneCertificate() {
        Map<String, Object> header = signQrAndCaptureProtectedHeader("app-1", "ref-1", X5U_BASE_URL, "dGh1bWI");

        assertEquals(X5U_BASE_URL + "?applicationId=app-1&referenceId=ref-1&x5t=dGh1bWI", header.get("certificateUrl"));
    }

    @Test
    public void testSignQRData_BlankRefId_OmitsReferenceIdParam() {
        Map<String, Object> header = signQrAndCaptureProtectedHeader("app-1", "", X5U_BASE_URL);

        assertEquals(X5U_BASE_URL + "?applicationId=app-1", header.get("certificateUrl"));
    }

    @Test
    public void testSignQRData_IdsWithSpecialChars_AreUrlEncoded() {
        Map<String, Object> header = signQrAndCaptureProtectedHeader("app 1", "ref&2", X5U_BASE_URL);

        assertEquals(X5U_BASE_URL + "?applicationId=app%201&referenceId=ref%262", header.get("certificateUrl"));
    }

    @Test
    public void testSignQRData_NoEndpoint_UsesKidOnly() {
        Map<String, Object> header = signQrAndCaptureProtectedHeader("app-1", "ref-1", "   ");

        assertTrue(Boolean.TRUE.equals(header.get("kid")));
        assertFalse(header.containsKey("x5c"));
        assertFalse(header.containsKey("certificateUrl"));
        assertFalse(header.containsKey("includeCertificateHash"));
    }

    @Test
    public void testSignQRData_KidIsRequestedWithAndWithoutEndpoint() {
        assertTrue(Boolean.TRUE.equals(signQrAndCaptureProtectedHeader("app-1", "ref-1", null).get("kid")));
        reset(mockCoseSignatureService);
        assertTrue(Boolean.TRUE.equals(signQrAndCaptureProtectedHeader("app-1", "ref-1", X5U_BASE_URL).get("kid")));
    }

}