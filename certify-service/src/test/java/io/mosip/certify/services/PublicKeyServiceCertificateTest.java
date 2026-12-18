package io.mosip.certify.services;

import io.mosip.certify.core.dto.PublicCertificateDTO;
import io.mosip.certify.repository.CredentialConfigRepository;
import io.mosip.kernel.keymanagerservice.dto.AllCertificatesDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.CertificateDataResponseDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class PublicKeyServiceCertificateTest {

    private static final String TEST_CERT_PEM =
            "-----BEGIN CERTIFICATE-----\n" +
                    "MIIBijCCAS+gAwIBAgIUDACL0BUp7yAnNmAgHHQ8iQhBjhEwCgYIKoZIzj0EAwIw\n" +
                    "GTEXMBUGA1UEAwwOVGVzdCBRUiBTaWduZXIwIBcNMjYxMTI4MDYyNDU3WhgPMjEy\n" +
                    "NjExMDQwNjI0NTdaMBkxFzAVBgNVBAMMDlRlc3QgUVIgU2lnbmVyMFkwEwYHKoZI\n" +
                    "zj0CAQYIKoZIzj0DAQcDQgAEGKu30CDi+Pqjk90x4loBQvmgZcSj6Lclo7Nz/3Dg\n" +
                    "VUkYl0NzdYm+G0qWSuJfLmpr3ym+DduzdJCvNOJqRVCz2KNTMFEwHQYDVR0OBBYE\n" +
                    "FKC13XgGJgKCO9nocrPdRFrTMAHBMB8GA1UdIwQYMBaAFKC13XgGJgKCO9nocrPd\n" +
                    "RFrTMAHBMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAKEysDhE\n" +
                    "Zwpv3jABR8R7SJI1sbMUruhtXG9DGPReRKwYAiEAs5PRqQ/pr9HFMK7/GfY8Cor1\n" +
                    "fQZvw7e9IchqLTlLubA=\n" +
                    "-----END CERTIFICATE-----";

    @Mock
    private KeymanagerService keymanagerService;

    @Mock
    private CredentialConfigRepository credentialConfigRepository;

    @InjectMocks
    private PublicKeyServiceImpl service;

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
        ReflectionTestUtils.setField(service, "signatureAlgoKeyAliasMapper",
                Map.of("EdDSA", List.of(List.of("APP", "REF"), List.of("APP", ""))));
    }

    private byte[] testCertDer() throws Exception {
        return CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(TEST_CERT_PEM.getBytes(StandardCharsets.UTF_8))).getEncoded();
    }

    private void stubCert(String appId, Optional<String> refId) throws Exception {
        CertificateDataResponseDto certDto = new CertificateDataResponseDto();
        certDto.setCertificateData(TEST_CERT_PEM);
        certDto.setExpiryAt(LocalDateTime.now(ZoneOffset.UTC).plusDays(30));
        AllCertificatesDataResponseDto all = new AllCertificatesDataResponseDto();
        all.setAllCertificates(new CertificateDataResponseDto[]{certDto});
        when(keymanagerService.getAllCertificates(appId, refId)).thenReturn(all);
    }

    @Test
    void should_returnDerPkixCert_when_acceptHeaderIsAbsent() throws Exception {
        stubCert("APP", Optional.of("REF"));

        PublicCertificateDTO res = service.getCertificate("APP", "REF", null, null).orElseThrow();

        assertEquals("application/pkix-cert", res.getMediaType());
        assertArrayEquals(testCertDer(), res.getBody());
    }

    @Test
    void should_passEmptyOptional_when_referenceIdIsNull() throws Exception {
        stubCert("APP", Optional.empty());

        assertTrue(service.getCertificate("APP", null, null, "*/*").isPresent());
        verify(keymanagerService).getAllCertificates("APP", Optional.empty());
        verify(keymanagerService, never()).getCertificate(any(), any());
    }

    @Test
    void should_returnCertsOnlyBundle_when_acceptIsPkcs7() throws Exception {
        stubCert("APP", Optional.empty());

        PublicCertificateDTO res = service.getCertificate("APP", null, null,
                "application/pkcs7-mime; smime-type=\"certs-only\"").orElseThrow();

        assertEquals("application/pkcs7-mime; smime-type=certs-only", res.getMediaType());
        List<? extends Certificate> certs = List.copyOf(CertificateFactory.getInstance("X.509")
                .generateCertificates(new ByteArrayInputStream(res.getBody())));
        assertEquals(1, certs.size());
        assertArrayEquals(testCertDer(), certs.get(0).getEncoded());
    }

    @Test
    void should_returnCborByteString_when_acceptIsCoseX509() throws Exception {
        stubCert("APP", Optional.empty());

        PublicCertificateDTO res = service.getCertificate("APP", null, null, "application/cose-x509").orElseThrow();

        assertEquals("application/cose-x509", res.getMediaType());
        assertCborByteString(res.getBody(), testCertDer());
    }

    @Test
    void should_honorQualityZeroExclusion_when_pkixHasZeroQualityAndCoseIsAccepted() throws Exception {
        stubCert("APP", Optional.empty());

        PublicCertificateDTO res = service.getCertificate("APP", null, null,
                "application/pkix-cert;q=0, application/cose-x509;q=1").orElseThrow();

        assertEquals("application/cose-x509", res.getMediaType());
        assertCborByteString(res.getBody(), testCertDer());
    }

    @Test
    void should_preferExactCoseRange_when_wildcardHasLowerQuality() throws Exception {
        stubCert("APP", Optional.empty());

        PublicCertificateDTO res = service.getCertificate("APP", null, null,
                "application/cose-x509, */*;q=0.1").orElseThrow();

        assertEquals("application/cose-x509", res.getMediaType());
        assertCborByteString(res.getBody(), testCertDer());
    }

    @Test
    void should_rejectChain_when_acceptIsCoseX509Chain() {
        assertFalse(service.isSupportedAccept("application/cose-x509; usage=chain"));
        assertTrue(service.getCertificate("APP", null, null, "application/cose-x509; usage=chain").isEmpty());
    }

    @Test
    void should_skipKeymanager_when_acceptIsUnsupported() {
        assertTrue(service.getCertificate("APP", null, null, "application/x-pem-file").isEmpty());

        verifyNoInteractions(keymanagerService);
    }

    // Major type 2 header (0x40-0x5B), then the DER bytes exactly once.
    private void assertCborByteString(byte[] body, byte[] der) {
        assertEquals(2, (body[0] & 0xFF) >> 5);
        assertArrayEquals(der, Arrays.copyOfRange(body, body.length - der.length, body.length));
        assertTrue(body.length - der.length <= 5);
    }
}
