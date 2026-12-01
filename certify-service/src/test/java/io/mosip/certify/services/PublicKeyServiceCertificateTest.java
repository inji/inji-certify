package io.mosip.certify.services;

import io.mosip.certify.core.dto.PublicCertificateDTO;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateResponseDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.Arrays;
import java.util.List;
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

    @InjectMocks
    private PublicKeyServiceImpl service;

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
    }

    private byte[] testCertDer() throws Exception {
        return CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(TEST_CERT_PEM.getBytes(StandardCharsets.UTF_8))).getEncoded();
    }

    private void stubCert(String appId, Optional<String> refId) {
        KeyPairGenerateResponseDto keyPair = mock(KeyPairGenerateResponseDto.class);
        when(keyPair.getCertificate()).thenReturn(TEST_CERT_PEM);
        when(keymanagerService.getCertificate(appId, refId)).thenReturn(keyPair);
    }

    @Test
    void noAcceptHeader_returnsDerPkixCert() throws Exception {
        stubCert("APP", Optional.of("REF"));

        PublicCertificateDTO res = service.getCertificate("APP", "REF", null).orElseThrow();

        assertEquals("application/pkix-cert", res.mediaType());
        assertArrayEquals(testCertDer(), res.body());
    }

    @Test
    void nullReferenceId_passesEmptyOptional() {
        stubCert("APP", Optional.empty());

        assertTrue(service.getCertificate("APP", null, "*/*").isPresent());
        verify(keymanagerService).getCertificate("APP", Optional.empty());
    }

    @Test
    void acceptPkcs7_returnsCertsOnlyBundle() throws Exception {
        stubCert("APP", Optional.empty());

        PublicCertificateDTO res = service.getCertificate("APP", null,
                "application/pkcs7-mime; smime-type=\"certs-only\"").orElseThrow();

        assertEquals("application/pkcs7-mime; smime-type=certs-only", res.mediaType());
        List<? extends Certificate> certs = List.copyOf(CertificateFactory.getInstance("X.509")
                .generateCertificates(new ByteArrayInputStream(res.body())));
        assertEquals(1, certs.size());
        assertArrayEquals(testCertDer(), certs.get(0).getEncoded());
    }

    @Test
    void acceptCoseX509_returnsCborByteString() throws Exception {
        stubCert("APP", Optional.empty());

        PublicCertificateDTO res = service.getCertificate("APP", null, "application/cose-x509").orElseThrow();

        assertEquals("application/cose-x509", res.mediaType());
        assertCborByteString(res.body(), testCertDer());
    }

    @Test
    void acceptCoseX509Chain_setsUsageParam() throws Exception {
        stubCert("APP", Optional.empty());

        PublicCertificateDTO res = service.getCertificate("APP", null, "application/cose-x509; usage=chain").orElseThrow();

        assertEquals("application/cose-x509; usage=chain", res.mediaType());
        assertCborByteString(res.body(), testCertDer());
    }

    @Test
    void unsupportedAccept_returnsEmptyWithoutCallingKeymanager() {
        assertTrue(service.getCertificate("APP", null, "application/x-pem-file").isEmpty());

        verifyNoInteractions(keymanagerService);
    }

    // Major type 2 header (0x40-0x5B), then the DER bytes exactly once.
    private void assertCborByteString(byte[] body, byte[] der) {
        assertEquals(2, (body[0] & 0xFF) >> 5);
        assertArrayEquals(der, Arrays.copyOfRange(body, body.length - der.length, body.length));
        assertTrue(body.length - der.length <= 5);
    }
}