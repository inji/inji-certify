package io.mosip.certify.controller;

import io.mosip.certify.api.spi.AuditPlugin;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.dto.ResponseWrapper;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.utils.TestCertificateFactory;
import io.mosip.kernel.core.http.RequestWrapper;
import io.mosip.kernel.keymanagerservice.dto.AllCertificatesDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.CSRGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.CertificateDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateResponseDto;
import io.mosip.kernel.keymanagerservice.dto.UploadCertificateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.UploadCertificateResponseDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import io.mosip.kernel.partnercertservice.dto.CACertificateRequestDto;
import io.mosip.kernel.partnercertservice.dto.CACertificateResponseDto;
import io.mosip.kernel.partnercertservice.service.spi.PartnerCertificateManagerService;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.MockitoJUnitRunner;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

@RunWith(MockitoJUnitRunner.class)
public class SystemInfoControllerTest {

    @Mock
    private KeymanagerService keymanagerService;

    @Mock
    private PartnerCertificateManagerService partnerCertificateManagerService;

    @Mock
    private AuditPlugin auditWrapper;

    @InjectMocks
    private SystemInfoController systemInfoController;

    @Test
    public void should_returnNewestValidCertificate_when_keyHasSeveral() throws Exception {
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
        LocalDateTime newestNotBefore = LocalDateTime.now().minusDays(10).withNano(0);
        LocalDateTime newestNotAfter = LocalDateTime.now().plusDays(400).withNano(0);
        String newestPem = TestCertificateFactory.rsaPem("CN=newest", newestNotBefore, newestNotAfter);
        keymanagerReturns("APP_ID", Optional.of("REF_ID"),
                certificate("CN=older", now.minusDays(400), now.plusDays(30)),
                new CertificateDataResponseDto(newestPem, now.minusDays(10), now.plusDays(400), "newest"),
                // Revoked today: keymanager sets its expiry to the revocation time
                certificate("CN=revoked", now.minusDays(1), now.minusMinutes(1)));

        ResponseWrapper<KeyPairGenerateResponseDto> response =
                systemInfoController.getCertificate("APP_ID", Optional.of("REF_ID"));

        KeyPairGenerateResponseDto certificate = response.getResponse();
        assertEquals(newestPem, certificate.getCertificate());
        // From the certificate itself, as KeymanagerService.getCertificate gives them
        assertEquals(newestNotBefore, certificate.getIssuedAt());
        assertEquals(newestNotAfter, certificate.getExpiryAt());
        assertNotNull(certificate.getTimestamp());
        assertNotNull(response.getResponseTime());
        verify(keymanagerService, never()).getCertificate(any(), any());
    }

    @Test
    public void should_returnKeyNotFound_when_everyCertificateIsExpiredOrRevoked() throws Exception {
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
        keymanagerReturns("APP_ID", Optional.empty(),
                certificate("CN=expired", now.minusDays(400), now.minusDays(1)),
                certificate("CN=revoked", now.minusDays(1), now.minusMinutes(1)));

        CertifyException e = assertThrows(CertifyException.class, () ->
                systemInfoController.getCertificate("APP_ID", Optional.empty()));

        assertEquals(ErrorConstants.KEY_NOT_FOUND, e.getErrorCode());
        // Only read: no call that could generate a key
        verify(keymanagerService).getAllCertificates("APP_ID", Optional.empty());
        verifyNoMoreInteractions(keymanagerService);
    }

    @Test
    public void should_returnKeyNotFound_when_keyHasNoCertificate() {
        keymanagerReturns("NO_SUCH_APP", Optional.empty());

        CertifyException e = assertThrows(CertifyException.class, () ->
                systemInfoController.getCertificate("NO_SUCH_APP", Optional.empty()));

        assertEquals(ErrorConstants.KEY_NOT_FOUND, e.getErrorCode());
        verify(keymanagerService).getAllCertificates("NO_SUCH_APP", Optional.empty());
        verifyNoMoreInteractions(keymanagerService);
    }

    @Test
    public void should_propagateCertifyException_when_certificateRetrievalFails() {
        when(keymanagerService.getAllCertificates(any(), any())).thenThrow(new CertifyException("err"));
        assertThrows(CertifyException.class, () ->
                systemInfoController.getCertificate("APP_ID", Optional.empty()));
    }

    private void keymanagerReturns(String applicationId, Optional<String> referenceId,
                                   CertificateDataResponseDto... certificates) {
        AllCertificatesDataResponseDto all = new AllCertificatesDataResponseDto();
        all.setAllCertificates(certificates);
        when(keymanagerService.getAllCertificates(applicationId, referenceId)).thenReturn(all);
    }

    private static CertificateDataResponseDto certificate(String dn, LocalDateTime issuedAt, LocalDateTime expiryAt)
            throws Exception {
        return new CertificateDataResponseDto(TestCertificateFactory.rsaPem(dn, issuedAt, expiryAt.plusDays(1)),
                issuedAt, expiryAt, dn);
    }

    @Test
    public void should_uploadCertificate_when_requestIsValid() {
        UploadCertificateResponseDto dto = new UploadCertificateResponseDto();
        when(keymanagerService.uploadCertificate(any())).thenReturn(dto);
        RequestWrapper<UploadCertificateRequestDto> request = new RequestWrapper<>();
        request.setRequest(new UploadCertificateRequestDto());

        ResponseWrapper<UploadCertificateResponseDto> response =
                systemInfoController.uploadSignedCertificate(request);

        assertSame(dto, response.getResponse());
        assertNotNull(response.getResponseTime());
    }

    @Test
    public void should_propagateCertifyException_when_uploadFails() {
        when(keymanagerService.uploadCertificate(any())).thenThrow(new CertifyException("err"));
        RequestWrapper<UploadCertificateRequestDto> request = new RequestWrapper<>();
        request.setRequest(new UploadCertificateRequestDto());
        assertThrows(CertifyException.class, () -> systemInfoController.uploadSignedCertificate(request));
    }

    @Test
    public void should_returnGeneratedCsr_when_requestIsValid() {
        KeyPairGenerateResponseDto dto = new KeyPairGenerateResponseDto();
        when(keymanagerService.generateCSR(any())).thenReturn(dto);
        RequestWrapper<CSRGenerateRequestDto> request = new RequestWrapper<>();
        CSRGenerateRequestDto csr = new CSRGenerateRequestDto();
        csr.setApplicationId("APP_ID");
        csr.setReferenceId("REF_ID");
        request.setRequest(csr);

        ResponseWrapper<KeyPairGenerateResponseDto> response = systemInfoController.generateCSR(request);

        assertSame(dto, response.getResponse());
        assertNotNull(response.getResponseTime());
    }

    @Test
    public void should_propagateCertifyException_when_csrGenerationFails() {
        when(keymanagerService.generateCSR(any())).thenThrow(new CertifyException("err"));
        RequestWrapper<CSRGenerateRequestDto> request = new RequestWrapper<>();
        CSRGenerateRequestDto csr = new CSRGenerateRequestDto();
        csr.setApplicationId("APP_ID");
        csr.setReferenceId("REF_ID");
        request.setRequest(csr);
        assertThrows(CertifyException.class, () -> systemInfoController.generateCSR(request));
    }

    @Test
    public void should_uploadCaCertificate_when_requestIsValid() {
        CACertificateResponseDto dto = new CACertificateResponseDto();
        when(partnerCertificateManagerService.uploadCACertificate(any())).thenReturn(dto);
        RequestWrapper<CACertificateRequestDto> request = new RequestWrapper<>();
        CACertificateRequestDto ca = new CACertificateRequestDto();
        ca.setPartnerDomain("AUTH");
        request.setRequest(ca);

        ResponseWrapper<CACertificateResponseDto> response = systemInfoController.uploadCACertificate(request);

        assertSame(dto, response.getResponse());
        assertNotNull(response.getResponseTime());
    }

    @Test
    public void should_propagateCertifyException_when_caUploadFails() {
        when(partnerCertificateManagerService.uploadCACertificate(any())).thenThrow(new CertifyException("err"));
        RequestWrapper<CACertificateRequestDto> request = new RequestWrapper<>();
        CACertificateRequestDto ca = new CACertificateRequestDto();
        ca.setPartnerDomain("AUTH");
        request.setRequest(ca);
        assertThrows(CertifyException.class, () -> systemInfoController.uploadCACertificate(request));
    }
}
