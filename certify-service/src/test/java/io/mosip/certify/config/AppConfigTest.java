package io.mosip.certify.config;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.services.IacaRootMonitor;
import io.mosip.kernel.keymanagerservice.dto.AllCertificatesDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.CertificateDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.exception.KeymanagerServiceException;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.LoggerFactory;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AppConfigTest {

    private static final String OLD_ROOT = "-----BEGIN CERTIFICATE-----\nT0xE\n-----END CERTIFICATE-----\n";
    private static final String NEW_ROOT = "-----BEGIN CERTIFICATE-----\nTkVX\n-----END CERTIFICATE-----\n";
    private static final String NEW_ROOT_WARNING = "A new IACA root certificate was generated";

    private KeymanagerService keymanagerService;
    private AppConfig appConfig;

    @BeforeEach
    void setUp() {
        keymanagerService = mock(KeymanagerService.class);
        appConfig = new AppConfig(keymanagerService, new IacaRootMonitor(keymanagerService));
        ReflectionTestUtils.setField(appConfig, "cacheSecretKeyRefId", "TRANSACTION_CACHE");
        ReflectionTestUtils.setField(appConfig, "pluginMode", "DataProvider");
    }

    @Test
    void should_notGenerateIacaKeys_when_flagIsOff() throws Exception {
        appConfig.run(null);

        verify(keymanagerService, never()).generateIACAKey(any(), any());
    }

    @Test
    void should_generateIacaRootThenDocumentSigner_when_flagIsOn() throws Exception {
        ReflectionTestUtils.setField(appConfig, "mdocIacaEnabled", true);

        appConfig.run(null);

        ArgumentCaptor<KeyPairGenerateRequestDto> requests = ArgumentCaptor.forClass(KeyPairGenerateRequestDto.class);
        verify(keymanagerService, times(2)).generateIACAKey(eq("certificate"), requests.capture());
        List<KeyPairGenerateRequestDto> inOrder = requests.getAllValues();

        // The root issues the Document Signer certificate, so it is requested first
        assertEquals(Constants.IACA_ROOT, inOrder.get(0).getApplicationId());
        assertEquals(Constants.EMPTY_REF_ID, inOrder.get(0).getReferenceId());
        assertEquals(Boolean.FALSE, inOrder.get(0).getForce());

        assertEquals(Constants.CERTIFY_ISO_MDL, inOrder.get(1).getApplicationId());
        assertEquals(Constants.EC_SECP256R1_SIGN, inOrder.get(1).getReferenceId());
        assertEquals(Boolean.FALSE, inOrder.get(1).getForce());
    }

    @Test
    void should_notGenerateIacaKeys_when_pluginModeIsVCIssuance() throws Exception {
        ReflectionTestUtils.setField(appConfig, "pluginMode", "VCIssuance");
        ReflectionTestUtils.setField(appConfig, "mdocIacaEnabled", true);

        List<String> warnings = warningsOfRun();

        verify(keymanagerService, never()).generateIACAKey(any(), any());
        assertEquals(List.of("mosip.certify.mdoc.iaca.enabled=true has no effect in VCIssuance plugin mode: Certify "
                + "generates the IACA root and the Document Signer key in DataProvider mode only"), warnings);
    }

    @Test
    void should_notWarnAboutIacaFlag_when_pluginModeIsVCIssuanceAndFlagIsOff() throws Exception {
        ReflectionTestUtils.setField(appConfig, "pluginMode", "VCIssuance");

        assertTrue(warningsOfRun().isEmpty());
    }

    @Test
    void should_warnAboutNewIacaRoot_when_noRootExistedBefore() throws Exception {
        ReflectionTestUtils.setField(appConfig, "mdocIacaEnabled", true);
        iacaRoots(new String[] {}, new String[] {NEW_ROOT});

        List<String> warnings = warningsOfRun();

        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains(NEW_ROOT_WARNING + " at startup, valid until 2046-12-13T07:37:44"));
    }

    @Test
    void should_warnAboutNewIacaRoot_when_rootReplacesPreviousOne() throws Exception {
        ReflectionTestUtils.setField(appConfig, "mdocIacaEnabled", true);
        iacaRoots(new String[] {OLD_ROOT}, new String[] {OLD_ROOT, NEW_ROOT});

        List<String> warnings = warningsOfRun();

        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains(NEW_ROOT_WARNING + " at startup in place of the previous one"));
        assertTrue(warnings.get(0).contains("2046-12-13T07:37:44"));
    }

    @Test
    void should_notWarnAboutNewIacaRoot_when_currentRootIsKept() throws Exception {
        ReflectionTestUtils.setField(appConfig, "mdocIacaEnabled", true);
        // Keymanager formats the same certificate with different line breaks in the two responses
        iacaRoots(new String[] {OLD_ROOT.replace("\n", "\r\n")}, new String[] {OLD_ROOT});

        assertTrue(warningsOfRun().isEmpty());
    }

    @Test
    void should_generateIacaKeysWithoutNewRootWarning_when_existingRootsCannotBeRead() throws Exception {
        ReflectionTestUtils.setField(appConfig, "mdocIacaEnabled", true);
        when(keymanagerService.getAllCertificates(eq(Constants.IACA_ROOT), any()))
                .thenThrow(new IllegalStateException("keystore entry missing"));

        List<String> warnings = warningsOfRun();

        verify(keymanagerService, times(2)).generateIACAKey(eq("certificate"), any());
        assertTrue(warnings.stream().noneMatch(w -> w.contains(NEW_ROOT_WARNING)));
    }

    @Test
    void should_recordTheIacaRootsWithoutGeneratingThem_when_flagIsOff() throws Exception {
        iacaRoots(new String[] {OLD_ROOT});

        assertTrue(warningsOfRun().isEmpty());

        // A root generated later, during mdoc issuance, is reported against these
        verify(keymanagerService, times(1)).getAllCertificates(Constants.IACA_ROOT, Optional.empty());
        verify(keymanagerService, never()).generateIACAKey(any(), any());
    }

    /** The IACA roots keymanager holds at each read: before the startup generation, then after it. */
    private void iacaRoots(String[]... certificatesPerRead) {
        AllCertificatesDataResponseDto[] reads = Arrays.stream(certificatesPerRead)
                .map(certificates -> new AllCertificatesDataResponseDto(Arrays.stream(certificates)
                        .map(c -> new CertificateDataResponseDto(c, null,
                                LocalDateTime.parse("2046-12-13T07:37:44"), "keyId"))
                        .toArray(CertificateDataResponseDto[]::new)))
                .toArray(AllCertificatesDataResponseDto[]::new);
        when(keymanagerService.getAllCertificates(Constants.IACA_ROOT, Optional.empty()))
                .thenReturn(reads[0], Arrays.copyOfRange(reads, 1, reads.length));
    }

    private List<String> warningsOfRun() throws Exception {
        List<Logger> loggers = List.of((Logger) LoggerFactory.getLogger(AppConfig.class),
                (Logger) LoggerFactory.getLogger(IacaRootMonitor.class));
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        loggers.forEach(logger -> logger.addAppender(appender));
        try {
            appConfig.run(null);
        } finally {
            loggers.forEach(logger -> logger.detachAppender(appender));
        }
        return appender.list.stream()
                .filter(event -> event.getLevel() == Level.WARN)
                .map(ILoggingEvent::getFormattedMessage)
                .toList();
    }

    @Test
    void should_stopStartupNamingTheUpgradeScript_when_keyPolicyIsMissing() {
        ReflectionTestUtils.setField(appConfig, "mdocIacaEnabled", true);
        KeymanagerServiceException missingPolicy = new KeymanagerServiceException("KER-KMS-002",
                "ApplicationId not found in Key Policy. Key/CSR generation not allowed.");
        when(keymanagerService.generateIACAKey(eq("certificate"), any())).thenThrow(missingPolicy);

        IllegalStateException failure = assertThrows(IllegalStateException.class, () -> appConfig.run(null));

        assertTrue(failure.getMessage().startsWith("The IACA_ROOT key could not be generated (KER-KMS-002, "));
        assertTrue(failure.getMessage().contains("apply the database upgrade script"));
        assertSame(missingPolicy, failure.getCause());
    }

    @Test
    void should_stopStartupNamingTheMissingRoot_when_documentSignerKeyHasNoCurrentRoot() {
        ReflectionTestUtils.setField(appConfig, "mdocIacaEnabled", true);
        iacaRoots(new String[] {OLD_ROOT});
        when(keymanagerService.generateIACAKey(eq("certificate"),
                argThat(request -> request != null && Constants.CERTIFY_ISO_MDL.equals(request.getApplicationId()))))
                .thenThrow(new KeymanagerServiceException("KER-KMS-012", "Key generation process is not completed"));

        IllegalStateException failure = assertThrows(IllegalStateException.class, () -> appConfig.run(null));

        assertTrue(failure.getMessage().startsWith("The CERTIFY_ISO_MDL key could not be generated (KER-KMS-012, "));
        assertTrue(failure.getMessage().contains("no current IACA root"));
    }

    @Test
    void should_stopStartupNamingTheUnsupportedKey_when_keymanagerRejectsThePair() {
        ReflectionTestUtils.setField(appConfig, "mdocIacaEnabled", true);
        when(keymanagerService.generateIACAKey(eq("certificate"), any())).thenThrow(
                new KeymanagerServiceException("KER-KMS-010", "Reference Id not supported for the provided application Id"));

        IllegalStateException failure = assertThrows(IllegalStateException.class, () -> appConfig.run(null));

        assertTrue(failure.getMessage().contains("does not accept this application id and reference id"));
    }

    @Test
    void should_stopStartupNamingTheFlag_when_keymanagerFailsWithAnotherCode() {
        ReflectionTestUtils.setField(appConfig, "mdocIacaEnabled", true);
        when(keymanagerService.generateIACAKey(eq("certificate"), any())).thenThrow(
                new KeymanagerServiceException("KER-KMS-500", "HSM is down"));

        IllegalStateException failure = assertThrows(IllegalStateException.class, () -> appConfig.run(null));

        assertTrue(failure.getMessage().startsWith("The IACA_ROOT key could not be generated (KER-KMS-500, "));
        assertTrue(failure.getMessage().contains("set mosip.certify.mdoc.iaca.enabled=false"));
    }

    @Test
    void should_stopStartupNamingTheIacaProperties_when_iacaConfigurationIsIncomplete() {
        ReflectionTestUtils.setField(appConfig, "mdocIacaEnabled", true);
        when(keymanagerService.generateIACAKey(eq("certificate"), any())).thenThrow(
                new KeymanagerServiceException("KER-KMS-005", "Invalid request: CRL distribution URL is required"));

        IllegalStateException failure = assertThrows(IllegalStateException.class, () -> appConfig.run(null));

        assertTrue(failure.getMessage().contains("CRL distribution URL is required"));
        assertTrue(failure.getMessage().contains("Set the mosip.kernel.keymanager.iaca.* properties"));
    }

    @Test
    void should_stopStartupNamingTheDocumentSignerKey_when_onlyTheDocumentSignerKeyFails() {
        ReflectionTestUtils.setField(appConfig, "mdocIacaEnabled", true);
        iacaRoots(new String[] {OLD_ROOT});
        when(keymanagerService.generateIACAKey(eq("certificate"),
                argThat(request -> request != null && Constants.CERTIFY_ISO_MDL.equals(request.getApplicationId()))))
                .thenThrow(new KeymanagerServiceException("KER-KMS-003", "No unique alias is found"));

        IllegalStateException failure = assertThrows(IllegalStateException.class, () -> appConfig.run(null));

        assertTrue(failure.getMessage().startsWith("The CERTIFY_ISO_MDL key could not be generated (KER-KMS-003, "));
        assertTrue(failure.getMessage().contains("more than one current key"));
    }
}
