package io.mosip.certify.config;

import io.mosip.certify.core.constants.Constants;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

class AppConfigTest {

    private KeymanagerService keymanagerService;
    private AppConfig appConfig;

    @BeforeEach
    void setUp() {
        keymanagerService = mock(KeymanagerService.class);
        appConfig = new AppConfig(keymanagerService);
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

        appConfig.run(null);

        verify(keymanagerService, never()).generateIACAKey(any(), any());
    }
}
