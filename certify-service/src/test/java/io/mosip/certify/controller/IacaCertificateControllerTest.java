package io.mosip.certify.controller;

import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.core.dto.ParsedAccessToken;
import io.mosip.certify.dpop.DpopProofValidator;
import io.mosip.kernel.keymanagerservice.dto.AllCertificatesDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.CertificateDataResponseDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.test.context.junit4.SpringRunner;
import org.springframework.test.web.servlet.MockMvc;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@RunWith(SpringRunner.class)
@WebMvcTest(IacaCertificateController.class)
public class IacaCertificateControllerTest {

    private static final String CERTIFICATE_URL = "/.well-known/iaca/certificate";
    private static final String CURRENT_ROOT = "-----BEGIN CERTIFICATE-----\nQ1VSUkVOVA==\n-----END CERTIFICATE-----";
    private static final String PREVIOUS_ROOT = "-----BEGIN CERTIFICATE-----\nUFJFVklPVVM=\n-----END CERTIFICATE-----";
    private static final String EXPIRED_ROOT = "-----BEGIN CERTIFICATE-----\nRVhQSVJFRA==\n-----END CERTIFICATE-----";

    @Autowired
    private MockMvc mockMvc;

    @MockBean
    private KeymanagerService keymanagerService;

    // AccessTokenValidationFilter is a @Component, so the web slice builds it
    // and every collaborator it autowires has to exist here too.
    @MockBean
    ParsedAccessToken parsedAccessToken;

    @MockBean
    DpopProofValidator dpopProofValidator;

    private static CertificateDataResponseDto root(String pem, int daysUntilExpiry) {
        return root(pem, null, daysUntilExpiry);
    }

    private static CertificateDataResponseDto root(String pem, Integer daysSinceIssue, int daysUntilExpiry) {
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
        // Keymanager returns the PEM with a trailing line break
        return new CertificateDataResponseDto(pem + "\n",
                daysSinceIssue == null ? null : now.minusDays(daysSinceIssue), now.plusDays(daysUntilExpiry), "keyId");
    }

    private void keymanagerHoldsRoots(CertificateDataResponseDto... roots) {
        when(keymanagerService.getAllCertificates(Constants.IACA_ROOT, Optional.empty()))
                .thenReturn(new AllCertificatesDataResponseDto(roots));
    }

    @Test
    public void should_returnPemRootWithPemContentType_when_rootExists() throws Exception {
        keymanagerHoldsRoots(root(CURRENT_ROOT, 7000));

        mockMvc.perform(get(CERTIFICATE_URL))
                .andExpect(status().isOk())
                .andExpect(content().contentType("application/x-pem-file"))
                .andExpect(content().string(CURRENT_ROOT + "\n"));
    }

    @Test
    public void should_returnPemRoot_when_acceptIsAnotherMediaType() throws Exception {
        keymanagerHoldsRoots(root(CURRENT_ROOT, 7000));

        mockMvc.perform(get(CERTIFICATE_URL).accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(content().contentType("application/x-pem-file"))
                .andExpect(content().string(CURRENT_ROOT + "\n"));
    }

    @Test
    public void should_returnBothRootsNewestFirst_when_newRootTakesOverFromPreviousOne() throws Exception {
        keymanagerHoldsRoots(root(PREVIOUS_ROOT, 900), root(CURRENT_ROOT, 7000));

        mockMvc.perform(get(CERTIFICATE_URL))
                .andExpect(status().isOk())
                .andExpect(content().string(CURRENT_ROOT + "\n" + PREVIOUS_ROOT + "\n"));
    }

    @Test
    public void should_returnNewestIssuedRootFirst_when_newRootExpiresBeforePreviousOne() throws Exception {
        // the IACA_ROOT validity was shortened, so the new root expires first
        keymanagerHoldsRoots(root(PREVIOUS_ROOT, 3000, 4000), root(CURRENT_ROOT, 1, 1000));

        mockMvc.perform(get(CERTIFICATE_URL))
                .andExpect(status().isOk())
                .andExpect(content().string(CURRENT_ROOT + "\n" + PREVIOUS_ROOT + "\n"));
    }

    @Test
    public void should_leaveOutExpiredRoot_when_rootIsExpiredOrRevoked() throws Exception {
        // Keymanager sets a revoked root's expiry to the time of its revocation
        keymanagerHoldsRoots(root(EXPIRED_ROOT, -1), root(CURRENT_ROOT, 7000));

        mockMvc.perform(get(CERTIFICATE_URL))
                .andExpect(status().isOk())
                .andExpect(content().string(CURRENT_ROOT + "\n"));
    }

    @Test
    public void should_returnNotFound_when_noRootIsValid() throws Exception {
        keymanagerHoldsRoots(root(EXPIRED_ROOT, -1));

        mockMvc.perform(get(CERTIFICATE_URL))
                .andExpect(status().isNotFound())
                .andExpect(content().string(""));
    }

    @Test
    public void should_returnNotFoundWithoutGeneratingRoot_when_noRootWasGenerated() throws Exception {
        keymanagerHoldsRoots();

        mockMvc.perform(get(CERTIFICATE_URL))
                .andExpect(status().isNotFound())
                .andExpect(content().string(""));

        // getCertificate and generateIACAKey create a root when none is current
        verify(keymanagerService, never()).getCertificate(any(), any());
        verify(keymanagerService, never()).generateIACAKey(any(), any());
    }

    @Test
    public void should_returnServerErrorWithoutBody_when_keymanagerFails() throws Exception {
        when(keymanagerService.getAllCertificates(Constants.IACA_ROOT, Optional.empty()))
                .thenThrow(new IllegalStateException("keystore is not reachable"));

        mockMvc.perform(get(CERTIFICATE_URL))
                .andExpect(status().isInternalServerError())
                .andExpect(content().string(""));
    }
}
