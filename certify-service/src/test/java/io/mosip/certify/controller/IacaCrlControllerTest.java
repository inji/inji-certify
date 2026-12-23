package io.mosip.certify.controller;

import io.mosip.certify.core.dto.ParsedAccessToken;
import io.mosip.certify.dpop.DpopProofValidator;
import io.mosip.kernel.keymanagerservice.constant.KeymanagerErrorConstant;
import io.mosip.kernel.keymanagerservice.dto.IACACrlResponseDto;
import io.mosip.kernel.keymanagerservice.exception.KeymanagerServiceException;
import io.mosip.kernel.keymanagerservice.exception.NoUniqueAliasException;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.junit4.SpringRunner;
import org.springframework.test.web.servlet.MockMvc;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@RunWith(SpringRunner.class)
@WebMvcTest(IacaCrlController.class)
@TestPropertySource(properties = {"mosip.kernel.keymanager.iaca.crl.refresh-before-hours=24",
        "mosip.certify.mdoc.iaca.crl.max-age-seconds=3600"})
public class IacaCrlControllerTest {

    private static final Pattern MAX_AGE = Pattern.compile("max-age=(\\d+)");

    private static final String CRL_URL = "/crl/iaca.crl";

    // 0xfb 0xff encode to '-' and '_' in URL-safe base64, so the standard decoder would reject them
    private static final byte[] CRL_DER = {0x30, (byte) 0x82, 0x01, (byte) 0xfb, (byte) 0xff, (byte) 0xfe, 0x00, 0x7f};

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

    private void keymanagerReturnsCrl() {
        keymanagerReturns(CRL_DER);
    }

    private void keymanagerReturns(byte[] der) {
        IACACrlResponseDto crl = new IACACrlResponseDto();
        crl.setCrl(Base64.getUrlEncoder().withoutPadding().encodeToString(der));
        when(keymanagerService.getIACACrl()).thenReturn(crl);
    }

    // A CRL signed by a throwaway EC key, as keymanager issues one for the IACA root
    private static byte[] signedCrl(Instant nextUpdate) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair root = generator.generateKeyPair();
        X509v2CRLBuilder builder = new X509v2CRLBuilder(new X500Name("CN=Test IACA Root"), new Date());
        if (nextUpdate != null) {
            builder.setNextUpdate(Date.from(nextUpdate));
        }
        return builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(root.getPrivate())).getEncoded();
    }

    private long maxAgeOf(byte[] der) throws Exception {
        keymanagerReturns(der);
        String cacheControl = mockMvc.perform(get(CRL_URL))
                .andExpect(status().isOk())
                .andExpect(content().bytes(der))
                .andReturn().getResponse().getHeader("Cache-Control");
        assertTrue(cacheControl, cacheControl.contains("public"));
        Matcher maxAge = MAX_AGE.matcher(cacheControl);
        assertTrue(cacheControl, maxAge.find());
        return Long.parseLong(maxAge.group(1));
    }

    @Test
    public void should_capMaxAge_when_keymanagerWouldReplaceTheCrlLater() throws Exception {
        // 7 days to nextUpdate minus the 24 hours keymanager replaces it before: 6 days, over the cap
        assertEquals(3600, maxAgeOf(signedCrl(Instant.now().plus(Duration.ofDays(7)))));
    }

    @Test
    public void should_cacheTheCrlUntilKeymanagerWouldReplaceIt_when_thatIsSoonerThanTheCap() throws Exception {
        long maxAge = maxAgeOf(signedCrl(Instant.now().plus(Duration.ofHours(24).plusMinutes(30))));

        // 30 minutes until the refresh period starts, less the time the test took
        long expected = Duration.ofMinutes(30).getSeconds();
        assertTrue("max-age=" + maxAge, maxAge <= expected && maxAge >= expected - 60);
    }

    @Test
    public void should_notCacheTheCrl_when_itIsWithinTheRefreshPeriodOfItsNextUpdate() throws Exception {
        assertEquals(0, maxAgeOf(signedCrl(Instant.now().plus(Duration.ofHours(12)))));
    }

    @Test
    public void should_notCacheTheCrl_when_itsNextUpdateHasPassed() throws Exception {
        assertEquals(0, maxAgeOf(signedCrl(Instant.now().minus(Duration.ofHours(1)))));
    }

    @Test
    public void should_notCacheTheCrl_when_itHasNoNextUpdate() throws Exception {
        assertEquals(0, maxAgeOf(signedCrl(null)));
    }

    @Test
    public void should_serveTheCrlWithMaxAgeZero_when_itCannotBeParsed() throws Exception {
        keymanagerReturnsCrl();

        mockMvc.perform(get(CRL_URL))
                .andExpect(status().isOk())
                .andExpect(content().bytes(CRL_DER))
                .andExpect(header().string("Cache-Control", "max-age=0, public"));
    }

    @Test
    public void should_returnDerCrlWithPkixCrlContentType_when_crlExists() throws Exception {
        keymanagerReturnsCrl();

        mockMvc.perform(get(CRL_URL))
                .andExpect(status().isOk())
                .andExpect(content().contentType("application/pkix-crl"))
                .andExpect(content().bytes(CRL_DER));
    }

    @Test
    public void should_returnDerCrl_when_acceptIsAnotherMediaType() throws Exception {
        keymanagerReturnsCrl();

        mockMvc.perform(get(CRL_URL).accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(content().contentType("application/pkix-crl"))
                .andExpect(content().bytes(CRL_DER));
    }

    @Test
    public void should_returnNotFound_when_noIacaRootIsGenerated() throws Exception {
        when(keymanagerService.getIACACrl()).thenThrow(new KeymanagerServiceException(
                KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorCode(),
                KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorMessage()));

        mockMvc.perform(get(CRL_URL))
                .andExpect(status().isNotFound())
                .andExpect(content().bytes(new byte[0]));
    }

    @Test
    public void should_returnServiceUnavailable_when_noIacaRootIsCurrent() throws Exception {
        when(keymanagerService.getIACACrl()).thenThrow(new NoUniqueAliasException(
                KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage()));

        mockMvc.perform(get(CRL_URL))
                .andExpect(status().isServiceUnavailable())
                .andExpect(content().bytes(new byte[0]));
    }

    @Test
    public void should_returnServerError_when_keymanagerFails() throws Exception {
        when(keymanagerService.getIACACrl()).thenThrow(new KeymanagerServiceException(
                KeymanagerErrorConstant.INVALID_REQUEST.getErrorCode(),
                KeymanagerErrorConstant.INVALID_REQUEST.getErrorMessage()));

        mockMvc.perform(get(CRL_URL))
                .andExpect(status().isInternalServerError())
                .andExpect(content().bytes(new byte[0]));
    }

    @Test
    public void should_returnServerError_when_crlIsNotBase64() throws Exception {
        IACACrlResponseDto crl = new IACACrlResponseDto();
        crl.setCrl("not base64 !");
        when(keymanagerService.getIACACrl()).thenReturn(crl);

        mockMvc.perform(get(CRL_URL))
                .andExpect(status().isInternalServerError())
                .andExpect(content().bytes(new byte[0]));
    }
}
