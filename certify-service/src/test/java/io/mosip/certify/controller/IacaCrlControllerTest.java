package io.mosip.certify.controller;

import io.mosip.certify.core.dto.ParsedAccessToken;
import io.mosip.certify.dpop.DpopProofValidator;
import io.mosip.kernel.keymanagerservice.constant.KeymanagerErrorConstant;
import io.mosip.kernel.keymanagerservice.dto.IACACrlResponseDto;
import io.mosip.kernel.keymanagerservice.exception.KeymanagerServiceException;
import io.mosip.kernel.keymanagerservice.exception.NoUniqueAliasException;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.test.context.junit4.SpringRunner;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Base64;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@RunWith(SpringRunner.class)
@WebMvcTest(IacaCrlController.class)
public class IacaCrlControllerTest {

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
        IACACrlResponseDto crl = new IACACrlResponseDto();
        crl.setCrl(Base64.getUrlEncoder().withoutPadding().encodeToString(CRL_DER));
        when(keymanagerService.getIACACrl()).thenReturn(crl);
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
