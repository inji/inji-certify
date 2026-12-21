package io.mosip.certify.controller;

import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.core.dto.ParsedAccessToken;
import io.mosip.certify.dpop.DpopProofValidator;
import io.mosip.certify.services.IacaRootMonitor;
import io.mosip.kernel.keymanagerservice.constant.KeymanagerErrorConstant;
import io.mosip.kernel.keymanagerservice.dto.RevokeIACAKeyRequestDto;
import io.mosip.kernel.keymanagerservice.dto.RevokeIACAKeyResponseDto;
import io.mosip.kernel.keymanagerservice.exception.KeymanagerServiceException;
import io.mosip.kernel.keymanagerservice.exception.NoUniqueAliasException;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import org.junit.After;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.junit4.SpringRunner;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static org.junit.Assert.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@RunWith(SpringRunner.class)
@WebMvcTest(IacaKeyController.class)
public class IacaKeyControllerTest {

    private static final String REVOKE_URL = "/iaca/revoke-key";
    private static final String REVOKE_DS_KEY = """
            {"request": {"applicationId": "CERTIFY_ISO_MDL", "referenceId": "EC_SECP256R1_SIGN",
                         "reasonCode": "KEY_COMPROMISE", "autoGenNewKey": true}}""";

    @Autowired
    private MockMvc mockMvc;

    @MockBean
    private KeymanagerService keymanagerService;

    @MockBean
    private CacheManager cacheManager;

    @MockBean
    private IacaRootMonitor iacaRootMonitor;

    // AccessTokenValidationFilter is a @Component, so the web slice builds it
    // and every collaborator it autowires has to exist here too.
    @MockBean
    ParsedAccessToken parsedAccessToken;

    @MockBean
    DpopProofValidator dpopProofValidator;

    @After
    public void clearAuthentication() {
        SecurityContextHolder.clearContext();
    }

    // The test profile has no security filter chain, so the token's scopes are put in the context directly
    private static void authenticateWithScopes(String... scopeAuthorities) {
        SecurityContextHolder.getContext().setAuthentication(
                new TestingAuthenticationToken("admin", "n/a", scopeAuthorities));
    }

    private ResultActions revoke(String body) throws Exception {
        return mockMvc.perform(put(REVOKE_URL).contentType(MediaType.APPLICATION_JSON).content(body));
    }

    @Test
    public void should_revokeKey_when_tokenCarriesTheRevokeScope() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        RevokeIACAKeyResponseDto revoked = new RevokeIACAKeyResponseDto();
        revoked.setStatus("REVOKED");
        revoked.setRevokedCertificateSerialNumber("62c9e8493b67");
        when(keymanagerService.revokeIACAKey(any())).thenReturn(revoked);

        revoke(REVOKE_DS_KEY)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.response.status").value("REVOKED"))
                .andExpect(jsonPath("$.response.revokedCertificateSerialNumber").value("62c9e8493b67"))
                .andExpect(jsonPath("$.responseTime").isNotEmpty());

        ArgumentCaptor<RevokeIACAKeyRequestDto> request = ArgumentCaptor.forClass(RevokeIACAKeyRequestDto.class);
        verify(keymanagerService).revokeIACAKey(request.capture());
        assertEquals("CERTIFY_ISO_MDL", request.getValue().getApplicationId());
        assertEquals("EC_SECP256R1_SIGN", request.getValue().getReferenceId());
        assertEquals("KEY_COMPROMISE", request.getValue().getReasonCode());
        assertEquals(Boolean.TRUE, request.getValue().getAutoGenNewKey());
    }

    @Test
    public void should_checkForANewIacaRoot_when_keyIsRevokedWithAutoGenNewKey() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        when(keymanagerService.revokeIACAKey(any())).thenReturn(new RevokeIACAKeyResponseDto());

        revoke("""
                {"request": {"applicationId": "IACA_ROOT", "referenceId": "",
                             "reasonCode": "SUPERSEDED", "autoGenNewKey": true}}""")
                .andExpect(status().isOk());

        verify(iacaRootMonitor).warnAboutNewRoots("by a key revocation with autoGenNewKey");
    }

    @Test
    public void should_notCheckForANewIacaRoot_when_keyIsRevokedWithoutAutoGenNewKey() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        when(keymanagerService.revokeIACAKey(any())).thenReturn(new RevokeIACAKeyResponseDto());

        revoke("""
                {"request": {"applicationId": "IACA_ROOT", "referenceId": "",
                             "reasonCode": "SUPERSEDED", "autoGenNewKey": false}}""")
                .andExpect(status().isOk());

        verifyNoInteractions(iacaRootMonitor);
    }

    @Test
    public void should_notCheckForANewIacaRoot_when_revocationFails() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        when(keymanagerService.revokeIACAKey(any()))
                .thenThrow(new KeymanagerServiceException("KER-KMS-003", "No unique alias is found"));

        revoke(REVOKE_DS_KEY).andExpect(status().isOk());

        verifyNoInteractions(iacaRootMonitor);
    }

    @Test
    public void should_returnUnauthorized_when_thereIsNoAccessToken() throws Exception {
        revoke(REVOKE_DS_KEY).andExpect(status().isUnauthorized());

        verify(keymanagerService, never()).revokeIACAKey(any());
    }

    @Test
    public void should_returnUnauthorized_when_requestIsAnonymous() throws Exception {
        SecurityContextHolder.getContext().setAuthentication(new AnonymousAuthenticationToken(
                "key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));

        revoke(REVOKE_DS_KEY).andExpect(status().isUnauthorized());

        verify(keymanagerService, never()).revokeIACAKey(any());
    }

    @Test
    public void should_returnForbidden_when_tokenHasOnlyACredentialScope() throws Exception {
        authenticateWithScopes("SCOPE_mock_identity_vc_ldp");

        revoke(REVOKE_DS_KEY).andExpect(status().isForbidden());

        verify(keymanagerService, never()).revokeIACAKey(any());
    }

    @Test
    public void should_returnInvalidRequest_when_applicationIdIsMissing() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");

        revoke("{\"request\": {\"referenceId\": \"EC_SECP256R1_SIGN\"}}")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.errors[0].errorCode").value("invalid_request"));
        revoke("{}")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.errors[0].errorCode").value("invalid_request"));

        verify(keymanagerService, never()).revokeIACAKey(any());
    }

    @Test
    public void should_returnInvalidIacaKey_when_pairIsNotAnIacaOrDsKey() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        when(keymanagerService.revokeIACAKey(any())).thenThrow(new KeymanagerServiceException(
                KeymanagerErrorConstant.REFERENCE_ID_NOT_SUPPORTED.getErrorCode(),
                KeymanagerErrorConstant.REFERENCE_ID_NOT_SUPPORTED.getErrorMessage()));

        revoke("{\"request\": {\"applicationId\": \"CERTIFY_VC_SIGN_EC_R1\", \"referenceId\": \"EC_SECP256R1_SIGN\"}}")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.errors[0].errorCode").value("invalid_iaca_key"))
                .andExpect(jsonPath("$.errors[0].errorMessage")
                        .value(KeymanagerErrorConstant.REFERENCE_ID_NOT_SUPPORTED.getErrorMessage()));
    }

    @Test
    public void should_returnIacaKeyNotFound_when_noKeyWasEverGenerated() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        when(keymanagerService.revokeIACAKey(any())).thenThrow(new KeymanagerServiceException(
                KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorCode(),
                KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorMessage()));

        revoke(REVOKE_DS_KEY)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.errors[0].errorCode").value("iaca_key_not_found"));
    }

    @Test
    public void should_returnIacaKeyNotFound_when_thereIsNoSingleCurrentKey() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        when(keymanagerService.revokeIACAKey(any())).thenThrow(new NoUniqueAliasException(
                KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage()));

        revoke(REVOKE_DS_KEY)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.errors[0].errorCode").value("iaca_key_not_found"));
    }

    @Test
    public void should_returnInvalidRequest_when_reasonCodeIsUnknown() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        when(keymanagerService.revokeIACAKey(any())).thenThrow(new KeymanagerServiceException(
                KeymanagerErrorConstant.INVALID_REQUEST.getErrorCode(), "Invalid request: unknown reasonCode"));

        revoke(REVOKE_DS_KEY)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.errors[0].errorCode").value("invalid_request"));
    }

    @Test
    public void should_returnRevocationFailed_when_keymanagerFailsOtherwise() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        when(keymanagerService.revokeIACAKey(any())).thenThrow(new KeymanagerServiceException("KER-KMS-500", "HSM is down"));

        revoke(REVOKE_DS_KEY)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.errors[0].errorCode").value("iaca_key_revocation_failed"));
    }

    @Test
    public void should_returnRevocationFailed_withoutTheDetail_when_databaseFails() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        when(keymanagerService.revokeIACAKey(any())).thenThrow(new DataIntegrityViolationException(
                "could not execute statement [insert into key_alias ...]; constraint [uni_ident_const]"));

        revoke(REVOKE_DS_KEY)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.errors[0].errorCode").value("iaca_key_revocation_failed"))
                .andExpect(jsonPath("$.errors[0].errorMessage").value("The key could not be revoked"));
    }

    @Test
    public void should_clearCertificateCaches_when_keyIsRevoked() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        Cache jwks = mock(Cache.class);
        Cache certificateData = mock(Cache.class);
        when(cacheManager.getCache(Constants.JWKS_CACHE)).thenReturn(jwks);
        when(cacheManager.getCache(Constants.CERTIFICATE_DATA_CACHE)).thenReturn(certificateData);
        when(keymanagerService.revokeIACAKey(any())).thenReturn(new RevokeIACAKeyResponseDto());

        revoke(REVOKE_DS_KEY).andExpect(status().isOk());

        verify(jwks).clear();
        verify(certificateData).clear();
    }

    @Test
    public void should_notClearCertificateCaches_when_revocationFails() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        when(keymanagerService.revokeIACAKey(any())).thenThrow(new NoUniqueAliasException(
                KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(), "no current key"));

        revoke(REVOKE_DS_KEY).andExpect(jsonPath("$.errors[0].errorCode").value("iaca_key_not_found"));

        verify(cacheManager, never()).getCache(any());
    }

    @Test
    public void should_returnTheRevocation_when_aCacheCannotBeCleared() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        Cache jwks = mock(Cache.class);
        Cache certificateData = mock(Cache.class);
        doThrow(new IllegalStateException("cache store is down")).when(jwks).clear();
        when(cacheManager.getCache(Constants.JWKS_CACHE)).thenReturn(jwks);
        when(cacheManager.getCache(Constants.CERTIFICATE_DATA_CACHE)).thenReturn(certificateData);
        RevokeIACAKeyResponseDto revoked = new RevokeIACAKeyResponseDto();
        revoked.setStatus("REVOKED");
        when(keymanagerService.revokeIACAKey(any())).thenReturn(revoked);

        revoke(REVOKE_DS_KEY)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.response.status").value("REVOKED"));

        verify(certificateData).clear();
    }

    @Test
    public void should_returnRevocationFailedWithKeymanagersReason_when_replacementKeyHasNoKeyPolicy() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        when(keymanagerService.revokeIACAKey(any())).thenThrow(new KeymanagerServiceException(
                KeymanagerErrorConstant.APPLICATIONID_NOT_VALID.getErrorCode(),
                KeymanagerErrorConstant.APPLICATIONID_NOT_VALID.getErrorMessage()));

        revoke(REVOKE_DS_KEY)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.errors[0].errorCode").value("iaca_key_revocation_failed"))
                .andExpect(jsonPath("$.errors[0].errorMessage")
                        .value(KeymanagerErrorConstant.APPLICATIONID_NOT_VALID.getErrorMessage()));
    }

    @Test
    public void should_returnRevocationFailedWithKeymanagersReason_when_keymanagerDoesNotAllowTheRevocation() throws Exception {
        authenticateWithScopes("SCOPE_revoke_iaca_key");
        when(keymanagerService.revokeIACAKey(any())).thenThrow(new KeymanagerServiceException(
                KeymanagerErrorConstant.REVOKE_NOT_ALLOWED.getErrorCode(),
                KeymanagerErrorConstant.REVOKE_NOT_ALLOWED.getErrorMessage()));

        revoke(REVOKE_DS_KEY)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.errors[0].errorCode").value("iaca_key_revocation_failed"))
                .andExpect(jsonPath("$.errors[0].errorMessage")
                        .value(KeymanagerErrorConstant.REVOKE_NOT_ALLOWED.getErrorMessage()));
    }
}
