package io.mosip.certify.controller;

import io.mosip.certify.api.dto.AuditDTO;
import io.mosip.certify.api.spi.AuditPlugin;
import io.mosip.certify.api.util.Action;
import io.mosip.certify.api.util.ActionStatus;
import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.core.dto.ParsedAccessToken;
import io.mosip.certify.dpop.DpopProofValidator;
import io.mosip.certify.services.IacaKeyRevocationAudit;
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
import org.springframework.context.annotation.Import;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.test.context.junit4.SpringRunner;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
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
@Import(IacaKeyRevocationAudit.class)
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

    @MockBean
    private AuditPlugin auditWrapper;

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

    // As SecurityConfig authenticates a request: a JWT whose scopes are authorities
    private static void authenticateWithToken(String preferredUsername) {
        Jwt.Builder jwt = Jwt.withTokenValue("token").header("alg", "RS256").subject("0f6a1c2e-admin-sub");
        if (preferredUsername != null) {
            jwt.claim("preferred_username", preferredUsername);
        }
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt.build(),
                AuthorityUtils.createAuthorityList("SCOPE_revoke_iaca_key")));
    }

    private AuditDTO auditedRevocation(String caller, ActionStatus status) {
        ArgumentCaptor<AuditDTO> audit = ArgumentCaptor.forClass(AuditDTO.class);
        verify(auditWrapper).logAudit(eq(caller), eq(Action.IACA_KEY_REVOCATION), eq(status), audit.capture(), any());
        return audit.getValue();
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
        assertEquals("UNSPECIFIED", request.getValue().getReasonCode());
        assertEquals(Boolean.TRUE, request.getValue().getAutoGenNewKey());
    }

    @Test
    public void should_sendUnspecifiedToKeymanagerAndAuditTheReasonWithTheCaller_when_keyIsRevokedForKeyCompromise() throws Exception {
        authenticateWithToken("iaca-admin");
        RevokeIACAKeyResponseDto revoked = new RevokeIACAKeyResponseDto();
        revoked.setRevokedCertificateSerialNumber("62c9e8493b67");
        when(keymanagerService.revokeIACAKey(any())).thenReturn(revoked);

        revoke(REVOKE_DS_KEY).andExpect(status().isOk());

        // The CRL entry carries no reason extension (ISO/IEC 18013-5 Table B.9)
        ArgumentCaptor<RevokeIACAKeyRequestDto> request = ArgumentCaptor.forClass(RevokeIACAKeyRequestDto.class);
        verify(keymanagerService).revokeIACAKey(request.capture());
        assertEquals("UNSPECIFIED", request.getValue().getReasonCode());
        // The reason the caller gave is in Certify's audit, with the key, the revoked serial and the caller
        AuditDTO audit = auditedRevocation("iaca-admin", ActionStatus.SUCCESS);
        assertEquals("KEY_COMPROMISE", audit.getReasonCode());
        assertEquals("CERTIFY_ISO_MDL", audit.getApplicationId());
        assertEquals("EC_SECP256R1_SIGN", audit.getReferenceId());
        assertEquals("62c9e8493b67", audit.getTransactionId());
        assertEquals("revokedCertificateSerialNumber", audit.getIdType());
        verify(auditWrapper).logAudit(eq("iaca-admin"), eq(Action.IACA_KEY_REVOCATION), eq(ActionStatus.SUCCESS), any(), isNull());
    }

    @Test
    public void should_auditTheTokenSubject_when_tokenHasNoAuditClaim() throws Exception {
        authenticateWithToken(null);
        when(keymanagerService.revokeIACAKey(any())).thenReturn(new RevokeIACAKeyResponseDto());

        revoke(REVOKE_DS_KEY).andExpect(status().isOk());

        auditedRevocation("0f6a1c2e-admin-sub", ActionStatus.SUCCESS);
    }

    @Test
    public void should_auditUnspecified_when_reasonCodeIsLeftOut() throws Exception {
        authenticateWithToken("iaca-admin");
        when(keymanagerService.revokeIACAKey(any())).thenReturn(new RevokeIACAKeyResponseDto());

        revoke("""
                {"request": {"applicationId": "IACA_ROOT", "referenceId": "", "autoGenNewKey": false}}""")
                .andExpect(status().isOk());

        assertEquals("UNSPECIFIED", auditedRevocation("iaca-admin", ActionStatus.SUCCESS).getReasonCode());
    }

    @Test
    public void should_acceptTheReasonInAnyCase_when_keymanagerWouldHave() throws Exception {
        authenticateWithToken("iaca-admin");
        when(keymanagerService.revokeIACAKey(any())).thenReturn(new RevokeIACAKeyResponseDto());

        revoke(REVOKE_DS_KEY.replace("KEY_COMPROMISE", " key_compromise ")).andExpect(status().isOk());

        assertEquals("KEY_COMPROMISE", auditedRevocation("iaca-admin", ActionStatus.SUCCESS).getReasonCode());
    }

    @Test
    public void should_auditTheFailedRevocationWithTheCaller_when_keymanagerFails() throws Exception {
        authenticateWithToken("iaca-admin");
        when(keymanagerService.revokeIACAKey(any()))
                .thenThrow(new KeymanagerServiceException("KER-KMS-003", "No unique alias is found"));

        revoke(REVOKE_DS_KEY).andExpect(status().isOk());

        AuditDTO audit = auditedRevocation("iaca-admin", ActionStatus.ERROR);
        assertEquals("KEY_COMPROMISE", audit.getReasonCode());
        assertEquals("CERTIFY_ISO_MDL", audit.getApplicationId());
        verify(auditWrapper, never()).logAudit(any(), any(), eq(ActionStatus.SUCCESS), any(), any());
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

    private static void assertRequestedDsKey(AuditDTO audit) {
        assertEquals("CERTIFY_ISO_MDL", audit.getApplicationId());
        assertEquals("EC_SECP256R1_SIGN", audit.getReferenceId());
        assertEquals("KEY_COMPROMISE", audit.getReasonCode());
        assertNull(audit.getTransactionId());
    }

    @Test
    public void should_returnUnauthorizedAndAuditTheRequestedKey_when_thereIsNoAccessToken() throws Exception {
        revoke(REVOKE_DS_KEY).andExpect(status().isUnauthorized());

        verify(keymanagerService, never()).revokeIACAKey(any());
        assertRequestedDsKey(auditedRevocation(null, ActionStatus.ERROR));
    }

    @Test
    public void should_returnUnauthorizedAndAuditTheRequestedKey_when_requestIsAnonymous() throws Exception {
        SecurityContextHolder.getContext().setAuthentication(new AnonymousAuthenticationToken(
                "key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));

        revoke(REVOKE_DS_KEY).andExpect(status().isUnauthorized());

        verify(keymanagerService, never()).revokeIACAKey(any());
        assertRequestedDsKey(auditedRevocation(null, ActionStatus.ERROR));
    }

    @Test
    public void should_returnForbiddenAndAuditTheCallerAndRequestedKey_when_tokenHasOnlyACredentialScope() throws Exception {
        authenticateWithScopes("SCOPE_mock_identity_vc_ldp");

        revoke(REVOKE_DS_KEY).andExpect(status().isForbidden());

        verify(keymanagerService, never()).revokeIACAKey(any());
        assertRequestedDsKey(auditedRevocation("admin", ActionStatus.ERROR));
        verify(auditWrapper).logAudit(eq("admin"), eq(Action.IACA_KEY_REVOCATION), eq(ActionStatus.ERROR), any(),
                any(AccessDeniedException.class));
    }

    @Test
    public void should_auditTheTokenClaimAsCaller_when_tokenLacksTheRevokeScope() throws Exception {
        Jwt jwt = Jwt.withTokenValue("token").header("alg", "RS256").subject("0f6a1c2e-wallet-sub")
                .claim("preferred_username", "wallet-user").build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt,
                AuthorityUtils.createAuthorityList("SCOPE_mock_identity_vc_ldp")));

        revoke(REVOKE_DS_KEY).andExpect(status().isForbidden());

        assertRequestedDsKey(auditedRevocation("wallet-user", ActionStatus.ERROR));
    }

    @Test
    public void should_returnForbidden_when_theAuditPluginFailsOnADeniedRevocation() throws Exception {
        authenticateWithScopes("SCOPE_mock_identity_vc_ldp");
        doThrow(new IllegalStateException("audit store is down")).when(auditWrapper)
                .logAudit(any(), any(), any(), any(), any());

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
        authenticateWithToken("iaca-admin");

        revoke(REVOKE_DS_KEY.replace("KEY_COMPROMISE", "STOLEN"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.errors[0].errorCode").value("invalid_request"))
                .andExpect(jsonPath("$.errors[0].errorMessage").value("Unsupported reasonCode: STOLEN. Use one of "
                        + "[UNSPECIFIED, KEY_COMPROMISE, CA_COMPROMISE, AFFILIATION_CHANGED, SUPERSEDED, "
                        + "CESSATION_OF_OPERATION, PRIVILEGE_WITHDRAWN]."));

        // Keymanager is sent UNSPECIFIED only, so Certify rejects the reason before calling it
        verifyNoInteractions(keymanagerService);
        assertEquals("STOLEN", auditedRevocation("iaca-admin", ActionStatus.ERROR).getReasonCode());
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
    public void should_returnTheRevocationAndClearCaches_when_theAuditPluginFails() throws Exception {
        authenticateWithToken("iaca-admin");
        Cache jwks = mock(Cache.class);
        Cache certificateData = mock(Cache.class);
        when(cacheManager.getCache(Constants.JWKS_CACHE)).thenReturn(jwks);
        when(cacheManager.getCache(Constants.CERTIFICATE_DATA_CACHE)).thenReturn(certificateData);
        RevokeIACAKeyResponseDto revoked = new RevokeIACAKeyResponseDto();
        revoked.setStatus("REVOKED");
        when(keymanagerService.revokeIACAKey(any())).thenReturn(revoked);
        doThrow(new IllegalStateException("audit store is down")).when(auditWrapper)
                .logAudit(any(), any(), any(), any(), any());

        revoke(REVOKE_DS_KEY)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.response.status").value("REVOKED"))
                .andExpect(jsonPath("$.errors").isEmpty());

        verify(jwks).clear();
        verify(certificateData).clear();
        verify(iacaRootMonitor).warnAboutNewRoots("by a key revocation with autoGenNewKey");
    }

    @Test
    public void should_returnTheRevocationError_when_theAuditPluginAlsoFails() throws Exception {
        authenticateWithToken("iaca-admin");
        when(keymanagerService.revokeIACAKey(any())).thenThrow(new NoUniqueAliasException(
                KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(), "no current key"));
        doThrow(new IllegalStateException("audit store is down")).when(auditWrapper)
                .logAudit(any(), any(), any(), any(), any());

        revoke(REVOKE_DS_KEY).andExpect(jsonPath("$.errors[0].errorCode").value("iaca_key_not_found"));

        auditedRevocation("iaca-admin", ActionStatus.ERROR);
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
