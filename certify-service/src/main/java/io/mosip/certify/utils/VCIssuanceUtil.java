package io.mosip.certify.utils;

import com.nimbusds.jwt.SignedJWT;
import foundation.identity.jsonld.JsonLDObject;
import io.mosip.certify.core.constants.*;
import io.mosip.certify.core.dto.*;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.api.dto.VCResult;

import io.mosip.certify.services.VCICacheService;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;

import java.text.ParseException;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.*;

@Slf4j
public class VCIssuanceUtil {

    private VCIssuanceUtil() {
        // Private constructor to prevent instantiation
    }

    public static String validateAndGetClientNonce(VCICacheService vciCacheService,
                                                   String proof, Logger log, String nonceEndpoint) {
        boolean hasNonceEndpoint = nonceEndpoint != null && !nonceEndpoint.isEmpty();
        String proofJwtNonce = null;
        boolean proofJwtHasNonceClaim;
        try {
            SignedJWT proofJwt = SignedJWT.parse(proof);
            Map<String, Object> proofClaims = proofJwt.getJWTClaimsSet().getClaims();
            proofJwtHasNonceClaim = proofClaims.containsKey("nonce");
            if (proofJwtHasNonceClaim && hasNonceEndpoint) {
                proofJwtNonce = proofJwt.getJWTClaimsSet().getStringClaim("nonce");
                if (StringUtils.isBlank(proofJwtNonce)) {
                    log.error("Nonce claim is present in proof JWT but is blank");
                    throw new CertifyException(VCIErrorConstants.INVALID_PROOF, "Nonce claim must not be empty.");
                }
            }
        }
        catch (ParseException e) {
            // check iff specific error exists for invalid holderKey
            throw new CertifyException(VCIErrorConstants.INVALID_PROOF, "Error encountered during proof jwt parsing.");
        }

        if (proofJwtHasNonceClaim != hasNonceEndpoint) {
            if (proofJwtHasNonceClaim) {
                throw new CertifyException(
                        VCIErrorConstants.INVALID_PROOF,
                        "nonce claim is present, but issuer doesn't support nonce"
                );
            } else {
                throw new CertifyException(
                        VCIErrorConstants.INVALID_PROOF,
                        "nonce claim is missing, but issuer support nonce"
                );
            }
        }

        if (proofJwtNonce != null) {
            VCIssuanceTransaction transaction = vciCacheService.getNonceTransaction(proofJwtNonce);

            int cNonceExpire;

            if (transaction == null) {
                log.error("Nonce Transaction could not be found");
                throw new CertifyException(NonceErrorConstants.INVALID_NONCE, "c_nonce is invalid or expired");
            } else {
                cNonceExpire = transaction.getCNonceExpireSeconds();
            }

            long issuedEpoch = transaction.getCNonceIssuedEpoch();

            boolean nonceExpired = (cNonceExpire <= 0 ||
                    (issuedEpoch + cNonceExpire) < LocalDateTime.now(ZoneOffset.UTC).toEpochSecond(ZoneOffset.UTC));

            if (nonceExpired) {
                throw new CertifyException(NonceErrorConstants.NONCE_EXPIRED, "c_nonce is expired.");
            }

            return transaction.getCNonce();
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    public static CredentialResponse<?> getCredentialResponse(String format, List<VCResult<?>> vcResults) {
        switch (format) {
            case VCFormats.LDP_VC:
                CredentialResponse<JsonLDObject> ldpVcResponse = new CredentialResponse<>();
                List<CredentialResponse.CredentialWrapper<JsonLDObject>> ldpVcCredentials = new ArrayList<>();
                for (VCResult<?> vcResult : vcResults) {
                    CredentialResponse.CredentialWrapper<JsonLDObject> credentialWrapper = new CredentialResponse.CredentialWrapper<>();
                    credentialWrapper.setCredential((JsonLDObject) vcResult.getCredential());
                    ldpVcCredentials.add(credentialWrapper);
                }
                ldpVcResponse.setCredentials(ldpVcCredentials);
                return ldpVcResponse;

            case VCFormats.DC_SD_JWT:
            case VCFormats.MSO_MDOC:
                CredentialResponse<String> stringResponse = new CredentialResponse<>();
                List<CredentialResponse.CredentialWrapper<String>> credentials = new ArrayList<>();
                for (VCResult<?> vcResult : vcResults) {
                    CredentialResponse.CredentialWrapper<String> credentialWrapper = new CredentialResponse.CredentialWrapper<>();
                    credentialWrapper.setCredential((String) vcResult.getCredential());
                    credentials.add(credentialWrapper);
                }
                stringResponse.setCredentials(credentials);
                return stringResponse;

            default:
                throw new CertifyException(VCIErrorConstants.UNSUPPORTED_CREDENTIAL_FORMAT, " Input format " + format);
        }
    }

    /**
     * OpenID4VCI 1.0, 8.2: a credential request carries credential_configuration_id or credential_identifier,
     * never both. This issuer never returns credential_identifiers, so a non-blank credential_identifier sent alone
     * is unknown (8.3.1.2); a request with neither field, with a blank one, or with both is malformed.
     */
    public static void validateCredentialRequestIds(CredentialRequest credentialRequest) {
        String credentialIdentifier = credentialRequest.getCredentialIdentifier();
        String credentialConfigId = credentialRequest.getCredentialConfigId();
        // OpenID4VCI 1.0, 8.2: the two must not be sent together.
        if (credentialIdentifier != null && credentialConfigId != null) {
            throw new CertifyException(VCIErrorConstants.INVALID_CREDENTIAL_REQUEST,
                    "credential_identifier and credential_configuration_id must not both be present.");
        }

        if (credentialIdentifier != null) {
            if (StringUtils.isBlank(credentialIdentifier)) {
                throw new CertifyException(VCIErrorConstants.INVALID_CREDENTIAL_REQUEST,
                        "credential_identifier must not be blank.");
            }
            throw new CertifyException(VCIErrorConstants.UNKNOWN_CREDENTIAL_IDENTIFIER,
                    "The requested credential identifier is unknown: this credential issuer does not return credential_identifiers in its token response, so credential_configuration_id must be used.");
        }
        if (credentialConfigId == null) {
            throw new CertifyException(VCIErrorConstants.INVALID_CREDENTIAL_REQUEST,
                    "credential_configuration_id is required.");
        }
        if (StringUtils.isBlank(credentialConfigId)) {
            throw new CertifyException(VCIErrorConstants.INVALID_CREDENTIAL_REQUEST,
                    "credential_configuration_id must not be blank.");
        }
    }

    /**
     * A proof is required unless the configuration is a Bearer Credential, as decided by
     * CredentialConfigMetadataResolver.isBearerCredential.
     */
    public static boolean requiresProof(CredentialConfigurationSupported credentialConfigurationSupported) {
        return !CredentialConfigMetadataResolver.isBearerCredential(credentialConfigurationSupported.getFormat(),
                credentialConfigurationSupported.getCryptographicBindingMethodsSupported(),
                credentialConfigurationSupported.getProofTypesSupported());
    }

    /**
     * Whether the request carries at least one proof. proofs omitted, {} and {"jwt": []} all carry none,
     * so they are rejected the same way for a configuration that requires a proof.
     */
    public static boolean hasProofs(CredentialRequest credentialRequest) {
        Map<ProofType, List<String>> proofs = credentialRequest.getProofs();
        return proofs != null && proofs.values().stream().anyMatch(values -> values != null && !values.isEmpty());
    }

    public static Optional<CredentialConfigurationSupported> getScopeCredentialMapping(
            String scope,
            String credentialConfigId,
            CredentialIssuerMetadataDTO credentialIssuerMetadataDTO) {

        Map<String, CredentialConfigurationSupportedDTO> supportedCredentials =
                credentialIssuerMetadataDTO.getCredentialConfigurationSupportedDTO();

        CredentialConfigurationSupportedDTO credentialConfig = supportedCredentials.get(credentialConfigId);
        if(credentialConfig == null) {
            // OpenID4VCI 1.0, 8.3.1.2: an id this issuer doesn't offer is unknown_credential_configuration.
            // invalid_credential_request is for a malformed request, such as a missing id.
            throw new CertifyException(VCIErrorConstants.UNKNOWN_CREDENTIAL_CONFIGURATION,
                    "The requested credential configuration is unknown: this credential issuer does not offer the given credential_configuration_id.");
        }

        if(!Objects.equals(scope, credentialConfig.getScope())){
            return Optional.empty();
        }

        CredentialConfigurationSupported credentialConfigurationSupported = new CredentialConfigurationSupported();
        credentialConfigurationSupported.setFormat(credentialConfig.getFormat());
        credentialConfigurationSupported.setScope(credentialConfig.getScope());
        credentialConfigurationSupported.setId(credentialConfigId);
        credentialConfigurationSupported.setCryptographicBindingMethodsSupported(
                credentialConfig.getCryptographicBindingMethodsSupported());
        // proof_types_supported is NULL for a Bearer Credential. The empty map keeps every consumer,
        // including the proof validators, free of a null check of its own.
        credentialConfigurationSupported.setProofTypesSupported(
                credentialConfig.getProofTypesSupported() != null
                        ? credentialConfig.getProofTypesSupported()
                        : Collections.emptyMap());
        if (credentialConfig.getCredentialDefinition() != null) {
            credentialConfigurationSupported.setTypes(credentialConfig.getCredentialDefinition().getType());
            credentialConfigurationSupported.setContext(credentialConfig.getCredentialDefinition().getContext());
        }

        if(credentialConfig.getFormat().equals(VCFormats.DC_SD_JWT)) {
            credentialConfigurationSupported.setVct(credentialConfig.getVct());
        } else if(credentialConfig.getFormat().equals(VCFormats.MSO_MDOC)) {
            credentialConfigurationSupported.setDocType(credentialConfig.getDocType());
        }


        return Optional.of(credentialConfigurationSupported);
    }
}