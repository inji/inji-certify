package io.mosip.certify.services;

import com.fasterxml.jackson.databind.JsonNode;
import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.constants.VCFormats;
import io.mosip.certify.core.constants.WarningConstants;
import io.mosip.certify.core.dto.*;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.core.exception.CredentialConfigException;
import io.mosip.certify.core.exception.CredentialConfigValidationException;
import io.mosip.certify.core.spi.CredentialConfigurationService;
import io.mosip.certify.entity.CredentialConfig;
import io.mosip.certify.entity.attributes.Claims;
import io.mosip.certify.repository.CredentialConfigRepository;
import io.mosip.certify.utils.CredentialConfigMapper;
import io.mosip.certify.utils.CredentialConfigMetadataResolver;
import io.mosip.certify.utils.IacaDocTypes;
import io.mosip.certify.validators.credentialconfigvalidators.*;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;
import io.mosip.certify.core.dto.Error;

import java.util.*;
import java.util.stream.Collectors;
import com.nimbusds.jose.JWSAlgorithm;
import com.authlete.cose.constants.COSEAlgorithms;

@Slf4j
@Component
@Transactional
public class CredentialConfigurationServiceImpl implements CredentialConfigurationService {

    private final CredentialConfigRepository credentialConfigRepository;

    private final CredentialConfigMapper credentialConfigMapper;

    @Value("${mosip.certify.domain.url}")
    private String credentialIssuer;

    @Value("${mosip.certify.allow-c-nonce:false}")
    private boolean allowCNonce;

    @Value("${mosip.certify.authorization.url}")
    private String authUrl;

    @Value("${server.servlet.path}")
    private String servletPath;

    @Value("${mosip.certify.plugin-mode}")
    private String pluginMode;

    @Value("#{${mosip.certify.credential-config.issuer.display}}")
    private List<Map<String, Object>> issuerDisplay;

    @Value("#{${mosip.certify.data-provider-plugin.credential-status.allowed-status-purposes:{}}}")
    private List<String> allowedCredentialStatusPurposes;

    @Value("#{${mosip.certify.credential-config.cryptographic-binding-methods-supported}}")
    private LinkedHashMap<String, List<String>> cryptographicBindingMethodsSupportedMap;

    @Value("#{${mosip.certify.credential-config.credential-signing-alg-values-supported}}")
    private LinkedHashMap<String, List<String>> credentialSigningAlgValuesSupportedMap;

    @Value("#{${mosip.certify.credential-config.proof-types-supported}}")
    private LinkedHashMap<String, Object> proofTypesSupported;

    @Value("#{${mosip.certify.signature-algo.key-alias-mapper}}")
    private Map<String, List<List<String>>> keyAliasMapper;

    @Value("#{${mosip.certify.credential-config.as-mapping:{}}}")
    private Map<String, String> authorizationServerMapping;

    @Value("${mosip.certify.claim169.qr-signing-algorithms:" + Constants.DEFAULT_CLAIM169_QR_SIGNING_ALGORITHMS + "}")
    private List<String> qrSigningAlgorithms;

    @Value("${mosip.certify.mdoc.iaca.enabled:false}")
    private boolean mdocIacaEnabled;

    private static final String CREDENTIAL_CONFIG_CACHE_NAME = "credentialConfig";

    public CredentialConfigurationServiceImpl(CredentialConfigRepository credentialConfigRepository,
                                              CredentialConfigMapper credentialConfigMapper) {
        this.credentialConfigRepository = credentialConfigRepository;
        this.credentialConfigMapper = credentialConfigMapper;
    }

    // The algorithms an mso_mdoc issuer may sign with. Only ES256 is supported, as HAIP requires for
    // an mdoc's issuerAuth; RS256 and ES256K are outside ISO 18013-5 altogether.
    private static final Map<String, Integer> COSE_ALGORITHM_INTEGER_MAP = Map.of(
        JWSAlgorithm.ES256.getName(), COSEAlgorithms.ES256
    );

    @Override
    public CredentialConfigResponse addCredentialConfiguration(CredentialConfigurationDTO credentialConfigurationDTO) {
        validateCredentialConfiguration(credentialConfigurationDTO, true);

        CredentialConfig credentialConfig = credentialConfigMapper.toEntity(credentialConfigurationDTO);
        validateAndApplyCredentialConfigMetadataAttributes(credentialConfigurationDTO, credentialConfig);
        return saveCredentialConfiguration(credentialConfig);
    }

    private CredentialConfigResponse saveCredentialConfiguration(CredentialConfig credentialConfig) {
        credentialConfig.setConfigId(UUID.randomUUID().toString());
        credentialConfig.setStatus(Constants.ACTIVE);

        CredentialConfig savedConfig = credentialConfigRepository.save(credentialConfig);
        log.info("Added credential configuration: {}", savedConfig.getConfigId());

        return toCredentialConfigResponse(savedConfig, credentialConfig, false);
    }

    /**
     * The Add/Update response. A Bearer Credential configuration carries a warning, since leaving out both
     * cryptographicBindingMethodsSupported and proofTypesSupported is all it takes to configure one. When
     * an Update turns a holder-bound configuration into a Bearer Credential, the warning says holder
     * binding was removed. A holder-bound configuration carries no warning.
     *
     * @param appliedConfig  the configuration as validated and passed to save
     * @param wasHolderBound whether the stored configuration was holder-bound before this Update
     */
    private CredentialConfigResponse toCredentialConfigResponse(CredentialConfig savedConfig, CredentialConfig appliedConfig,
                                                                boolean wasHolderBound) {
        CredentialConfigResponse credentialConfigResponse = new CredentialConfigResponse();
        credentialConfigResponse.setId(savedConfig.getCredentialConfigKeyId());
        credentialConfigResponse.setStatus(savedConfig.getStatus());

        if (CredentialConfigMetadataResolver.isBearerCredential(appliedConfig.getCredentialFormat(),
                appliedConfig.getCryptographicBindingMethodsSupported(), appliedConfig.getProofTypesSupported())) {
            credentialConfigResponse.getWarnings().add(wasHolderBound
                    ? new Warning(WarningConstants.HOLDER_BINDING_REMOVED, WarningConstants.HOLDER_BINDING_REMOVED_MESSAGE)
                    : new Warning(WarningConstants.BEARER_CREDENTIAL_CONFIGURED, WarningConstants.BEARER_CREDENTIAL_CONFIGURED_MESSAGE));
        }
        return credentialConfigResponse;
    }

    private void validateCredentialConfiguration(CredentialConfigurationDTO credentialConfig, boolean shouldCheckDuplicate) {
        validateCommonCredentialConfig(credentialConfig.getCredentialStatusPurposes(),credentialConfig.getVcTemplate(),credentialConfig.getQrSettings(),credentialConfig.getQrSignatureAlgo(),credentialConfig.getSignatureAlgo());
        validateIacaDocTypeSigningKey(credentialConfig);
        validateDocumentSignerKeyFormat(credentialConfig);

        switch (credentialConfig.getCredentialFormat()) {
            case VCFormats.LDP_VC:
                if (!LdpVcCredentialConfigValidator.isValidCheck(credentialConfig, pluginMode)) {
                    throw new CertifyException(ErrorConstants.LDP_VC_MANDATORY_FIELDS_MISSING, "Fields context, credentialType, signatureCryptoSuite and signatureAlgo (DataProvider plugin mode only) are mandatory for the ldp_vc format.");
                }
                if(shouldCheckDuplicate && LdpVcCredentialConfigValidator.isConfigAlreadyPresent(credentialConfig, credentialConfigRepository)) {
                    throw new CertifyException(ErrorConstants.LDP_VC_CONFIG_EXISTS, "Configuration already exists for the specified context and credentialType.");
                }
                validateKeyAliasMapperConfiguration(credentialConfig);
                break;
            case VCFormats.MSO_MDOC:
                if (!MsoMdocCredentialConfigValidator.isValidCheck(credentialConfig, pluginMode)) {
                    throw new CertifyException(ErrorConstants.MSO_MDOC_MANDATORY_FIELDS_MISSING, "Fields doctype and signatureAlgo (DataProvider plugin mode only) are mandatory for the mso_mdoc format.");
                }
                if(shouldCheckDuplicate && MsoMdocCredentialConfigValidator.isConfigAlreadyPresent(credentialConfig, credentialConfigRepository)) {
                    throw new CertifyException(ErrorConstants.MSO_MDOC_CONFIG_EXISTS, "Configuration already exists for the specified doctype.");
                }
                // decoded and parsed once for every template check below
                Optional<JsonNode> template = MsoMdocCredentialConfigValidator.parseTemplate(credentialConfig);
                MsoMdocCredentialConfigValidator.requireElementFields(template, pluginMode);
                MsoMdocCredentialConfigValidator.requireDocTypeMatches(credentialConfig, template, pluginMode);
                List<String> missingMdlElements = MsoMdocCredentialConfigValidator.findMissingMdlElements(credentialConfig, template, pluginMode);
                if (!missingMdlElements.isEmpty()) {
                    throw new CertifyException(ErrorConstants.MDL_MANDATORY_FIELDS_MISSING,
                            "An mDL template must contain every ISO/IEC 18013-5 mandatory element in the org.iso.18013.5.1 namespace, with a value other than null. Missing: "
                                    + String.join(", ", missingMdlElements) + ".");
                }
                List<String> missingPhotoIdElements = MsoMdocCredentialConfigValidator.findMissingPhotoIdElements(credentialConfig, template, pluginMode);
                if (!missingPhotoIdElements.isEmpty()) {
                    throw new CertifyException(ErrorConstants.PHOTO_ID_MANDATORY_FIELDS_MISSING,
                            "A Photo ID template must contain every ISO/IEC TS 23220-4 (Annex C) mandatory element in the org.iso.23220.1 namespace, with a value other than null. Missing: "
                                    + String.join(", ", missingPhotoIdElements) + ".");
                }
                MsoMdocCredentialConfigValidator.requireValidityInfoPlaceholders(template, pluginMode);
                MsoMdocCredentialConfigValidator.requireSupportedCborTags(template, pluginMode);
                // Certify signs the MSO with this key in DataProvider mode. signatureCryptoSuite plays no part
                // in an mdoc (see MsoMdocCredentialConfigValidator.isValidCheck), so only the key is checked.
                // An algorithm with no key at all is reported by CredentialConfigMetadataValidator instead.
                if (pluginMode.equals("DataProvider")
                        && !keyAliasMapper.getOrDefault(credentialConfig.getSignatureAlgo(), List.of()).isEmpty()) {
                    validateKeyAliasMapperKey(credentialConfig);
                }
                break;
            case VCFormats.DC_SD_JWT:
                if (!SdJwtCredentialConfigValidator.isValidCheck(credentialConfig, pluginMode)) {
                    throw new CertifyException(ErrorConstants.DC_SD_JWT_MANDATORY_FIELDS_MISSING, "Fields vct and signatureAlgo (DataProvider plugin mode only) are mandatory for the dc+sd-jwt format.");
                }
                if(shouldCheckDuplicate && SdJwtCredentialConfigValidator.isConfigAlreadyPresent(credentialConfig, credentialConfigRepository)) {
                    throw new CertifyException(ErrorConstants.DC_SD_JWT_CONFIG_EXISTS, "Configuration already exists for the specified vct.");
                }
                // sdClaim lists the selective disclosure paths, which only dc+sd-jwt uses, so it is checked only here.
                SdClaimValidator.validateSdClaim(credentialConfig.getSdClaim(), credentialConfig.getVcTemplate(), pluginMode);
                break;
            default:
                throw new CertifyException(ErrorConstants.UNSUPPORTED_FORMAT, "Unsupported credential format: " + credentialConfig.getCredentialFormat());
        }
    }

    private void validateCommonCredentialConfig(
            List<String> credentialStatusPurposes,
            String vcTemplate,
            List<Map<String, Object>> qrSettings,
            String qrSignatureAlgo,
            String signatureAlgo){
        if (credentialStatusPurposes != null && credentialStatusPurposes.size() > 1){
            throw new CertifyException(ErrorConstants.MULTIPLE_STATUS_PURPOSES_NOT_SUPPORTED, "Multiple credential status purposes are not supported. Please specify only one.");
        }

        if (credentialStatusPurposes != null && !credentialStatusPurposes.isEmpty() && !allowedCredentialStatusPurposes.contains(credentialStatusPurposes.getFirst())) {
            throw new CertifyException(ErrorConstants.INVALID_STATUS_PURPOSE, "Invalid credential status purpose. Allowed values are: " + allowedCredentialStatusPurposes);
        }

        if(pluginMode.equals("DataProvider") && (vcTemplate == null || vcTemplate.isEmpty())) {
            throw new CertifyException(ErrorConstants.CREDENTIAL_TEMPLATE_REQUIRED, "A Credential Template is required for issuers using the Data Provider plugin.");
        }

        if(qrSettings == null || qrSettings.isEmpty()) {
            if(qrSignatureAlgo != null) {
                throw new CertifyException(ErrorConstants.QR_SIGNATURE_ALGO_NOT_ALLOWED, "QR signature algorithm is not allowed when QR settings are not set.");

            }
        } else {
            validateQrSigningAlgorithm(qrSignatureAlgo, signatureAlgo);
            QrSettingsValidator.validateQrSettings(qrSettings, vcTemplate);
        }
    }

    /**
     * The Claim 169 QR is signed with qrSignatureAlgo, or with signatureAlgo when qrSignatureAlgo is not set,
     * and either must be in mosip.certify.claim169.qr-signing-algorithms.
     */
    private void validateQrSigningAlgorithm(String qrSignatureAlgo, String signatureAlgo) {
        if (StringUtils.hasText(qrSignatureAlgo)) {
            if (!qrSigningAlgorithms.contains(qrSignatureAlgo)) {
                throw new CertifyException(ErrorConstants.INVALID_QR_SIGNING_ALGORITHM, "The algorithm " + qrSignatureAlgo + " is not supported for QR signing. The supported values are: " + qrSigningAlgorithms);
            }
            if (!keyAliasMapper.containsKey(qrSignatureAlgo)) {
                throw new CertifyException(ErrorConstants.INVALID_QR_SIGNING_ALGORITHM, "No signing key is configured for the QR signing algorithm " + qrSignatureAlgo + " in mosip.certify.signature-algo.key-alias-mapper.");
            }
            if (!StringUtils.hasText(signatureAlgo)) {
                throw new CertifyException(ErrorConstants.QR_SIGNATURE_ALGO_NOT_ALLOWED, "QR signature algorithm is not allowed when signatureAlgo is not set.");
            }
        } else if (!StringUtils.hasText(signatureAlgo)) {
            throw new CertifyException(ErrorConstants.INVALID_QR_SIGNING_ALGORITHM, "Set signatureAlgo to an allowed QR signing algorithm, or provide both signatureAlgo and an allowed qrSignatureAlgo. Supported QR algorithms: " + qrSigningAlgorithms);
        } else if (!qrSigningAlgorithms.contains(signatureAlgo)) {
            throw new CertifyException(ErrorConstants.INVALID_QR_SIGNING_ALGORITHM, "The QR is signed with signatureAlgo " + signatureAlgo + " when qrSignatureAlgo is not set, and " + signatureAlgo + " is not supported for QR signing. Set qrSignatureAlgo to one of: " + qrSigningAlgorithms);
        }
    }

    /**
     * An mDL or a Photo ID is trusted by verifiers through the IACA root, which issues the Document Signer
     * certificate and publishes the CRL. In DataProvider mode Certify signs it, so its configuration must use the
     * Document Signer key, CERTIFY_ISO_MDL, with mosip.certify.mdoc.iaca.enabled=true. Other docTypes may use any
     * key. In VCIssuance mode the plugin signs the mdoc, so the key is not checked.
     */
    private void validateIacaDocTypeSigningKey(CredentialConfigurationDTO credentialConfig) {
        String docType = credentialConfig.getDocType();
        if (Constants.VC_ISSUANCE_PLUGIN_MODE.equals(pluginMode)
                || !VCFormats.MSO_MDOC.equals(credentialConfig.getCredentialFormat())
                || !IacaDocTypes.requiresIaca(docType)) {
            return;
        }
        if (!Constants.CERTIFY_ISO_MDL.equals(credentialConfig.getKeyManagerAppId())) {
            String currentKey = StringUtils.hasText(credentialConfig.getKeyManagerAppId())
                    ? ", not with " + credentialConfig.getKeyManagerAppId() : "";
            throw new CertifyException(ErrorConstants.MDOC_REQUIRES_IACA, "The docType " + docType + " must be signed"
                    + " with the Document Signer key, " + Constants.CERTIFY_ISO_MDL + ", whose certificate the IACA root"
                    + " issues" + currentKey + ".");
        }
        if (!mdocIacaEnabled) {
            throw new CertifyException(ErrorConstants.MDOC_REQUIRES_IACA, "The docType " + docType + " needs the IACA"
                    + " root: set mosip.certify.mdoc.iaca.enabled=true.");
        }
    }

    /**
     * The Document Signer certificate is issued for signing mdocs only (ISO/IEC 18013-5: key usage
     * digitalSignature and the critical extended key usage 1.0.18013.5.1.2), so its key signs no other format.
     * The key-alias-mapper lists it under ES256, which any format may use.
     * <p>
     * The QR code is signed with the credential's key when qrSignatureAlgo is not set, so an mso_mdoc configuration
     * with this key and qrSettings must set qrSignatureAlgo.
     * <p>
     * The IACA root issues the Document Signer certificate, so the key needs mosip.certify.mdoc.iaca.enabled=true.
     */
    private void validateDocumentSignerKeyFormat(CredentialConfigurationDTO credentialConfig) {
        if (Constants.VC_ISSUANCE_PLUGIN_MODE.equals(pluginMode)
                || !Constants.CERTIFY_ISO_MDL.equals(credentialConfig.getKeyManagerAppId())) {
            return;
        }
        if (!VCFormats.MSO_MDOC.equals(credentialConfig.getCredentialFormat())) {
            throw new CertifyException(ErrorConstants.KEY_NOT_ALLOWED_FOR_FORMAT, "The key " + Constants.CERTIFY_ISO_MDL
                    + " is the Document Signer key and signs only the mso_mdoc format, not "
                    + credentialConfig.getCredentialFormat() + ".");
        }
        if (!mdocIacaEnabled) {
            throw new CertifyException(ErrorConstants.KEY_NOT_ALLOWED_FOR_FORMAT, "The key " + Constants.CERTIFY_ISO_MDL
                    + " is the Document Signer key and needs mosip.certify.mdoc.iaca.enabled=true.");
        }
        List<Map<String, Object>> qrSettings = credentialConfig.getQrSettings();
        if (qrSettings != null && !qrSettings.isEmpty() && !StringUtils.hasText(credentialConfig.getQrSignatureAlgo())) {
            throw new CertifyException(ErrorConstants.KEY_NOT_ALLOWED_FOR_FORMAT, "The key " + Constants.CERTIFY_ISO_MDL
                    + " is the Document Signer key and does not sign QR codes. Set qrSignatureAlgo to sign the"
                    + " QR code with another key.");
        }
    }

    private void validateKeyAliasMapperConfiguration(CredentialConfigurationDTO credentialConfig) {
        if(Constants.VC_ISSUANCE_PLUGIN_MODE.equals(pluginMode)) {
            return;
        }
        String signatureCryptoSuite = credentialConfig.getSignatureCryptoSuite();
        String signatureAlgo = credentialConfig.getSignatureAlgo();

        if(signatureCryptoSuite != null) {
            if(!credentialSigningAlgValuesSupportedMap.containsKey(signatureCryptoSuite)) {
                throw new CertifyException(ErrorConstants.UNSUPPORTED_CRYPTO_SUITE, "Unsupported signature crypto suite: " + signatureCryptoSuite);
            }

            List<String> signatureAlgos = credentialSigningAlgValuesSupportedMap.get(signatureCryptoSuite);
            if(!signatureAlgos.contains(signatureAlgo)) {
                throw new CertifyException(ErrorConstants.UNSUPPORTED_SIGNATURE_ALGO, "Signature algorithm " + signatureAlgo + " is not supported for the crypto suite: " + signatureCryptoSuite);
            }
        }

        validateKeyAliasMapperKey(credentialConfig);
    }

    /**
     * keyManagerAppId and keyManagerRefId must be one of the pairs mosip.certify.signature-algo.key-alias-mapper
     * gives for signatureAlgo: the key Certify signs the credential with.
     */
    private void validateKeyAliasMapperKey(CredentialConfigurationDTO credentialConfig) {
        List<List<String>> keyAliasList = keyAliasMapper.get(credentialConfig.getSignatureAlgo());
        if (keyAliasList == null || keyAliasList.isEmpty()) {
            throw new CertifyException(ErrorConstants.KEY_CHOOSER_CONFIG_NOT_FOUND, "No key chooser configuration found for the signature crypto suite: " + credentialConfig.getSignatureCryptoSuite());
        }

        boolean isMatch = keyAliasList.stream()
                .anyMatch(pair ->
                        credentialConfig.getKeyManagerAppId() != null &&
                                pair.getFirst().equals(credentialConfig.getKeyManagerAppId()) &&
                                credentialConfig.getKeyManagerRefId() != null &&
                                pair.getLast().equals(credentialConfig.getKeyManagerRefId()));

        if (!isMatch) {
            throw new CertifyException(ErrorConstants.KEY_CHOOSER_APP_REF_NOT_FOUND, "No matching appId and refId found in the key chooser configuration.");
        }
    }

    /**
     * Validates cryptographic_binding_methods_supported, credential_signing_alg_values_supported and
     * proof_types_supported and stores them on the entity.
     * <p>
     * The deployment configuration is the allow-list every value is checked against, and never a source of
     * values: nothing is filled in from it, so what a configuration advertises is always what the issuer
     * declared for it. This holds on add and on update.
     * <p>
     * credential_signing_alg_values_supported is not taken from the request. It is what the credential is
     * signed with: the crypto suite for ldp_vc, the signatureAlgo for every other format, so what is
     * advertised and what is used to sign can never disagree.
     * <p>
     * A value listed more than once is kept once, in the order first given, and the request is not
     * rejected for it. This happens before validation, so a repeated value is also reported only once.
     * <p>
     * cryptographic_binding_methods_supported and proof_types_supported go together. With values for both,
     * holder binding is required. Omitted, null or empty for both, the configuration is a Bearer Credential:
     * both are stored as NULL and no proof is required at issuance. Only one of them, or only one empty, is
     * rejected with invalid_request, since the two must be given together. mso_mdoc cannot be a Bearer
     * Credential, as ISO/IEC 18013-5 requires deviceKeyInfo in the mobile security object.
     * <p>
     * Every failure across all three attributes is collected before anything is stored, so the caller
     * sees the whole payload's problems at once and nothing is partially saved.
     */
    private void validateAndApplyCredentialConfigMetadataAttributes(CredentialConfigurationDTO request, CredentialConfig credentialConfig) {
        // An mdoc's issuerAuth is signed with signatureAlgo alone, so a crypto suite sent with an mso_mdoc
        // request is not validated, and never stored.
        if (VCFormats.MSO_MDOC.equals(credentialConfig.getCredentialFormat())) {
            credentialConfig.setSignatureCryptoSuite(null);
        }
        List<String> bindingMethods = getDistinct(request.getCryptographicBindingMethodsSupported());
        String signatureAlgo = credentialConfig.getSignatureAlgo();
        Map<String, Object> proofTypes = getDistinctProofSigningAlgs(request.getProofTypesSupported());

        // Both omitted, null or empty is a Bearer Credential. Nothing is derived from the properties. Only one of
        // them, or only one empty, is rejected by the validators below, and so is an mso_mdoc declaring neither.
        boolean bearerCredentialRequested = CredentialConfigMetadataResolver.omitsBindingMethodsAndProofTypes(bindingMethods, proofTypes);
        boolean pluginModeAllowsBearerCredentials = !Constants.VC_ISSUANCE_PLUGIN_MODE.equals(pluginMode);

        List<io.mosip.certify.core.dto.Error> errors = new ArrayList<>();
        if (bearerCredentialRequested) {
            CredentialConfigMetadataValidator.validateBearerCredentialFormat(credentialConfig.getCredentialFormat(), errors);
            if (!pluginModeAllowsBearerCredentials) {
                errors.add(new io.mosip.certify.core.dto.Error(ErrorConstants.UNSUPPORTED_IN_CURRENT_PLUGIN_MODE,
                        "Bearer Credentials are not supported in the VCIssuance plugin mode."));
            }
        } else {
            CredentialConfigMetadataValidator.validateBindingMethods(bindingMethods,
                    credentialConfig.getCredentialFormat(), pluginModeAllowsBearerCredentials,
                    cryptographicBindingMethodsSupportedMap, errors);
        }
        int errorsBeforeSigningAlg = errors.size();
        CredentialConfigMetadataValidator.validateSigningAlg(signatureAlgo, credentialConfig.getCredentialFormat(),
                credentialConfig.getSignatureCryptoSuite(), credentialSigningAlgValuesSupportedMap,
                keyAliasMapper, pluginMode, errors);
        // An algorithm already rejected above is not reported a second time by the COSE check.
        if (errors.size() == errorsBeforeSigningAlg) {
            CredentialConfigMetadataValidator.validateCoseSigningAlg(signatureAlgo,
                    credentialConfig.getCredentialFormat(), COSE_ALGORITHM_INTEGER_MAP.keySet(), errors);
        }
        if (!bearerCredentialRequested) {
            CredentialConfigMetadataValidator.validateProofTypes(proofTypes, credentialConfig.getCredentialFormat(),
                    pluginModeAllowsBearerCredentials, proofTypesSupported, errors);
            CredentialConfigMetadataValidator.validateMdocProofSigningAlgs(credentialConfig.getCredentialFormat(),
                    proofTypes, proofTypesSupported, errors);
        }

        if (!errors.isEmpty()) {
            throw new CredentialConfigValidationException(errors);
        }

        credentialConfig.setCredentialSigningAlgValuesSupported(
                CredentialConfigMetadataResolver.resolveAdvertisedSigningAlgs(credentialConfig));
        if (bearerCredentialRequested) {
            credentialConfig.setCryptographicBindingMethodsSupported(null);
            credentialConfig.setProofTypesSupported(null);
            return;
        }
        credentialConfig.setCryptographicBindingMethodsSupported(bindingMethods);
        credentialConfig.setProofTypesSupported(proofTypes);
    }

    private static <T> List<T> getDistinct(List<T> values) {
        return values == null ? null : new ArrayList<>(new LinkedHashSet<>(values));
    }

    /**
     * The proof types with each proof_signing_alg_values_supported list de-duplicated. A proof type name
     * cannot repeat, being a JSON object key. Any other shape is passed through unchanged for the
     * validator to report.
     */
    private static Map<String, Object> getDistinctProofSigningAlgs(Map<String, Object> proofTypes) {
        if (proofTypes == null) {
            return null;
        }
        Map<String, Object> result = new LinkedHashMap<>();
        proofTypes.forEach((proofType, detail) -> {
            if (detail instanceof Map<?, ?> detailMap
                    && detailMap.get(Constants.PROOF_SIGNING_ALG_VALUES_SUPPORTED) instanceof List<?> algs) {
                Map<Object, Object> distinctDetail = new LinkedHashMap<>(detailMap);
                distinctDetail.put(Constants.PROOF_SIGNING_ALG_VALUES_SUPPORTED, getDistinct(algs));
                result.put(proofType, distinctDetail);
            } else {
                result.put(proofType, detail);
            }
        });
        return result;
    }

    @Override
    public CredentialConfigurationDTO getCredentialConfigurationById(String credentialConfigKeyId) {
        CredentialConfig credentialConfig = getActiveCredentialConfig(credentialConfigKeyId);

        CredentialConfigurationDTO credentialConfigurationDTO = credentialConfigMapper.toDto(credentialConfig);
        // The signing algorithm is returned as signatureAlgo. The stored binding methods and proof types are
        // returned as they are; a configuration created before these attributes were stored carries none, and
        // keeps returning the values it always has. A Bearer Credential returns neither.
        if (!CredentialConfigMetadataResolver.isBearerCredential(credentialConfig.getCredentialFormat(),
                credentialConfig.getCryptographicBindingMethodsSupported(), credentialConfig.getProofTypesSupported())) {
            if (credentialConfigurationDTO.getCryptographicBindingMethodsSupported() == null) {
                credentialConfigurationDTO.setCryptographicBindingMethodsSupported(
                        CredentialConfigMetadataResolver.deriveBindingMethods(credentialConfig.getCredentialFormat(),
                                cryptographicBindingMethodsSupportedMap));
            }
            Map<String, Object> storedProofTypes = credentialConfigurationDTO.getProofTypesSupported();
            credentialConfigurationDTO.setProofTypesSupported(CredentialConfigMetadataResolver.resolveProofTypes(
                    storedProofTypes == null || storedProofTypes.isEmpty() ? proofTypesSupported : storedProofTypes,
                    proofTypesSupported));
        }
        return credentialConfigurationDTO;
    }

    private CredentialConfig getActiveCredentialConfig(String credentialConfigKeyId) {
        Optional<CredentialConfig> optional = credentialConfigRepository.findByCredentialConfigKeyId(credentialConfigKeyId);

        if(optional.isEmpty()) {
            throw new CredentialConfigException(ErrorConstants.CONFIG_NOT_FOUND_BY_ID, "Configuration not found for the provided ID: " + credentialConfigKeyId);
        }

        CredentialConfig credentialConfig = optional.get();
        if(!credentialConfig.getStatus().equals(Constants.ACTIVE)) {
            throw new CertifyException(ErrorConstants.CONFIG_NOT_ACTIVE, "Configuration is inactive.");
        }
        return credentialConfig;
    }

    /**
     * NOTE: Using @credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId(#id) will cause
     * an additional database lookup for CredentialConfig by id within the key generator.
     * This is a trade-off for using declarative @CacheEvict on this method signature.
     * The alternative is manual CacheManager.evict() after fetching the object once in this method.
     */
    @Override
    @CacheEvict(cacheNames = CREDENTIAL_CONFIG_CACHE_NAME, key = "@credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId(#credentialConfigKeyId)", condition = "#credentialConfigKeyId != null")
    public CredentialConfigResponse updateCredentialConfiguration(String credentialConfigKeyId, CredentialConfigurationDTO credentialConfigurationDTO){
        Optional<CredentialConfig> optional = credentialConfigRepository.findByCredentialConfigKeyId(credentialConfigKeyId);

        if(optional.isEmpty()) {
            log.warn("Configuration not found for update with id: {}", credentialConfigKeyId);
            throw new CredentialConfigException(ErrorConstants.CONFIG_NOT_FOUND_FOR_UPDATE, "Configuration not found for update with ID: " + credentialConfigKeyId);
        }

        CredentialConfig credentialConfig = optional.get();
        // Read before the update overwrites the stored values, to tell whether this Update removes holder binding.
        boolean wasHolderBound = !CredentialConfigMetadataResolver.isBearerCredential(credentialConfig.getCredentialFormat(),
                credentialConfig.getCryptographicBindingMethodsSupported(), credentialConfig.getProofTypesSupported());
        credentialConfigMapper.updateEntityFromDto(credentialConfigurationDTO, credentialConfig);

        validateCredentialConfiguration(credentialConfigMapper.toDto(credentialConfig), false);

        validateAndApplyCredentialConfigMetadataAttributes(credentialConfigurationDTO, credentialConfig);

        CredentialConfig savedConfig = credentialConfigRepository.save(credentialConfig);
        log.info("Updated credential configuration: {}", savedConfig.getConfigId());

        return toCredentialConfigResponse(savedConfig, credentialConfig, wasHolderBound);
    }

    /**
     * NOTE: Using @credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId(#id) will cause
     * an additional database lookup for CredentialConfig by id within the key generator.
     * This is a trade-off for using declarative @CacheEvict on this method signature.
     */
    @Override
    @Transactional
    @CacheEvict(cacheNames = CREDENTIAL_CONFIG_CACHE_NAME,
            key = "@credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId(#credentialConfigKeyId)",
            beforeInvocation = true)
    public String deleteCredentialConfigurationById(String credentialConfigKeyId) {
        Optional<CredentialConfig> optional = credentialConfigRepository.findByCredentialConfigKeyId(credentialConfigKeyId) ;

        if(optional.isEmpty()) {
            log.warn("Configuration not found for delete with id: {}", credentialConfigKeyId);
            throw new CredentialConfigException(ErrorConstants.CONFIG_NOT_FOUND_FOR_DELETE, "Configuration not found for delete with ID: " + credentialConfigKeyId);
        }

        // The object is fetched once here.
        // The @CacheEvict's key SpEL will cause CredentialCacheKeyGenerator to fetch it again.
        credentialConfigRepository.delete(optional.get());
        log.info("Deleted credential configuration: {}", credentialConfigKeyId);
        return credentialConfigKeyId;
    }

    @Override
    public CredentialIssuerMetadataDTO fetchCredentialIssuerMetadata() {
        List<CredentialConfig> credentialConfigList = credentialConfigRepository.findAll()
                .stream()
                .filter(config -> Constants.ACTIVE.equals(config.getStatus()))
                .toList();

        return buildMetadata(credentialConfigList);
    }

    /**
     * Checks every active configuration once the application is up, so a stored configuration that cannot
     * be advertised is reported at startup rather than first noticed by a wallet. It is logged, not fatal:
     * the metadata endpoint skips such a configuration and keeps serving the rest.
     *
     * <p>It runs outside the class-level transaction. Inside it, a failed load would mark that transaction
     * rollback-only, and committing it would then fail startup even though the error was caught.
     */
    @EventListener(ApplicationReadyEvent.class)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void validateStoredConfigurations() {
        List<CredentialConfig> active;
        try {
            active = credentialConfigRepository.findAll()
                    .stream()
                    .filter(config -> Constants.ACTIVE.equals(config.getStatus()))
                    .toList();
        } catch (RuntimeException e) {
            log.error("Stored credential configurations could not be loaded for the startup check", e);
            return;
        }
        long invalid = active.stream().filter(config -> tryBuildSupportedDTO(config) == null).count();
        if (invalid > 0) {
            log.error("{} of {} active credential configurations cannot be advertised in the issuer metadata",
                    invalid, active.size());
        }
    }

    private CredentialIssuerMetadataDTO buildMetadata(List<CredentialConfig> credentialConfigList) {
        CredentialIssuerMetadataDTO credentialIssuerMetadata = new CredentialIssuerMetadataDTO();
        Map<String, CredentialConfigurationSupportedDTO> credentialConfigurationSupportedMap = new HashMap<>();

        for (CredentialConfig credentialConfig : credentialConfigList) {
            CredentialConfigurationSupportedDTO dto = tryBuildSupportedDTO(credentialConfig);
            if (dto != null) {
                credentialConfigurationSupportedMap.put(credentialConfig.getCredentialConfigKeyId(), dto);
            }
        }

        credentialIssuerMetadata.setCredentialConfigurationSupportedDTO(credentialConfigurationSupportedMap);
        populateCommonMetadataFields(credentialIssuerMetadata);
        return credentialIssuerMetadata;
    }

    /**
     * One configuration that cannot be advertised must not take the issuer metadata down for every
     * credential type, so the failure is logged against that configuration and it is left out.
     *
     * @return the advertised entry, or {@code null} when this configuration cannot be advertised
     */
    private CredentialConfigurationSupportedDTO tryBuildSupportedDTO(CredentialConfig credentialConfig) {
        try {
            return buildSupportedDTO(credentialConfig);
        } catch (RuntimeException e) {
            log.error("Credential configuration {} is left out of the issuer metadata: {}",
                    credentialConfig.getCredentialConfigKeyId(), e.getMessage(), e);
            return null;
        }
    }

    private CredentialConfigurationSupportedDTO buildSupportedDTO(CredentialConfig credentialConfig) {
        CredentialConfigurationSupportedDTO dto = mapToSupportedDTO(credentialConfig);
        // The configuration advertises what it signs with - its crypto suite for ldp_vc, its algorithm
        // otherwise - so a wallet is never told of something the credential is not actually signed with.
        List<String> algs = CredentialConfigMetadataResolver.resolveAdvertisedSigningAlgs(credentialConfig);
        if (algs.isEmpty()) {
            algs = null;
        }

        // A configuration written before these attributes were stored carries neither, so the same
        // defaults the Get API resolves are applied here too - what a wallet reads and what an
        // issuer reads back stay the same. A Bearer Credential advertises neither.
        if (!CredentialConfigMetadataResolver.isBearerCredential(credentialConfig.getCredentialFormat(),
                credentialConfig.getCryptographicBindingMethodsSupported(), credentialConfig.getProofTypesSupported())) {
            if (dto.getCryptographicBindingMethodsSupported() == null) {
                dto.setCryptographicBindingMethodsSupported(
                        CredentialConfigMetadataResolver.deriveBindingMethods(credentialConfig.getCredentialFormat(),
                                cryptographicBindingMethodsSupportedMap));
            }
            Map<String, Object> storedProofTypes = credentialConfig.getProofTypesSupported();
            dto.setProofTypesSupported(CredentialConfigMetadataResolver.resolveProofTypes(
                    storedProofTypes == null || storedProofTypes.isEmpty() ? proofTypesSupported : storedProofTypes,
                    proofTypesSupported));
        }

        if (VCFormats.MSO_MDOC.equals(credentialConfig.getCredentialFormat()) && algs != null) {
            List<Object> coseAlgs = new ArrayList<>();
            for (String alg : algs) {
                coseAlgs.add(getCoseAlgorithm(alg));
            }
            dto.setCredentialSigningAlgValuesSupported(coseAlgs);
        } else {
            dto.setCredentialSigningAlgValuesSupported(algs != null ? new ArrayList<>(algs) : null);
        }
        return dto;
    }

    public Integer getCoseAlgorithm(String signAlgorithm) {
        if (signAlgorithm == null) {
            throw new IllegalArgumentException("Missing COSE signing algorithm");
        }
        Integer coseAlg = COSE_ALGORITHM_INTEGER_MAP.get(signAlgorithm);
        if (coseAlg == null) {
            throw new IllegalArgumentException("Unsupported COSE signing algorithm for mso_mdoc: " + signAlgorithm);
        }
        return coseAlg;
    }

    private void populateCommonMetadataFields(CredentialIssuerMetadataDTO metadata) {
        metadata.setCredentialIssuer(credentialIssuer);
        metadata.setAuthorizationServers(resolveAuthorizationServers());
        metadata.setCredentialEndpoint(buildCredentialEndpoint());
        metadata.setDisplay(issuerDisplay);
        if (allowCNonce) metadata.setNonceEndpoint(buildNonceEndpoint());
    }

    private String buildNonceEndpoint() {
        return credentialIssuer + servletPath + "/nonce";
    }

    private List<String> resolveAuthorizationServers() {
        Set<String> allServers = new LinkedHashSet<>();

        if (StringUtils.hasText(authUrl)) {
            Arrays.stream(authUrl.split(","))
                    .map(String::trim)
                    .filter(StringUtils::hasText)
                    .forEach(allServers::add);
        }

        if (authorizationServerMapping != null) {
            authorizationServerMapping.values().stream()
                    .filter(StringUtils::hasText)
                    .map(String::trim)
                    .forEach(allServers::add);
        }

        return new ArrayList<>(allServers);
    }

    private String buildCredentialEndpoint() {
        return credentialIssuer + servletPath + "/issuance/credential";
    }

    private CredentialConfigurationSupportedDTO mapToSupportedDTO(CredentialConfig credentialConfig) {
        CredentialConfigurationSupportedDTO credentialConfigurationSupported = new CredentialConfigurationSupportedDTO();
        CredentialConfigurationDTO credentialConfigurationDTO = credentialConfigMapper.toDto(credentialConfig);
        credentialConfigurationSupported.setFormat(credentialConfigurationDTO.getCredentialFormat());
        credentialConfigurationSupported.setScope(credentialConfigurationDTO.getScope());
        credentialConfigurationSupported.setCryptographicBindingMethodsSupported(credentialConfig.getCryptographicBindingMethodsSupported());
        credentialConfigurationSupported.setProofTypesSupported(credentialConfig.getProofTypesSupported());

        CredentialMetadataDTO credentialMetadataDTO = new CredentialMetadataDTO();
        credentialMetadataDTO.setDisplay(credentialConfigurationDTO.getMetaDataDisplay());
        if (VCFormats.LDP_VC.equals(credentialConfig.getCredentialFormat())) {
            CredentialDefinition credentialDefinition = new CredentialDefinition();
            credentialDefinition.setType(credentialConfigurationDTO.getCredentialTypes());
            credentialDefinition.setContext(credentialConfigurationDTO.getContextURLs());
            credentialConfigurationSupported.setCredentialDefinition(credentialDefinition);
            credentialMetadataDTO.setClaims(mapStandardClaims(credentialConfig.getClaims()));
        } else if (VCFormats.MSO_MDOC.equals(credentialConfig.getCredentialFormat())) {
            credentialConfigurationSupported.setDocType(credentialConfig.getDocType());
            credentialMetadataDTO.setClaims(mapMDocClaims(credentialConfig.getMsoMdocClaims()));
        } else if (VCFormats.DC_SD_JWT.equals(credentialConfig.getCredentialFormat())) {
            credentialConfigurationSupported.setVct(credentialConfig.getSdJwtVct());
            credentialMetadataDTO.setClaims(mapStandardClaims(credentialConfig.getSdJwtClaims()));
        }
        credentialConfigurationSupported.setCredentialMetadataDTO(credentialMetadataDTO);

        return credentialConfigurationSupported;
    }

    private List<CredentialMetadataDTO.Claims> mapStandardClaims(Map<String, Claims> claims) {
        if (claims == null) return Collections.emptyList();
        return claims.entrySet().stream()
                .map(entry -> buildClaimObject(Collections.singletonList(entry.getKey()), entry.getValue()))
                .collect(Collectors.toList());
    }

    private List<CredentialMetadataDTO.Claims> mapMDocClaims(Map<String, Map<String, Claims>> mDocClaims) {
        if (mDocClaims == null) return Collections.emptyList();
        return mDocClaims.entrySet().stream()
                .filter(namespace -> namespace.getValue() != null)
                .flatMap(namespace -> namespace.getValue().entrySet().stream()
                        .map(entry -> buildClaimObject(Arrays.asList(namespace.getKey(), entry.getKey()), entry.getValue())))
                .collect(Collectors.toList());
    }

    private CredentialMetadataDTO.Claims buildClaimObject(List<String> path, Claims value) {
        CredentialMetadataDTO.Claims claim = new CredentialMetadataDTO.Claims();
        claim.setPath(path);
        if (value != null) {
            if (value.getDisplay() != null) {
                List<ClaimsDisplayFieldsConfigDTO.Display> displayList = value.getDisplay().stream()
                        .map(d -> new ClaimsDisplayFieldsConfigDTO.Display(d.getName(), d.getLocale()))
                        .collect(Collectors.toList());
                claim.setDisplay(displayList);
            }
            claim.setMandatory(value.isMandatory());
        }
        return claim;
    }
}
