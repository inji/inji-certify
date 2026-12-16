package io.mosip.certify.validators.credentialconfigvalidators;

import com.nimbusds.jose.JWSAlgorithm;
import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.constants.VCFormats;
import io.mosip.certify.core.dto.Error;
import io.mosip.certify.utils.CredentialConfigMetadataResolver;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Validates the three per-configuration metadata attributes — cryptographic_binding_methods_supported,
 * credential_signing_alg_values_supported and proof_types_supported — against what the deployment
 * declares for them. credential_signing_alg_values_supported is not taken from the request: it is the
 * configuration's signatureAlgo, so that is what is validated for it.
 * <p>
 * cryptographicBindingMethodsSupported and proofTypesSupported go together, and nothing is filled in
 * from the deployment configuration, which is the allow-list only. With values for both, the
 * configuration requires holder binding and the values are validated. Omitted, null or empty for both, it is
 * a Bearer Credential. Only one of them, or only one empty, is rejected.
 * signatureAlgo is mandatory in DataProvider mode.
 * <p>
 * Every method appends to the caller's error list rather than throwing, so a single request reports
 * all of its problems at once instead of one per round trip. The declared values are passed in rather
 * than injected, keeping the class a pure function of request and configuration.
 */
public class CredentialConfigMetadataValidator {

    private static final String BINDING_METHODS_ATTRIBUTE = "cryptographicBindingMethodsSupported";
    private static final String SIGNING_ALG_ATTRIBUTE = "signatureAlgo";
    private static final String PROOF_TYPES_ATTRIBUTE = "proofTypesSupported";

    /**
     * The proof signing algorithms an mso_mdoc configuration may list. The proof key becomes the mDL
     * device key, which shall use a Table 22 curve (ISO/IEC 18013-5, 9.1.3.4), and Certify supports
     * only P-256 device keys, so ES256 is the only one.
     */
    public static final List<String> MDOC_PROOF_SIGNING_ALGS = List.of(JWSAlgorithm.ES256.getName());

    private CredentialConfigMetadataValidator() {
    }

    public static void validateBindingMethods(List<String> requested, String credentialFormat,
                                              boolean pluginModeAllowsBearerCredentials,
                                              Map<String, List<String>> declaredBindingMethodsByFormat,
                                              List<Error> errors) {
        if (requested == null || requested.isEmpty()) {
            errors.add(missingBindingAttributeError(BINDING_METHODS_ATTRIBUTE,
                    isBearerCredentialAllowed(credentialFormat, pluginModeAllowsBearerCredentials)));
            return;
        }

        List<String> declared = declaredBindingMethodsByFormat.get(credentialFormat);
        if (declared == null || declared.isEmpty()) {
            errors.add(buildError(ErrorConstants.CRYPTOGRAPHIC_BINDING_CONFIG_NOT_FOUND,
                    "No cryptographic binding methods are declared for the credential format: " + credentialFormat));
            return;
        }

        for (String bindingMethod : requested) {
            if (!declared.contains(bindingMethod)) {
                errors.add(buildError(ErrorConstants.UNSUPPORTED_CRYPTOGRAPHIC_BINDING_METHOD,
                        "The cryptographic binding method " + bindingMethod + " is not supported for the credential format "
                                + credentialFormat + ". The supported values are: " + declared));
            }
        }
    }

    /**
     * The configuration's signatureAlgo is the one algorithm it signs with, and so what it advertises in
     * credential_signing_alg_values_supported (an ldp_vc configuration advertises its crypto suite
     * instead). It is mandatory in DataProvider mode, where Certify signs the credential, and optional in
     * VCIssuance mode, where the plugin signs it. Nothing is filled in from the deployment configuration
     * when it is left out, and a value that is sent is validated in both modes.
     * <p>
     * An ldp_vc configuration is checked against the algorithms declared for its crypto suite in
     * mosip.certify.credential-config.credential-signing-alg-values-supported. mso_mdoc and dc+sd-jwt
     * carry no crypto suite, so they are checked against mosip.certify.signature-algo.key-alias-mapper
     * only: an algorithm the deployment holds no signing key for cannot be used.
     */
    public static void validateSigningAlg(String signatureAlgo, String credentialFormat, String signatureCryptoSuite,
                                          Map<String, List<String>> declaredSigningAlgsByCryptoSuite,
                                          Map<String, List<List<String>>> keyAliasMapper,
                                          String pluginMode, List<Error> errors) {
        boolean missing = signatureAlgo == null || signatureAlgo.isEmpty();
        if (missing && "DataProvider".equals(pluginMode)) {
            errors.add(buildError(mandatoryFieldsMissingCode(credentialFormat),
                    SIGNING_ALG_ATTRIBUTE + " is mandatory for the " + credentialFormat + " format."));
            return;
        }

        if (!VCFormats.LDP_VC.equals(credentialFormat)) {
            if (missing) {
                return;
            }
            List<List<String>> keyAliases = keyAliasMapper.get(signatureAlgo);
            if (keyAliases == null || keyAliases.isEmpty()) {
                errors.add(buildError(ErrorConstants.KEY_CHOOSER_CONFIG_NOT_FOUND,
                        "No key chooser configuration found for the signature algorithm " + signatureAlgo
                                + ". The supported values are: " + keyAliasMapper.keySet()));
            }
            return;
        }

        List<String> declared = signatureCryptoSuite == null ? null : declaredSigningAlgsByCryptoSuite.get(signatureCryptoSuite);
        if (declared == null) {
            errors.add(buildError(ErrorConstants.UNSUPPORTED_CRYPTO_SUITE,
                    "Unsupported signature crypto suite: " + signatureCryptoSuite));
            return;
        }

        if (!missing && !declared.contains(signatureAlgo)) {
            errors.add(buildError(ErrorConstants.UNSUPPORTED_SIGNATURE_ALGO,
                    "Signature algorithm " + signatureAlgo + " is not supported for the crypto suite: "
                            + signatureCryptoSuite + ". The supported values are: " + declared));
        }
    }

    /**
     * A missing signatureAlgo is reported with the format's own mandatory-fields code, as the format's
     * mandatory-field check does.
     */
    private static String mandatoryFieldsMissingCode(String credentialFormat) {
        return switch (credentialFormat) {
            case VCFormats.LDP_VC -> ErrorConstants.LDP_VC_MANDATORY_FIELDS_MISSING;
            case VCFormats.MSO_MDOC -> ErrorConstants.MSO_MDOC_MANDATORY_FIELDS_MISSING;
            case VCFormats.DC_SD_JWT -> ErrorConstants.DC_SD_JWT_MANDATORY_FIELDS_MISSING;
            default -> ErrorConstants.INVALID_REQUEST;
        };
    }

    /**
     * An mso_mdoc credential is advertised with COSE algorithm identifiers, so an algorithm with no COSE
     * equivalent cannot be used for that format. This is the format's own constraint rather than the
     * deployment's, so it applies even to an algorithm the deployment declares for the crypto suite.
     */
    public static void validateCoseSigningAlg(String signatureAlgo, String credentialFormat,
                                              Set<String> coseSigningAlgs, List<Error> errors) {
        if (!VCFormats.MSO_MDOC.equals(credentialFormat) || signatureAlgo == null || signatureAlgo.isEmpty()) {
            return;
        }

        if (!coseSigningAlgs.contains(signatureAlgo)) {
            errors.add(buildError(ErrorConstants.UNSUPPORTED_CREDENTIAL_SIGNING_ALG,
                    "The credential signing algorithm " + signatureAlgo + " is not supported for the credential format "
                            + VCFormats.MSO_MDOC + ". The supported values are: " + coseSigningAlgs));
        }
    }

    public static void validateProofTypes(Map<String, Object> requested, String credentialFormat,
                                          boolean pluginModeAllowsBearerCredentials,
                                          Map<String, Object> declaredProofTypes,
                                          List<Error> errors) {
        if (requested == null || requested.isEmpty()) {
            errors.add(missingBindingAttributeError(PROOF_TYPES_ATTRIBUTE,
                    isBearerCredentialAllowed(credentialFormat, pluginModeAllowsBearerCredentials)));
            return;
        }

        for (Map.Entry<String, Object> entry : requested.entrySet()) {
            String proofType = entry.getKey();
            if (!declaredProofTypes.containsKey(proofType)) {
                errors.add(buildError(ErrorConstants.UNSUPPORTED_PROOF_TYPE,
                        "The proof type " + proofType + " is not supported. The supported values are: "
                                + declaredProofTypes.keySet()));
                continue;
            }
            validateProofTypeDetail(proofType, entry.getValue(), declaredProofTypes, errors);
        }
    }

    /**
     * For mso_mdoc, a proof signing algorithm must also be one a device key can use. An algorithm the
     * deployment doesn't declare is left to validateProofTypes, which already reports it.
     */
    public static void validateMdocProofSigningAlgs(String credentialFormat, Map<String, Object> requested,
                                                    Map<String, Object> declaredProofTypes, List<Error> errors) {
        if (!VCFormats.MSO_MDOC.equals(credentialFormat) || requested == null) {
            return;
        }
        for (Map.Entry<String, Object> entry : requested.entrySet()) {
            if (!(entry.getValue() instanceof Map<?, ?> detail)
                    || !(detail.get(Constants.PROOF_SIGNING_ALG_VALUES_SUPPORTED) instanceof List<?> algs)) {
                continue;
            }
            List<String> declared = CredentialConfigMetadataResolver.declaredProofSigningAlgs(declaredProofTypes, entry.getKey());
            for (Object proofSigningAlg : algs) {
                if (declared.contains(proofSigningAlg) && !MDOC_PROOF_SIGNING_ALGS.contains(proofSigningAlg)) {
                    errors.add(buildError(ErrorConstants.UNSUPPORTED_PROOF_SIGNING_ALG,
                            "The proof signing algorithm " + proofSigningAlg + " can't be used for the credential format "
                                    + VCFormats.MSO_MDOC + ": the proof key becomes the mDL device key, which must be an EC "
                                    + "key on P-256 (ISO/IEC 18013-5, 9.1.3.4). The supported values are: "
                                    + MDOC_PROOF_SIGNING_ALGS));
                }
            }
        }
    }

    private static void validateProofTypeDetail(String proofType, Object detail,
                                                Map<String, Object> declaredProofTypes,
                                                List<Error> errors) {
        if (!(detail instanceof Map)) {
            errors.add(buildError(ErrorConstants.INVALID_REQUEST,
                    "The proof type " + proofType + " must carry an object holding "
                            + Constants.PROOF_SIGNING_ALG_VALUES_SUPPORTED + "."));
            return;
        }

        Map<?, ?> requestedDetail = (Map<?, ?>) detail;
        for (Object attribute : requestedDetail.keySet()) {
            if (!Constants.PROOF_SIGNING_ALG_VALUES_SUPPORTED.equals(attribute)) {
                errors.add(buildError(ErrorConstants.INVALID_REQUEST,
                        "The attribute " + attribute + " is not recognised for the proof type " + proofType
                                + ". The only recognised attribute is " + Constants.PROOF_SIGNING_ALG_VALUES_SUPPORTED + "."));
            }
        }

        // A proof type is advertised with the algorithms it accepts, and none are filled in from the
        // deployment configuration, so the request has to name them.
        Object requestedAlgs = requestedDetail.get(Constants.PROOF_SIGNING_ALG_VALUES_SUPPORTED);
        String algsAttribute = Constants.PROOF_SIGNING_ALG_VALUES_SUPPORTED + " for the proof type " + proofType;
        if (requestedAlgs == null || requestedAlgs instanceof List<?> algs && algs.isEmpty()) {
            errors.add(missingOrEmptyError(algsAttribute));
            return;
        }
        if (!(requestedAlgs instanceof List<?> requestedAlgList)) {
            errors.add(buildError(ErrorConstants.INVALID_REQUEST, algsAttribute + " must be a list."));
            return;
        }

        List<String> declared = CredentialConfigMetadataResolver.declaredProofSigningAlgs(declaredProofTypes, proofType);
        for (Object proofSigningAlg : requestedAlgList) {
            if (!declared.contains(proofSigningAlg)) {
                errors.add(buildError(ErrorConstants.UNSUPPORTED_PROOF_SIGNING_ALG,
                        "The proof signing algorithm " + proofSigningAlg + " is not supported for the proof type "
                                + proofType + ". The supported values are: " + declared));
            }
        }
    }

    /**
     * Binding methods and proof types go together: a configuration either requires holder binding, with both,
     * or is a Bearer Credential, with neither. One of them missing, null or empty while the other has a value
     * is rejected. The caller only gets here when the other one has a value.
     */
    private static Error missingBindingAttributeError(String attribute, boolean bearerCredentialAllowed) {
        if (!bearerCredentialAllowed) {
            // Both attributes are plainly mandatory here, so the usual message applies.
            return missingOrEmptyError(attribute);
        }
        return buildError(ErrorConstants.INVALID_REQUEST, BINDING_METHODS_ATTRIBUTE + " and " + PROOF_TYPES_ATTRIBUTE
                + " must be sent together: both with values (holder binding required), or both omitted or empty (Bearer Credential).");
    }

    /**
     * A missing value and an empty one are rejected the same way, with the same message.
     */
    private static Error missingOrEmptyError(String attribute) {
        return buildError(ErrorConstants.INVALID_REQUEST, attribute + " is mandatory and must not be empty.");
    }

    /**
     * A Bearer Credential, which omits both cryptographicBindingMethodsSupported and proofTypesSupported
     * or sends both empty, is not possible for a format that always requires holder binding.
     */
    public static void validateBearerCredentialFormat(String credentialFormat, List<Error> errors) {
        if (!CredentialConfigMetadataResolver.canBeBearerCredential(credentialFormat)) {
            errors.add(buildError(ErrorConstants.INVALID_REQUEST,
                    "mso_mdoc cannot be a Bearer Credential: holder binding is always required, so cryptographicBindingMethodsSupported and proofTypesSupported must be provided with values."));
        }
    }

    /**
     * Whether the credential can be a Bearer Credential, which decides if an error may suggest it:
     * the plugin mode supports it and the format does not always require holder binding.
     */
    private static boolean isBearerCredentialAllowed(String credentialFormat, boolean pluginModeAllowsBearerCredentials) {
        return pluginModeAllowsBearerCredentials && CredentialConfigMetadataResolver.canBeBearerCredential(credentialFormat);
    }

    private static Error buildError(String errorCode, String errorMessage) {
        return new Error(errorCode, errorMessage);
    }
}
