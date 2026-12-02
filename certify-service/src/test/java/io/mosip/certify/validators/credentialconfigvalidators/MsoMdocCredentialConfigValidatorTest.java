package io.mosip.certify.validators.credentialconfigvalidators;

import com.fasterxml.jackson.databind.JsonNode;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.dto.CredentialConfigurationDTO;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.repository.CredentialConfigRepository;
import io.mosip.certify.utils.MdlDataElements;
import io.mosip.certify.utils.PhotoIdDataElements;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MsoMdocCredentialConfigValidatorTest {

    @Test
    void testIsValidCheck_validConfig_returnsTrue() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType("docType");
        config.setSignatureAlgo("ES256");
        config.setSignatureCryptoSuite("EcdsaSecp256r1Signature2019");
        config.setCredentialTypes(null);
        config.setContextURLs(null);
        config.setSdJwtVct(null);
        config.setClaims(null);
        assertTrue(MsoMdocCredentialConfigValidator.isValidCheck(config, "DataProvider"));
    }

    @Test
    void testIsValidCheck_sdJwtClaimsPresent_returnsFalse() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType("docType");
        config.setSignatureAlgo("ES256");
        config.setSignatureCryptoSuite("EcdsaSecp256r1Signature2019");
        config.setCredentialTypes(null);
        config.setContextURLs(null);
        config.setSdJwtVct(null);
        config.setClaims(null);
        config.setSdJwtClaims(new HashMap<>());
        assertFalse(MsoMdocCredentialConfigValidator.isValidCheck(config, "DataProvider"));
    }

    @Test
    void testIsValidCheck_missingDocType_returnsFalse() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType(null);
        config.setSignatureAlgo("ES256");
        config.setSignatureCryptoSuite("EcdsaSecp256r1Signature2019");
        assertFalse(MsoMdocCredentialConfigValidator.isValidCheck(config, "DataProvider"));
    }

    @Test
    void testIsValidCheck_emptyDocType_returnsFalse() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType("");
        config.setSignatureAlgo("ES256");
        config.setSignatureCryptoSuite("EcdsaSecp256r1Signature2019");
        assertFalse(MsoMdocCredentialConfigValidator.isValidCheck(config, "DataProvider"));
    }

    @Test
    void should_returnFalse_when_signatureAlgoIsMissingInDataProviderMode() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType("docType");
        config.setSignatureAlgo(null);
        assertFalse(MsoMdocCredentialConfigValidator.isValidCheck(config, "DataProvider"));
    }

    @Test
    void should_returnFalse_when_signatureAlgoIsEmptyInDataProviderMode() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType("docType");
        config.setSignatureAlgo("");
        assertFalse(MsoMdocCredentialConfigValidator.isValidCheck(config, "DataProvider"));
    }

    /**
     * In VCIssuance mode the plugin signs the credential, so signatureAlgo is optional.
     */
    @Test
    void should_returnTrue_when_signatureAlgoIsMissingInVcIssuanceMode() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType("docType");
        config.setSignatureAlgo(null);
        assertTrue(MsoMdocCredentialConfigValidator.isValidCheck(config, "VCIssuance"));
    }

    /**
     * An mdoc is signed with signatureAlgo alone, so signatureCryptoSuite is optional.
     */
    @Test
    void should_returnTrue_when_signatureCryptoSuiteIsMissing() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType("docType");
        config.setSignatureAlgo("ES256");
        assertTrue(MsoMdocCredentialConfigValidator.isValidCheck(config, "DataProvider"));
    }

    @Test
    void should_returnTrue_when_signatureCryptoSuiteIsEmpty() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType("docType");
        config.setSignatureAlgo("ES256");
        config.setSignatureCryptoSuite("");
        assertTrue(MsoMdocCredentialConfigValidator.isValidCheck(config, "DataProvider"));
    }

    /**
     * The value itself is not validated: any crypto suite name is accepted for mso_mdoc.
     */
    @Test
    void should_returnTrue_when_signatureCryptoSuiteIsAnyValue() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType("docType");
        config.setSignatureAlgo("ES256");
        config.setSignatureCryptoSuite("NotADeclaredSuite");
        assertTrue(MsoMdocCredentialConfigValidator.isValidCheck(config, "DataProvider"));
    }

    @Test
    void testIsValidCheck_credentialTypeNotNull_returnsFalse() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType("docType");
        config.setSignatureAlgo("ES256");
        config.setSignatureCryptoSuite("EcdsaSecp256r1Signature2019");
        config.setCredentialTypes(List.of("type"));
        assertFalse(MsoMdocCredentialConfigValidator.isValidCheck(config, "DataProvider"));
    }

    @Test
    void testIsValidCheck_contextNotNull_returnsFalse() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType("docType");
        config.setSignatureAlgo("ES256");
        config.setSignatureCryptoSuite("EcdsaSecp256r1Signature2019");
        config.setContextURLs(List.of("someContext URL"));
        assertFalse(MsoMdocCredentialConfigValidator.isValidCheck(config, "DataProvider"));
    }

    @Test
    void testIsValidCheck_sdJwtVctNotNull_returnsFalse() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType("docType");
        config.setSignatureAlgo("ES256");
        config.setSignatureCryptoSuite("EcdsaSecp256r1Signature2019");
        config.setSdJwtVct("sdJwtVct");
        assertFalse(MsoMdocCredentialConfigValidator.isValidCheck(config, "DataProvider"));
    }

    @Test
    void testIsValidCheck_credentialSubjectNotNull_returnsFalse() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType("docType");
        config.setSignatureAlgo("ES256");
        config.setSignatureCryptoSuite("EcdsaSecp256r1Signature2019");
        config.setClaims(new HashMap<>());
        assertFalse(MsoMdocCredentialConfigValidator.isValidCheck(config, "DataProvider"));
    }

    @Test
    void testIsConfigAlreadyPresent_present_returnsTrue() {
        CredentialConfigurationDTO config = Mockito.mock(CredentialConfigurationDTO.class);
        CredentialConfigRepository repo = Mockito.mock(CredentialConfigRepository.class);
        Mockito.when(config.getCredentialFormat()).thenReturn("format");
        Mockito.when(config.getDocType()).thenReturn("docType");
        Mockito.when(repo.findByCredentialFormatAndDocType("format", "docType"))
                .thenReturn(Optional.of(new io.mosip.certify.entity.CredentialConfig()));
        assertTrue(MsoMdocCredentialConfigValidator.isConfigAlreadyPresent(config, repo));
    }

    @Test
    void testIsConfigAlreadyPresent_notPresent_returnsFalse() {
        CredentialConfigurationDTO config = Mockito.mock(CredentialConfigurationDTO.class);
        CredentialConfigRepository repo = Mockito.mock(CredentialConfigRepository.class);
        Mockito.when(config.getCredentialFormat()).thenReturn("format");
        Mockito.when(config.getDocType()).thenReturn("docType");
        Mockito.when(repo.findByCredentialFormatAndDocType("format", "docType"))
                .thenReturn(Optional.empty());
        assertFalse(MsoMdocCredentialConfigValidator.isConfigAlreadyPresent(config, repo));
    }

    // ---------- ISO/IEC 18013-5 Table 5 mandatory elements ----------

    @Test
    void should_reportMissingElements_when_mdlTemplateLacksMandatoryOnes() {
        CredentialConfigurationDTO config = mdlConfig(mdlTemplate(MdlDataElements.NAMESPACE,
                List.of("family_name", "given_name", "birth_date", "document_number")));

        assertEquals(List.of("issue_date", "expiry_date", "issuing_country", "issuing_authority", "portrait",
                        "driving_privileges", "un_distinguishing_sign"),
                findMissingMdlElements(config, "DataProvider"));
    }

    @Test
    void should_reportNothing_when_mdlTemplateHasEveryMandatoryElement() {
        CredentialConfigurationDTO config = mdlConfig(mdlTemplate(MdlDataElements.NAMESPACE, MdlDataElements.MANDATORY));

        assertTrue(findMissingMdlElements(config, "DataProvider").isEmpty());
    }

    @Test
    void should_countOnlyTheMdlNamespace_when_anElementIsDeclaredElsewhere() {
        // family_name in another namespace is not the mDL's family_name
        CredentialConfigurationDTO config = mdlConfig(mdlTemplate("org.example.custom", MdlDataElements.MANDATORY));

        assertEquals(MdlDataElements.MANDATORY,
                findMissingMdlElements(config, "DataProvider"));
    }

    @Test
    void should_notCheckTheTemplate_when_templateUsesVelocityDirectives() {
        // #foreach makes the template invalid JSON until Velocity renders it, so which namespace
        // each identifier lands in is unknown: the mandatory ones here are in a custom namespace.
        String elements = MdlDataElements.MANDATORY.stream()
                .map(element -> "{\"elementIdentifier\": \"" + element + "\", \"elementValue\": \"x\"}")
                .collect(Collectors.joining(", "));
        String template = "{\"nameSpaces\": {\"" + MdlDataElements.NAMESPACE + "\": [{\"elementIdentifier\": \"family_name\"}"
                + "#foreach($extra in $extras), {\"elementIdentifier\": \"$extra\"}#end],"
                + " \"org.example.custom\": [" + elements + "]}}";
        CredentialConfigurationDTO config = mdlConfig(Base64.getEncoder().encodeToString(template.getBytes(StandardCharsets.UTF_8)));

        assertTrue(findMissingMdlElements(config, "DataProvider").isEmpty());
    }

    @Test
    void should_notCheckTheTemplate_when_anMdlIdentifierIsAVelocityReference() {
        // the identifier is only known once rendered, e.g. from elements the DataProvider returns
        List<String> elements = List.of("family_name", "${element.identifier}");
        CredentialConfigurationDTO config = mdlConfig(mdlTemplate(MdlDataElements.NAMESPACE, elements));

        assertTrue(findMissingMdlElements(config, "DataProvider").isEmpty());
    }

    @Test
    void should_notCheckTheTemplate_when_theNamespaceIsAVelocityReference() {
        // ${namespace} may render as org.iso.18013.5.1, so the mDL namespace can't be found before rendering
        CredentialConfigurationDTO config = mdlConfig(mdlTemplate("${namespace}", MdlDataElements.MANDATORY));

        assertTrue(findMissingMdlElements(config, "DataProvider").isEmpty());
    }

    @Test
    void should_notCheckTheTemplate_when_theMdlElementsAreAnUnquotedReference() {
        // ${elements} may render as an array holding every mandatory element
        String template = "{\"nameSpaces\": {\"" + MdlDataElements.NAMESPACE + "\": ${elements}}}";

        assertTrue(findMissingMdlElements(mdlConfig(base64(template)), "DataProvider").isEmpty());
    }

    @Test
    void should_notCheckTheTemplate_when_anMdlElementIsAnUnquotedReference() {
        // ${first} may render as any mandatory element
        String template = "{\"nameSpaces\": {\"" + MdlDataElements.NAMESPACE + "\": [${first},"
                + " {\"elementIdentifier\": \"family_name\", \"elementValue\": \"x\"}]}}";

        assertTrue(findMissingMdlElements(mdlConfig(base64(template)), "DataProvider").isEmpty());
    }

    @Test
    void should_notReportADuplicate_when_twoMdlElementsAreUnquotedReferences() {
        String template = "{\"nameSpaces\": {\"" + MdlDataElements.NAMESPACE + "\": [${first}, ${second}]}}";

        assertTrue(findMissingMdlElements(mdlConfig(base64(template)), "DataProvider").isEmpty());
    }

    @Test
    void should_notCheckTheTemplate_when_nameSpacesIsAnUnquotedReference() {
        String template = "{\"nameSpaces\": ${nameSpaces}}";

        assertTrue(findMissingMdlElements(mdlConfig(base64(template)), "DataProvider").isEmpty());
    }

    @Test
    void should_reportEveryElement_when_theMdlNamespaceIsAnEmptyArray() {
        String template = "{\"nameSpaces\": {\"" + MdlDataElements.NAMESPACE + "\": []}}";

        assertEquals(MdlDataElements.MANDATORY,
                findMissingMdlElements(mdlConfig(base64(template)), "DataProvider"));
    }

    @Test
    void should_notCheckTheTemplate_when_docTypeIsNotAnMdl() {
        CredentialConfigurationDTO config = mdlConfig(mdlTemplate(MdlDataElements.NAMESPACE, List.of("family_name")));
        config.setDocType("org.example.custom.document");

        assertTrue(findMissingMdlElements(config, "DataProvider").isEmpty());
    }

    @Test
    void should_notCheckTheTemplate_when_pluginModeIsVcIssuance() {
        // the VCIssuance plugin builds the mDL, not this template
        CredentialConfigurationDTO config = mdlConfig(mdlTemplate(MdlDataElements.NAMESPACE, List.of("family_name")));

        assertTrue(findMissingMdlElements(config, "VCIssuance").isEmpty());
    }

    @Test
    void should_reportEveryElement_when_mdlTemplateIsMissing() {
        assertEquals(MdlDataElements.MANDATORY,
                findMissingMdlElements(mdlConfig(null), "DataProvider"));
    }

    @Test
    void should_reportNothing_when_standardMdlTemplateHasEveryMandatoryElement() {
        // driving_privileges is the unquoted reference ${drivingPrivileges}, so the template is JSON only once rendered
        assertTrue(findMissingMdlElements(mdlConfig(base64(STANDARD_MDL_TEMPLATE)), "DataProvider").isEmpty());
    }

    @Test
    void should_reportTheElement_when_itIsRemovedFromTheStandardMdlTemplate() {
        for (String element : MdlDataElements.MANDATORY) {
            String template = STANDARD_MDL_TEMPLATE.lines()
                    .filter(line -> !line.contains("\"elementIdentifier\": \"" + element + "\""))
                    .collect(Collectors.joining("\n"))
                    // the element removed may have been the last one, which had no trailing comma
                    .replace("},\n    ]", "}\n    ]");

            assertEquals(List.of(element),
                    findMissingMdlElements(mdlConfig(base64(template)), "DataProvider"), element);
        }
    }

    @Test
    void should_reportTheMissingElements_when_aValueIsAQuietUnquotedReference() {
        String template = STANDARD_MDL_TEMPLATE.replace("${drivingPrivileges}", "$!{drivingPrivileges}")
                .replace("\"elementIdentifier\": \"portrait\"", "\"elementIdentifier\": \"photo\"");

        assertEquals(List.of("portrait"),
                findMissingMdlElements(mdlConfig(base64(template)), "DataProvider"));
    }

    @Test
    void should_notCheckTheTemplate_when_anUnquotedReferenceIsAnMdlIdentifier() {
        // quoted, the reference still contains $, so the identifier is only known once rendered
        String template = STANDARD_MDL_TEMPLATE.replace("\"elementIdentifier\": \"portrait\"", "\"elementIdentifier\": ${portraitId}");

        assertTrue(findMissingMdlElements(mdlConfig(base64(template)), "DataProvider").isEmpty());
    }

    @Test
    void should_keepQuotedText_when_aStringContainsAReference() {
        // "${...}" inside a string, including one with an escaped quote, is already JSON and is left as it is
        String template = STANDARD_MDL_TEMPLATE.replace("\"Regional Transport Office, Bengaluru\"",
                "\"Office \\\" ${office} $!{x}\"");

        assertTrue(findMissingMdlElements(mdlConfig(base64(template)), "DataProvider").isEmpty());
    }

    @Test
    void should_reject_when_anMdlElementIdentifierIsDeclaredTwice() {
        String template = STANDARD_MDL_TEMPLATE.replace("\"elementIdentifier\": \"given_name\"", "\"elementIdentifier\": \"family_name\"");

        CertifyException exception = assertThrows(CertifyException.class,
                () -> requireElementFields(mdlConfig(base64(template)), "DataProvider"));
        assertEquals(ErrorConstants.MDOC_TEMPLATE_PROCESSING_FAILED, exception.getErrorCode());
        assertEquals("nameSpaces.org.iso.18013.5.1[1]: elementIdentifier family_name is declared more than once in "
                + "nameSpaces.org.iso.18013.5.1.", exception.getMessage());
    }

    @Test
    void should_accept_when_anIdentifierIsRepeatedInAnotherNamespace() {
        // only the mDL namespace is checked; the same identifier may appear once in each namespace
        String template = STANDARD_MDL_TEMPLATE.replace("\"nameSpaces\": {",
                "\"nameSpaces\": {\n    \"org.example.custom\": [{ \"elementIdentifier\": \"family_name\", \"elementValue\": \"x\" }],");

        assertTrue(findMissingMdlElements(mdlConfig(base64(template)), "DataProvider").isEmpty());
    }

    // ---------- validityInfo placeholders (ISO/IEC 18013-5, 9.1.2.4) ----------

    @Test
    void should_accept_when_standardMdlTemplateLeavesTheValidityInfoPlaceholders() {
        requireValidityInfoPlaceholders(mdlConfig(base64(STANDARD_MDL_TEMPLATE)), "DataProvider");
    }

    @Test
    void should_reject_when_aValidityInfoFieldIsWrittenAsADate() {
        for (String field : List.of("signed", "validFrom", "validUntil")) {
            String template = STANDARD_MDL_TEMPLATE.replace("\"${_" + field + "}\"", "\"2026-07-20T00:00:00Z\"");

            CertifyException exception = assertThrows(CertifyException.class, () ->
                    requireValidityInfoPlaceholders(mdlConfig(base64(template)), "DataProvider"), field);
            assertEquals(ErrorConstants.MDOC_TEMPLATE_PROCESSING_FAILED, exception.getErrorCode(), field);
            assertEquals("validityInfo." + field + " must be \"${_" + field + "}\"; Certify sets the validityInfo dates at issuance.",
                    exception.getMessage(), field);
        }
    }

    @Test
    void should_reject_when_aValidityInfoFieldIsMissing() {
        String template = STANDARD_MDL_TEMPLATE.replace("\"validUntil\": \"${_validUntil}\",", "");

        CertifyException exception = assertThrows(CertifyException.class, () ->
                requireValidityInfoPlaceholders(mdlConfig(base64(template)), "DataProvider"));
        assertTrue(exception.getMessage().startsWith("validityInfo.validUntil must be"), exception.getMessage());
    }

    @Test
    void should_reject_when_templateHasNoValidityInfo() {
        String template = "{\"docType\": \"${_doctype}\", \"nameSpaces\": {}}";

        CertifyException exception = assertThrows(CertifyException.class, () ->
                requireValidityInfoPlaceholders(mdlConfig(base64(template)), "DataProvider"));
        assertEquals(ErrorConstants.MDOC_TEMPLATE_PROCESSING_FAILED, exception.getErrorCode());
        assertTrue(exception.getMessage().startsWith("An mso_mdoc template must have validityInfo"), exception.getMessage());
    }

    @Test
    void should_reject_when_aValidityInfoPlaceholderIsUnquoted() {
        // Certify fills the placeholder in after Velocity, so an unquoted ${_signed} stays invalid JSON at issuance
        String template = STANDARD_MDL_TEMPLATE.replace("\"${_signed}\"", "${_signed}");

        CertifyException exception = assertThrows(CertifyException.class, () ->
                requireValidityInfoPlaceholders(mdlConfig(base64(template)), "DataProvider"));
        assertTrue(exception.getMessage().startsWith("validityInfo.signed must be"), exception.getMessage());
    }

    @Test
    void should_reject_when_aTemplateForAnotherDocTypeWritesAValidityInfoDate() {
        CredentialConfigurationDTO config = mdlConfig(base64(STANDARD_MDL_TEMPLATE.replace("\"${_validFrom}\"", "\"2026-07-20T00:00:00Z\"")));
        config.setDocType("org.example.custom.document");

        assertThrows(CertifyException.class,
                () -> requireValidityInfoPlaceholders(config, "DataProvider"));
    }

    @Test
    void should_notCheckValidityInfo_when_templateUsesVelocityDirectives() {
        // not JSON until rendered; issuance checks the placeholders instead
        String template = "#if($x){\"validityInfo\": {\"signed\": \"2026-07-20T00:00:00Z\"}}#end";

        requireValidityInfoPlaceholders(mdlConfig(base64(template)), "DataProvider");
    }

    @Test
    void should_notCheckValidityInfo_when_pluginModeIsVcIssuance() {
        // the VCIssuance plugin builds and signs the mdoc, not this template
        String template = STANDARD_MDL_TEMPLATE.replace("\"${_signed}\"", "\"2026-07-20T00:00:00Z\"");

        requireValidityInfoPlaceholders(mdlConfig(base64(template)), "VCIssuance");
    }

    // ---------- explicit CBOR tags ----------

    @Test
    void should_reject_when_aCborTagIsNotTheInteger0Or1004() {
        // a string, a float, a tag Certify doesn't encode, and a reference that is only known once rendered
        for (String tag : List.of("\"1004\"", "1004.0", "24", "${tag}")) {
            CredentialConfigurationDTO config = mdlConfig(base64(withCustomElement(
                    "{\"__cbor_tag\": " + tag + ", \"__cbor_value\": \"2024-06-15\"}")));

            CertifyException exception = assertThrows(CertifyException.class,
                    () -> requireSupportedCborTags(config, "DataProvider"), tag);
            assertEquals(ErrorConstants.MDOC_TEMPLATE_PROCESSING_FAILED, exception.getErrorCode(), tag);
            assertEquals("The __cbor_tag at nameSpaces.org.example.custom[0].elementValue must be the integer 0 (tdate) or 1004 (full-date).",
                    exception.getMessage(), tag);
        }
    }

    @Test
    void should_accept_when_cborTagsAre0Or1004() {
        // the tagged value is only known once rendered, so it is checked at issuance
        for (String tagged : List.of("{\"__cbor_tag\": 1004, \"__cbor_value\": \"${since}\"}",
                "{\"history\": [{\"__cbor_tag\": 0, \"__cbor_value\": \"2024-06-15T10:00:00Z\"}]}")) {
            requireSupportedCborTags(mdlConfig(base64(withCustomElement(tagged))), "DataProvider");
        }
    }

    @Test
    void should_notCheckCborTags_when_pluginModeIsVcIssuance() {
        String template = withCustomElement("{\"__cbor_tag\": 24, \"__cbor_value\": \"x\"}");

        requireSupportedCborTags(mdlConfig(base64(template)), "VCIssuance");
    }

    // ---------- mandatory Photo ID elements (ISO/IEC TS 23220-4, Annex C, Table C.1) ----------

    @Test
    void should_findNothingMissing_when_photoIdTemplateDeclaresEveryMandatoryElement() {
        CredentialConfigurationDTO config = photoIdConfig(mdlTemplate(PhotoIdDataElements.NAMESPACE, PhotoIdDataElements.MANDATORY));

        assertTrue(findMissingPhotoIdElements(config, "DataProvider").isEmpty());
    }

    @Test
    void should_listMissingElementsInTableOrder_when_photoIdTemplateLacksMandatoryElements() {
        CredentialConfigurationDTO config = photoIdConfig(mdlTemplate(PhotoIdDataElements.NAMESPACE,
                List.of("family_name", "given_name", "birth_date", "issue_date", "expiry_date", "issuing_country")));

        assertEquals(List.of("portrait", "issuing_authority", "age_over_18"),
                findMissingPhotoIdElements(config, "DataProvider"));
    }

    @Test
    void should_countOnlyTheIso23220Namespace_when_mandatoryElementsAreInAnotherNamespace() {
        // the Photo ID's own namespace, org.iso.23220.photoid.1, does not hold the Table C.1 elements
        CredentialConfigurationDTO config = photoIdConfig(mdlTemplate("org.iso.23220.photoid.1", PhotoIdDataElements.MANDATORY));

        assertEquals(PhotoIdDataElements.MANDATORY, findMissingPhotoIdElements(config, "DataProvider"));
    }

    @Test
    void should_reject_when_photoIdTemplateDeclaresAnElementTwice() {
        List<String> elements = new java.util.ArrayList<>(PhotoIdDataElements.MANDATORY);
        elements.add("family_name");
        CredentialConfigurationDTO config = photoIdConfig(mdlTemplate(PhotoIdDataElements.NAMESPACE, elements));

        CertifyException exception = assertThrows(CertifyException.class,
                () -> requireElementFields(config, "DataProvider"));
        assertEquals(ErrorConstants.MDOC_TEMPLATE_PROCESSING_FAILED, exception.getErrorCode());
        assertEquals("nameSpaces.org.iso.23220.1[9]: elementIdentifier family_name is declared more than once in "
                + "nameSpaces.org.iso.23220.1.", exception.getMessage());
    }

    @Test
    void should_reportMandatoryElementAsMissing_when_mdlTemplateSetsItToNull() {
        // a null mandatory element would fail issuance, so Add and Update report it as missing
        Map<String, String> elements = valuesOf(MdlDataElements.MANDATORY);
        elements.put("family_name", "null");
        elements.put("portrait", "null");
        CredentialConfigurationDTO config = mdlConfig(templateWithValues(MdlDataElements.NAMESPACE, elements));

        assertEquals(List.of("family_name", "portrait"),
                findMissingMdlElements(config, "DataProvider"));
    }

    @Test
    void should_reportMandatoryElementAsMissing_when_photoIdTemplateSetsItToNull() {
        Map<String, String> elements = valuesOf(PhotoIdDataElements.MANDATORY);
        elements.put("portrait", "null");
        elements.put("age_over_18", "null");
        CredentialConfigurationDTO config = photoIdConfig(templateWithValues(PhotoIdDataElements.NAMESPACE, elements));

        assertEquals(List.of("portrait", "age_over_18"),
                findMissingPhotoIdElements(config, "DataProvider"));
    }

    @Test
    void should_reportNothing_when_onlyAnOptionalElementIsNullOrAMandatoryOneIsAnUnquotedReference() {
        // an unquoted ${portrait} may render as null, but that is only known at issuance
        Map<String, String> elements = valuesOf(PhotoIdDataElements.MANDATORY);
        elements.put("nationality", "null");
        elements.put("portrait", "${portrait}");
        CredentialConfigurationDTO config = photoIdConfig(templateWithValues(PhotoIdDataElements.NAMESPACE, elements));

        assertTrue(findMissingPhotoIdElements(config, "DataProvider").isEmpty());
    }

    @Test
    void should_reject_when_anElementIsDeclaredTwiceAndOneCopyIsNull() {
        String template = "{\"docType\": \"${_doctype}\", \"nameSpaces\": {\"" + MdlDataElements.NAMESPACE + "\": ["
                + "{\"elementIdentifier\": \"family_name\", \"elementValue\": null}, "
                + "{\"elementIdentifier\": \"family_name\", \"elementValue\": \"Doe\"}]}}";

        CertifyException exception = assertThrows(CertifyException.class,
                () -> requireElementFields(mdlConfig(base64(template)), "DataProvider"));
        assertEquals("nameSpaces.org.iso.18013.5.1[1]: elementIdentifier family_name is declared more than once in "
                + "nameSpaces.org.iso.18013.5.1.", exception.getMessage());
    }

    @Test
    void should_notCheckPhotoIdElements_when_docTypeIsNotPhotoIdOrPluginModeIsVcIssuance() {
        String template = mdlTemplate(PhotoIdDataElements.NAMESPACE, List.of("family_name"));
        CredentialConfigurationDTO otherDocType = photoIdConfig(template);
        otherDocType.setDocType("org.example.custom.document");

        assertTrue(findMissingPhotoIdElements(otherDocType, "DataProvider").isEmpty());
        assertTrue(findMissingPhotoIdElements(mdlConfig(template), "DataProvider").isEmpty());
        assertTrue(findMissingPhotoIdElements(photoIdConfig(template), "VCIssuance").isEmpty());
    }

    @Test
    void should_notCheckPhotoIdElements_when_theyAreOnlyKnownOnceRendered() {
        for (String template : List.of("#if($x){\"nameSpaces\": {}}#end", "{\"nameSpaces\": {\"" + PhotoIdDataElements.NAMESPACE + "\": ${elements}}}")) {
            assertTrue(findMissingPhotoIdElements(photoIdConfig(base64(template)), "DataProvider").isEmpty());
        }
    }

    private static CredentialConfigurationDTO photoIdConfig(String vcTemplate) {
        CredentialConfigurationDTO config = mdlConfig(vcTemplate);
        config.setDocType(PhotoIdDataElements.DOC_TYPE);
        return config;
    }

    // ---------- element fields ----------

    @Test
    void should_accept_when_everyElementHasAnIdentifierAndAValue() {
        // a value may be an unquoted reference or null (an element left out when unset)
        String template = STANDARD_MDL_TEMPLATE.replace("\"nameSpaces\": {", "\"nameSpaces\": {\n    \"org.example.custom\": "
                + "[{ \"elementIdentifier\": \"nickname\", \"elementValue\": null }, ${extraElement}],");

        requireElementFields(mdlConfig(base64(template)), "DataProvider");
    }

    @Test
    void should_rejectNamingTheElement_when_anElementLacksItsIdentifierOrValue() {
        String path = "nameSpaces.org.example.custom[1]";
        Map<String, String> expected = new LinkedHashMap<>();
        expected.put("{ \"elementValue\": \"x\" }", path + ": elementIdentifier is missing.");
        expected.put("{ \"elementIdentifier\": \"\", \"elementValue\": \"x\" }", path + ": elementIdentifier is missing.");
        expected.put("{ \"elementIdentifier\": 5, \"elementValue\": \"x\" }", path + ": elementIdentifier is missing.");
        expected.put("{ \"elementIdentifier\": \"nickname\" }", path + " (nickname): elementValue is missing.");
        expected.put("{ \"elementIdentifier\": ${id} }", path + " (${id}): elementValue is missing.");
        expected.put("\"nickname\"", path + " must be an object with elementIdentifier and elementValue.");

        expected.forEach((element, message) -> {
            String template = STANDARD_MDL_TEMPLATE.replace("\"nameSpaces\": {", "\"nameSpaces\": {\n    \"org.example.custom\": "
                    + "[{ \"elementIdentifier\": \"member_since\", \"elementValue\": \"x\" }, " + element + "],");

            CertifyException exception = assertThrows(CertifyException.class,
                    () -> requireElementFields(mdlConfig(base64(template)), "DataProvider"), element);
            assertEquals(ErrorConstants.MDOC_TEMPLATE_PROCESSING_FAILED, exception.getErrorCode(), element);
            assertEquals(message, exception.getMessage(), element);
        });
    }

    @Test
    void should_rejectNamingTheNamespace_when_nameSpacesOrANamespaceHasTheWrongShape() {
        String notAnArray = STANDARD_MDL_TEMPLATE.replace("\"nameSpaces\": {", "\"nameSpaces\": {\n    \"org.example.custom\": {},");
        String notAnObject = "{\"docType\": \"${_doctype}\", \"nameSpaces\": [], \"validityInfo\": {}}";

        CertifyException namespace = assertThrows(CertifyException.class,
                () -> requireElementFields(mdlConfig(base64(notAnArray)), "DataProvider"));
        assertEquals("nameSpaces.org.example.custom must be an array of elements.", namespace.getMessage());
        CertifyException nameSpaces = assertThrows(CertifyException.class,
                () -> requireElementFields(mdlConfig(base64(notAnObject)), "DataProvider"));
        assertEquals("nameSpaces must be an object mapping each namespace to its elements.", nameSpaces.getMessage());
    }

    @Test
    void should_notCheckElementFields_when_theyAreOnlyKnownOnceRendered() {
        // a directive, or nameSpaces or a namespace written as a reference: issuance checks them
        for (String template : List.of("#if($x){\"nameSpaces\": {\"ns\": [{}]}}#end",
                "{\"nameSpaces\": ${nameSpaces}}", "{\"nameSpaces\": {\"ns\": ${elements}}}")) {
            requireElementFields(mdlConfig(base64(template)), "DataProvider");
        }
    }

    @Test
    void should_notCheckElementFields_when_pluginModeIsVcIssuance() {
        String template = STANDARD_MDL_TEMPLATE.replace("\"elementValue\": \"${familyName}\"", "\"value\": \"${familyName}\"");

        requireElementFields(mdlConfig(base64(template)), "VCIssuance");
    }

    /** The standard mDL template with an org.example.custom namespace whose one element has the given value. */
    private static String withCustomElement(String elementValue) {
        return STANDARD_MDL_TEMPLATE.replace("\"nameSpaces\": {", "\"nameSpaces\": {\n    \"org.example.custom\": "
                + "[{ \"elementIdentifier\": \"member_since\", \"elementValue\": " + elementValue + " }],");
    }

    /** The mDL template of the docs and the mock mDoc Postman collection. */
    private static final String STANDARD_MDL_TEMPLATE = """
            {
              "nameSpaces": {
                "org.iso.18013.5.1": [
                  { "digestID": 0,  "elementIdentifier": "family_name",            "elementValue": "${familyName}" },
                  { "digestID": 1,  "elementIdentifier": "given_name",             "elementValue": "${givenName}" },
                  { "digestID": 2,  "elementIdentifier": "birth_date",             "elementValue": "${birthDate}" },
                  { "digestID": 3,  "elementIdentifier": "issue_date",             "elementValue": "${issueDate}" },
                  { "digestID": 4,  "elementIdentifier": "expiry_date",            "elementValue": "${expiryDate}" },
                  { "digestID": 5,  "elementIdentifier": "document_number",        "elementValue": "${documentNumber}" },
                  { "digestID": 6,  "elementIdentifier": "issuing_country",        "elementValue": "IN" },
                  { "digestID": 7,  "elementIdentifier": "issuing_authority",      "elementValue": "Regional Transport Office, Bengaluru" },
                  { "digestID": 8,  "elementIdentifier": "un_distinguishing_sign", "elementValue": "IND" },
                  { "digestID": 9,  "elementIdentifier": "portrait",               "elementValue": "${portrait}" },
                  { "digestID": 10, "elementIdentifier": "driving_privileges",     "elementValue": ${drivingPrivileges} }
                ]
              },
              "docType": "${_doctype}",
              "validityInfo": {
                "validFrom": "${_validFrom}",
                "validUntil": "${_validUntil}",
                "signed": "${_signed}"
              }
            }
            """;

    // ---------- docType ----------

    @Test
    void should_accept_when_templateDocTypeIsThePlaceholderOrTheConfiguredDocType() {
        // ${_doctype} renders as the configured doctype; any other reference can't be judged before rendering
        for (String docType : List.of("\"${_doctype}\"", "\"" + PhotoIdDataElements.DOC_TYPE + "\"", "\"${docType}\"", "${docType}")) {
            CredentialConfigurationDTO config = photoIdConfig(base64("{\"docType\": " + docType + ", \"nameSpaces\": {}}"));
            assertDoesNotThrow(() -> requireDocTypeMatches(config, "DataProvider"), docType);
        }
    }

    @Test
    void should_reject_when_templateDocTypeDiffersFromTheConfiguredDocType() {
        // the MSO would be signed with another docType, and issuance would skip the Photo ID checks
        for (String docType : List.of("\"org.example.custom.document\"", "\"" + MdlDataElements.DOC_TYPE + "\"", "1")) {
            CredentialConfigurationDTO config = photoIdConfig(base64("{\"docType\": " + docType + ", \"nameSpaces\": {}}"));

            CertifyException exception = assertThrows(CertifyException.class,
                    () -> requireDocTypeMatches(config, "DataProvider"), docType);
            assertEquals(ErrorConstants.MDOC_TEMPLATE_PROCESSING_FAILED, exception.getErrorCode());
            assertEquals("The template's docType must be \"${_doctype}\" or the configured doctype, "
                    + PhotoIdDataElements.DOC_TYPE + ".", exception.getMessage());
        }
    }

    @Test
    void should_reject_when_parsedTemplateHasNoDocType() {
        // issuance would fail every request with "Missing docType", so Add and Update catch it first
        CredentialConfigurationDTO noDocType = photoIdConfig(base64("{\"nameSpaces\": {}}"));

        CertifyException exception = assertThrows(CertifyException.class,
                () -> requireDocTypeMatches(noDocType, "DataProvider"));
        assertEquals(ErrorConstants.MDOC_TEMPLATE_PROCESSING_FAILED, exception.getErrorCode());
        assertEquals("An mso_mdoc template must have a docType, \"${_doctype}\" or the configured doctype, "
                + PhotoIdDataElements.DOC_TYPE + ".", exception.getMessage());
    }

    @Test
    void should_notCheckDocType_when_pluginModeIsVCIssuanceOrTemplateIsUnparsedOrBlank() {
        CredentialConfigurationDTO custom = photoIdConfig(base64("{\"docType\": \"org.example.custom.document\"}"));
        assertDoesNotThrow(() -> requireDocTypeMatches(custom, "VCIssuance"));
        CredentialConfigurationDTO noDocType = photoIdConfig(base64("{\"nameSpaces\": {}}"));
        assertDoesNotThrow(() -> requireDocTypeMatches(noDocType, "VCIssuance"));
        // only JSON once Velocity renders it: issuance checks the rendered docType
        CredentialConfigurationDTO directive = photoIdConfig(base64("{#if($x)\"docType\": \"${_doctype}\",#end \"nameSpaces\": {}}"));
        assertDoesNotThrow(() -> requireDocTypeMatches(directive, "DataProvider"));
        CredentialConfigurationDTO blank = photoIdConfig(base64(" "));
        assertDoesNotThrow(() -> requireDocTypeMatches(blank, "DataProvider"));
    }

    // ---------- parseTemplate ----------

    @Test
    void should_parseTheDecodedTemplate_when_itIsJsonBeforeRendering() {
        Optional<JsonNode> template = MsoMdocCredentialConfigValidator.parseTemplate(mdlConfig(base64(STANDARD_MDL_TEMPLATE)));

        assertTrue(template.isPresent());
        assertEquals("${_doctype}", template.get().path("docType").asText());
        assertTrue(template.get().path("nameSpaces").has(MdlDataElements.NAMESPACE));
    }

    @Test
    void should_returnAMissingNode_when_theTemplateIsMissingOrBlank() {
        // a missing template declares no element, so an mDL or Photo ID lacks every mandatory one
        for (String vcTemplate : Arrays.asList(null, "", "  ", base64(" \n"))) {
            Optional<JsonNode> template = MsoMdocCredentialConfigValidator.parseTemplate(mdlConfig(vcTemplate));

            assertTrue(template.isPresent() && template.get().isMissingNode(), String.valueOf(vcTemplate));
        }
    }

    @Test
    void should_returnEmpty_when_theTemplateIsOnlyJsonOnceRendered() {
        String template = STANDARD_MDL_TEMPLATE.replace("\"nameSpaces\"", "#if($x)\"x\": 1,#end \"nameSpaces\"");

        assertTrue(MsoMdocCredentialConfigValidator.parseTemplate(mdlConfig(base64(template))).isEmpty());
    }

    // ---------- each check, given the configuration's template parsed once, as Add/Update does ----------

    private static List<String> findMissingMdlElements(CredentialConfigurationDTO config, String pluginMode) {
        return MsoMdocCredentialConfigValidator.findMissingMdlElements(config,
                MsoMdocCredentialConfigValidator.parseTemplate(config), pluginMode);
    }

    private static List<String> findMissingPhotoIdElements(CredentialConfigurationDTO config, String pluginMode) {
        return MsoMdocCredentialConfigValidator.findMissingPhotoIdElements(config,
                MsoMdocCredentialConfigValidator.parseTemplate(config), pluginMode);
    }

    private static void requireElementFields(CredentialConfigurationDTO config, String pluginMode) {
        MsoMdocCredentialConfigValidator.requireElementFields(MsoMdocCredentialConfigValidator.parseTemplate(config), pluginMode);
    }

    private static void requireDocTypeMatches(CredentialConfigurationDTO config, String pluginMode) {
        MsoMdocCredentialConfigValidator.requireDocTypeMatches(config,
                MsoMdocCredentialConfigValidator.parseTemplate(config), pluginMode);
    }

    private static void requireValidityInfoPlaceholders(CredentialConfigurationDTO config, String pluginMode) {
        MsoMdocCredentialConfigValidator.requireValidityInfoPlaceholders(
                MsoMdocCredentialConfigValidator.parseTemplate(config), pluginMode);
    }

    private static void requireSupportedCborTags(CredentialConfigurationDTO config, String pluginMode) {
        MsoMdocCredentialConfigValidator.requireSupportedCborTags(MsoMdocCredentialConfigValidator.parseTemplate(config), pluginMode);
    }

    private static String base64(String template) {
        return Base64.getEncoder().encodeToString(template.getBytes(StandardCharsets.UTF_8));
    }

    private static CredentialConfigurationDTO mdlConfig(String vcTemplate) {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setDocType(MdlDataElements.DOC_TYPE);
        config.setSignatureAlgo("ES256");
        config.setVcTemplate(vcTemplate);
        return config;
    }

    /** A base64 template declaring the given elements in one namespace. */
    private static String mdlTemplate(String namespace, List<String> elements) {
        String items = elements.stream()
                .map(element -> "{\"elementIdentifier\": \"" + element + "\", \"elementValue\": \"x\"}")
                .collect(Collectors.joining(", "));
        String template = "{\"docType\": \"${_doctype}\", \"nameSpaces\": {\"" + namespace + "\": [" + items + "]}}";
        return Base64.getEncoder().encodeToString(template.getBytes(StandardCharsets.UTF_8));
    }

    /** Each element with the text value "x", in order, as raw JSON values that a test can replace. */
    private static Map<String, String> valuesOf(List<String> elements) {
        Map<String, String> values = new LinkedHashMap<>();
        elements.forEach(element -> values.put(element, "\"x\""));
        return values;
    }

    /** A template whose elementValues are written as given: "null", "\"text\"" or an unquoted "${reference}". */
    private static String templateWithValues(String namespace, Map<String, String> elements) {
        String items = elements.entrySet().stream()
                .map(element -> "{\"elementIdentifier\": \"" + element.getKey() + "\", \"elementValue\": " + element.getValue() + "}")
                .collect(Collectors.joining(", "));
        return base64("{\"docType\": \"${_doctype}\", \"nameSpaces\": {\"" + namespace + "\": [" + items + "]}}");
    }
}