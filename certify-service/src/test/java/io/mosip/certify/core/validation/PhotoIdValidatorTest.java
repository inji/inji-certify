package io.mosip.certify.core.validation;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.dto.PhotoIdDTO;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PhotoIdValidatorTest {

    private static final String JPEG = Base64.getEncoder().encodeToString(new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xE0});

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    private static ValidatorFactory validatorFactory;

    private static Validator validator;

    @BeforeAll
    static void setUp() {
        validatorFactory = Validation.buildDefaultValidatorFactory();
        validator = validatorFactory.getValidator();
    }

    @AfterAll
    static void tearDown() {
        validatorFactory.close();
    }

    @Test
    void should_accept_when_everyElementHasTheExpectedKindOfValue() {
        assertEquals(Map.of(), violations(validPhotoId()));
    }

    @Test
    void should_accept_when_theTemplateTaggedTheDatesItself() {
        Map<String, Object> photoId = validPhotoId();
        photoId.put("issue_date", Map.of("__cbor_tag", 1004, "__cbor_value", "2026-01-15"));
        photoId.put("expiry_date", Map.of("__cbor_tag", 1004, "__cbor_value", "2036-01-14"));
        photoId.put("birth_date", Map.of("__cbor_tag", 1004, "__cbor_value", "1985-04-29"));
        photoId.put("portrait_capture_date", Map.of("__cbor_tag", 0, "__cbor_value", "2026-01-10T09:30:00Z"));

        assertEquals(Map.of(), violations(photoId));
    }

    @Test
    void should_notCheckAnElement_when_itIsNotSet() {
        // a template's null elements are left out before validation, so an empty namespace is valid at issuance
        assertEquals(Map.of(), violations(new LinkedHashMap<>()));
    }

    @Test
    void should_acceptPortrait_when_itIsABase64JpegOrJpeg2000Image() {
        byte[] codestream = {(byte) 0xFF, 0x4F, (byte) 0xFF, 0x51, 0x00};
        byte[] jp2 = {0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D};
        String jpegBase64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xFE});

        for (String portrait : List.of(JPEG, "data:image/jpeg;base64," + JPEG, jpegBase64Url,
                Base64.getEncoder().encodeToString(codestream), Base64.getEncoder().encodeToString(jp2))) {
            assertEquals(Map.of(), violations(Map.of("portrait", portrait)), portrait);
        }
    }

    @Test
    void should_reject_when_portraitIsNotABase64JpegOrJpeg2000Image() {
        String png = Base64.getEncoder().encodeToString(new byte[]{(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A});

        assertEquals("portrait must be a JPEG or JPEG2000 image", rejectionMessage("portrait", png));
        assertEquals("portrait must be a JPEG or JPEG2000 image", rejectionMessage("portrait", ""));
        assertEquals("portrait must be base64 encoded", rejectionMessage("portrait", "not base64!"));
        assertEquals("portrait must be base64 encoded", rejectionMessage("portrait", 42));
    }

    @Test
    void should_reject_when_issueOrExpiryDateIsNotAFullDate() {
        // ISO/IEC TS 23220-4 Annex C: full-date only, unlike the mDL, which also allows a date-time
        for (String identifier : List.of("issue_date", "expiry_date")) {
            for (Object value : List.of("2026-01-15T00:00:00Z", "15/01/2026", "2026-02-30", 20260115,
                    Map.of("__cbor_tag", 0, "__cbor_value", "2026-01-15T00:00:00Z"))) {
                assertEquals(identifier + " must be a full-date (YYYY-MM-DD)", rejectionMessage(identifier, value),
                        identifier + "=" + value);
            }
        }
    }

    @Test
    void should_acceptPortraitCaptureDate_when_itIsAnRfc3339DateTime() {
        for (String value : List.of("2026-01-10T09:30:00Z", "2026-01-10T09:30:00.123+05:30", "2026-01-10t09:30:00z")) {
            assertEquals(Map.of(), violations(Map.of("portrait_capture_date", value)), value);
        }
    }

    @Test
    void should_reject_when_portraitCaptureDateIsNotADateTime() {
        for (Object value : List.of("2026-01-10", "10/01/2026 09:30", "2026-01-10T09:30:00", 1768037400,
                Map.of("__cbor_tag", 1004, "__cbor_value", "2026-01-10"))) {
            assertEquals("portrait_capture_date must be an RFC 3339 date-time",
                    rejectionMessage("portrait_capture_date", value), String.valueOf(value));
        }
    }

    @Test
    void should_acceptBirthDate_when_itIsAFullDateOrABirthDateMap() {
        for (Object value : List.of("1985-04-29",
                Map.of("birth_date", "1985-04-29"),
                Map.of("birth_date", "1985-01-01", "approximate_mask", "00001111"))) {
            assertEquals(Map.of(), violations(Map.of("birth_date", value)), String.valueOf(value));
        }
    }

    @Test
    void should_reject_when_birthDateIsNeitherAFullDateNorABirthDateMap() {
        for (Object value : List.of("1985-04-29T00:00:00Z", "29/04/1985", 19850429,
                Map.of("approximate_mask", "00000000"),
                Map.of("birth_date", "29/04/1985"),
                Map.of("birth_date", "1985-04-29", "place", "Bengaluru"))) {
            assertEquals(PhotoIdValidator.INVALID_BIRTH_DATE, rejectionMessage("birth_date", value), String.valueOf(value));
        }
    }

    @Test
    void should_reject_when_birthDateMaskIsNotEightBinaryDigits() {
        for (Object mask : List.of("0000", "00000002", "000011110", 11110000)) {
            assertEquals("birth_date: approximate_mask must be 8 digits, each 0 or 1",
                    rejectionMessage("birth_date", Map.of("birth_date", "1985-01-01", "approximate_mask", mask)),
                    String.valueOf(mask));
        }
    }

    @Test
    void should_accept_when_ageInYearsAndBirthYearAreUnsignedIntegers() {
        for (Object value : List.of(0, 41, 1985L, new BigInteger("18446744073709551615"))) {
            assertEquals(Map.of(), violations(Map.of("age_in_years", value, "age_birth_year", value)), String.valueOf(value));
        }
    }

    @Test
    void should_reject_when_ageInYearsOrBirthYearIsNotAnUnsignedInteger() {
        // a quoted "${ageInYears}" renders as text; a negative number is not a uint (ISO/IEC TS 23220-4, Annex C)
        for (String identifier : List.of("age_in_years", "age_birth_year")) {
            for (Object value : List.of("41", -1, -1L, new BigInteger("-1"), 41.5, true)) {
                assertEquals(identifier + " must be an unsigned integer", rejectionMessage(identifier, value),
                        identifier + "=" + value);
            }
        }
    }

    @Test
    void should_accept_when_everyAgeOverIsABoolean() {
        assertEquals(Map.of(), violations(Map.of("age_over_18", true, "age_over_21", false, "age_over_65", false)));
    }

    @Test
    void should_reject_when_anAgeOverIsFollowedByAnElementNamedOtherElements() {
        // an element named otherElements must not replace the map holding the age_over_NN values before it
        Map<String, Object> photoId = new LinkedHashMap<>();
        photoId.put("age_over_21", "yes");
        photoId.put("otherElements", Map.of("x", 1));

        assertEquals(Map.of("age_over_21", "age_over_21 must be a boolean (true or false), not text or a number"),
                violations(photoId));
        assertEquals(Map.of("age_over_21", "yes", "otherElements", Map.of("x", 1)), toPhotoId(photoId).otherElements());
    }

    @Test
    void should_reject_when_anAgeOverIsNotABoolean() {
        // a quoted "true" is the usual mistake: "elementValue": "${ageOver18}" instead of ${ageOver18}
        for (String identifier : List.of("age_over_18", "age_over_21")) {
            for (Object value : List.of("true", "false", "yes", 1, 0, Map.of("value", true))) {
                assertEquals(identifier + " must be a boolean (true or false), not text or a number",
                        rejectionMessage(identifier, value), identifier + "=" + value);
            }
        }
    }

    @Test
    void should_notCheckAsAgeOver_when_identifierOnlyLooksLikeOne() {
        // age_over_NN has exactly two digits; anything else is an ordinary element
        for (String identifier : List.of("age_over_100", "age_over_x", "age_over_1")) {
            assertEquals(Map.of(), violations(Map.of(identifier, "yes")), identifier);
        }
    }

    @Test
    void should_notCheckOtherElements_when_theyHaveNoRule() {
        // document_number may look like a date: only elements with a rule are checked
        assertEquals(Map.of(), violations(Map.of("document_number", "2026-01-15",
                "nationality", "IN", "resident_address", Map.of("street", "MG Road"))));
    }

    @Test
    void should_reject_when_aTextElementIsNotText() {
        // ISO/IEC TS 23220-2, Table 2: these are tstr; a number from an unquoted reference is not converted
        for (String identifier : List.of("family_name", "given_name", "issuing_authority", "issuing_country")) {
            for (Object value : List.of(42, 4.2, true, Map.of("name", "Doe"), List.of("Doe"))) {
                assertEquals(identifier + " must be text", rejectionMessage(identifier, value), identifier + "=" + value);
            }
        }
        assertEquals(Map.of(), violations(Map.of("family_name", "Doe", "given_name", "John",
                "issuing_authority", "Regional Identity Office, Bengaluru", "issuing_country", "IN")));
    }

    @Test
    void should_reportEveryInvalidElement_when_severalAreInvalid() {
        Map<String, Object> photoId = validPhotoId();
        photoId.put("issue_date", "2026-01-15T00:00:00Z");
        photoId.put("age_over_18", "true");
        photoId.put("age_in_years", -1);

        assertEquals(Map.of(
                        "issue_date", "issue_date must be a full-date (YYYY-MM-DD)",
                        "age_over_18", "age_over_18 must be a boolean (true or false), not text or a number",
                        "age_in_years", "age_in_years must be an unsigned integer"),
                violations(photoId));
    }

    @Test
    void should_notCheckMandatoryElements_when_validatedAtIssuance() {
        // as for the mDL, mandatory elements are checked on Add and Update of a configuration, not at issuance
        Map<String, Object> photoId = validPhotoId();
        photoId.remove("portrait");
        photoId.remove("age_over_18");

        assertEquals(Map.of(), violations(photoId));
    }

    @Test
    void should_reportEachMissingMandatoryElement_when_validatedForTheMandatoryGroup() {
        assertTrue(validator.validate(toPhotoId(validPhotoId()), PhotoIdDTO.Mandatory.class).isEmpty());

        Map<String, Object> photoId = validPhotoId();
        photoId.remove("portrait");
        photoId.remove("age_over_18");
        Set<ConstraintViolation<PhotoIdDTO>> missing = validator.validate(toPhotoId(photoId), PhotoIdDTO.Mandatory.class);

        // the group reports the DTO's field names; age_over_18 is the field ageOver18
        assertEquals(Set.of("portrait", "ageOver18"),
                missing.stream().map(violation -> violation.getPropertyPath().toString()).collect(Collectors.toSet()));
        assertTrue(missing.stream().allMatch(violation ->
                ErrorConstants.PHOTO_ID_MANDATORY_FIELDS_MISSING.equals(violation.getMessage())));
    }

    @Test
    void should_requireEveryTableC1Element_when_validatedForTheMandatoryGroup() {
        Set<ConstraintViolation<PhotoIdDTO>> missing = validator.validate(new PhotoIdDTO(), PhotoIdDTO.Mandatory.class);

        assertEquals(Set.of("familyName", "givenName", "birthDate", "portrait", "issueDate", "expiryDate",
                        "issuingAuthority", "issuingCountry", "ageOver18"),
                missing.stream().map(violation -> violation.getPropertyPath().toString()).collect(Collectors.toSet()));
    }

    @Test
    void should_listTheMandatoryElementsInTableC1Order_when_readFromTheDto() {
        assertEquals(List.of("family_name", "given_name", "birth_date", "portrait", "issue_date", "expiry_date",
                "issuing_authority", "issuing_country", "age_over_18"), PhotoIdDTO.mandatoryElements());
    }

    @Test
    void should_listOnlyTheUndeclaredMandatoryElements_when_someAreDeclared() {
        assertEquals(List.of("portrait", "issuing_authority", "age_over_18"), PhotoIdDTO.missingMandatory(
                List.of("family_name", "given_name", "birth_date", "issue_date", "expiry_date", "issuing_country", "nationality")));
        assertEquals(List.of(), PhotoIdDTO.missingMandatory(PhotoIdDTO.mandatoryElements()));
    }

    @Test
    void should_keepElementsWithoutAField_when_theNamespaceIsMappedToTheDto() {
        PhotoIdDTO photoId = toPhotoId(validPhotoId());

        assertEquals(Map.of("nationality", "IN", "age_over_65", false), photoId.otherElements());
        assertEquals("Doe", photoId.getFamilyName());
        assertEquals(true, photoId.getAgeOver18());
    }

    /** A valid org.iso.23220.1 namespace, by element identifier, as the rendered template gives it. */
    private static Map<String, Object> validPhotoId() {
        Map<String, Object> photoId = new LinkedHashMap<>();
        photoId.put("family_name", "Doe");
        photoId.put("given_name", "John");
        photoId.put("birth_date", Map.of("birth_date", "1985-04-29"));
        photoId.put("portrait", JPEG);
        photoId.put("issue_date", "2026-01-15");
        photoId.put("expiry_date", "2036-01-14");
        photoId.put("issuing_authority", "Regional Identity Office, Bengaluru");
        photoId.put("issuing_country", "IN");
        photoId.put("age_over_18", true);
        photoId.put("age_in_years", 41);
        photoId.put("age_birth_year", 1985);
        photoId.put("portrait_capture_date", "2026-01-10T09:30:00Z");
        photoId.put("nationality", "IN");
        photoId.put("age_over_65", false);
        return photoId;
    }

    private static PhotoIdDTO toPhotoId(Map<String, Object> namespace) {
        return OBJECT_MAPPER.convertValue(namespace, PhotoIdDTO.class);
    }

    /** The violations at issuance (the default group), by element identifier. */
    private static Map<String, String> violations(Map<String, Object> namespace) {
        return validator.validate(toPhotoId(namespace)).stream().collect(Collectors.toMap(
                violation -> violation.getPropertyPath().toString(), ConstraintViolation::getMessage,
                (first, second) -> first + " | " + second, TreeMap::new));
    }

    /** The one violation an element with this value causes, which must be reported under the element. */
    private static String rejectionMessage(String identifier, Object value) {
        Map<String, String> violations = violations(Map.of(identifier, value));
        assertEquals(Set.of(identifier), violations.keySet(), identifier + "=" + value);
        return violations.get(identifier);
    }
}
