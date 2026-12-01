package io.mosip.certify.core.validation;

import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.core.dto.PhotoIdDTO;
import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

import java.math.BigInteger;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import static io.mosip.certify.core.dto.PhotoIdDTO.*;
import static io.mosip.certify.core.util.MdocValueUtils.decodeBase64;
import static io.mosip.certify.core.util.MdocValueUtils.isFullDate;
import static io.mosip.certify.core.util.MdocValueUtils.isJpegOrJpeg2000;
import static io.mosip.certify.core.util.MdocValueUtils.tdate;

/**
 * Checks each value of a {@link PhotoIdDTO} against the encoding ISO/IEC TS 23220-2 gives its element, before
 * anything is signed: family_name, given_name, issuing_authority and issuing_country are text; issue_date and expiry_date are full-dates (a date-time is rejected, unlike the mDL);
 * portrait_capture_date is a date-time; birth_date is a full-date, alone or inside a
 * {"birth_date": ..., "approximate_mask": ...} map; portrait is base64 JPEG or JPEG2000; age_in_years and
 * age_birth_year are unsigned integers; and every age_over_NN is a boolean. A value the template tagged itself
 * counts as the matching form. An element that is not set is not checked.
 * <p>
 * Each invalid element is reported on its own, under its element identifier. The messages leave the value out
 * so that a holder's data does not end up in the logs.
 */
public class PhotoIdValidator implements ConstraintValidator<ValidPhotoId, PhotoIdDTO> {

    public static final String INVALID_BIRTH_DATE =
            "birth_date must be a full-date (YYYY-MM-DD) or a map with a full-date birth_date and an optional approximate_mask";

    /** The keys a birth_date map may have; birth_date is required. */
    private static final Set<String> BIRTH_DATE_KEYS = Set.of(BIRTH_DATE, APPROXIMATE_MASK);

    /** Age attestations, age_over_00 to age_over_99 (ISO/IEC TS 23220-2, 6.3.2.2). */
    private static final Pattern AGE_OVER_NN = Pattern.compile("age_over_\\d{2}");

    /** The ISO/IEC 5218 codes: 0 not known, 1 male, 2 female, 9 not applicable. */
    private static final Set<String> ISO_5218_CODES = Set.of("0", "1", "2", "9");

    @Override
    public boolean isValid(PhotoIdDTO photoId, ConstraintValidatorContext context) {
        if (photoId == null) {
            return true;
        }
        context.disableDefaultConstraintViolation();
        boolean valid = true;
        valid &= requireText(context, FAMILY_NAME, photoId.getFamilyName());
        valid &= requireText(context, GIVEN_NAME, photoId.getGivenName());
        valid &= requireText(context, ISSUING_AUTHORITY, photoId.getIssuingAuthority());
        valid &= requireText(context, ISSUING_COUNTRY, photoId.getIssuingCountry());
        valid &= check(context, BIRTH_DATE, photoId.getBirthDate(), birthDateError(photoId.getBirthDate()));
        valid &= check(context, PORTRAIT, photoId.getPortrait(), portraitError(photoId.getPortrait()));
        valid &= requireFullDate(context, ISSUE_DATE, photoId.getIssueDate());
        valid &= requireFullDate(context, EXPIRY_DATE, photoId.getExpiryDate());
        valid &= check(context, PORTRAIT_CAPTURE_DATE, photoId.getPortraitCaptureDate(),
                tdate(photoId.getPortraitCaptureDate()) != null ? null : PORTRAIT_CAPTURE_DATE + " must be an RFC 3339 date-time");
        valid &= requireUnsignedInteger(context, AGE_IN_YEARS, photoId.getAgeInYears());
        valid &= requireUnsignedInteger(context, AGE_BIRTH_YEAR, photoId.getAgeBirthYear());
        valid &= requireBoolean(context, AGE_OVER_18, photoId.getAgeOver18());
        valid &= requireIso5218Code(context, SEX, photoId.getSex());
        for (Map.Entry<String, Object> element : photoId.otherElements().entrySet()) {
            if (AGE_OVER_NN.matcher(element.getKey()).matches()) {
                valid &= requireBoolean(context, element.getKey(), element.getValue());
            }
        }
        return valid;
    }

    /** Reports the error under the element, unless the element is not set or there is no error. */
    private static boolean check(ConstraintValidatorContext context, String identifier, Object value, String error) {
        if (value == null || error == null) {
            return true;
        }
        context.buildConstraintViolationWithTemplate(error).addPropertyNode(identifier).addConstraintViolation();
        return false;
    }

    /** A tstr element: a number or any other non-text value would be encoded as another CBOR type, so it is rejected, not converted. */
    private static boolean requireText(ConstraintValidatorContext context, String identifier, Object value) {
        return check(context, identifier, value, value instanceof String ? null : identifier + " must be text");
    }

    private static boolean requireFullDate(ConstraintValidatorContext context, String identifier, Object value) {
        return check(context, identifier, value,
                isFullDate(value) ? null : identifier + " must be a full-date (YYYY-MM-DD)");
    }

    private static boolean requireUnsignedInteger(ConstraintValidatorContext context, String identifier, Object value) {
        boolean unsignedInteger =
                (value instanceof Integer i && i >= 0)
                || (value instanceof Long l && l >= 0)
                || (value instanceof BigInteger b && b.signum() >= 0);
        return check(context, identifier, value, unsignedInteger ? null : identifier + " must be an unsigned integer");
    }

    /** A quoted "1" is text, and any other number, a negative one included, is not an ISO/IEC 5218 code. */
    private static boolean requireIso5218Code(ConstraintValidatorContext context, String identifier, Object value) {
        boolean code = (value instanceof Integer || value instanceof Long || value instanceof BigInteger)
                && ISO_5218_CODES.contains(value.toString());
        return check(context, identifier, value, code ? null : identifier + " must be 0, 1, 2 or 9 (ISO/IEC 5218)");
    }

    /** A quoted "true" is text, which a verifier reading the attestation would not accept as one. */
    private static boolean requireBoolean(ConstraintValidatorContext context, String identifier, Object value) {
        return check(context, identifier, value, value instanceof Boolean
                ? null : identifier + " must be a boolean (true or false), not text or a number");
    }

    /**
     * ISO/IEC TS 23220-2, 6.3.1.1.3: a full-date, or a map with a full-date birth_date, an optional
     * approximate_mask of eight digits, each 0 or 1, and no other keys.
     */
    private static String birthDateError(Object value) {
        if (!(value instanceof Map<?, ?> map) || map.containsKey(Constants.__CBOR_TAG)) {
            return isFullDate(value) ? null : INVALID_BIRTH_DATE;
        }
        if (!BIRTH_DATE_KEYS.containsAll(map.keySet()) || !isFullDate(map.get(BIRTH_DATE))) {
            return INVALID_BIRTH_DATE;
        }
        if (map.containsKey(APPROXIMATE_MASK)
                && !(map.get(APPROXIMATE_MASK) instanceof String mask && mask.matches("[01]{8}"))) {
            return "birth_date: approximate_mask must be 8 digits, each 0 or 1";
        }
        return null;
    }

    /** Base64 or base64url, with or without padding, alone or as a base64 data URI, of a JPEG or JPEG2000 image. */
    private static String portraitError(Object value) {
        if (!(value instanceof String text)) {
            return PORTRAIT + " must be base64 encoded";
        }
        byte[] image = decodeBase64(text);
        if (image == null) {
            return PORTRAIT + " must be base64 encoded";
        }
        return isJpegOrJpeg2000(image) ? null : PORTRAIT + " must be a JPEG or JPEG2000 image";
    }
}
