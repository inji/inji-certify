package io.mosip.certify.utils;

import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * What ISO/IEC TS 23220-4 (Annex C) and ISO/IEC TS 23220-2 say about the data elements of a Photo ID, in the
 * one place the processor and the credential configuration validator both read it from, as
 * {@link MdlDataElements} does for the mDL. The rules apply to the org.iso.23220.1 namespace of a document
 * whose docType is {@link #DOC_TYPE} only: other documents use that generic namespace too.
 */
public final class PhotoIdDataElements {

    /** The Photo ID document type. */
    public static final String DOC_TYPE = "org.iso.23220.photoid.1";

    /** The namespace of the generic ISO/IEC TS 23220-2 data elements, which carries the Photo ID's core elements. */
    public static final String NAMESPACE = "org.iso.23220.1";

    public static final String FAMILY_NAME = "family_name";

    public static final String GIVEN_NAME = "given_name";

    /** A full-date, or a map holding a full-date under the same key and an optional approximate_mask (6.3.1.1.3). */
    public static final String BIRTH_DATE = "birth_date";

    /** The optional key of a birth_date map: eight digits, each 0 or 1, marking the unknown YYYYMMDD digits. */
    public static final String APPROXIMATE_MASK = "approximate_mask";

    /** A byte string, carried in the template as base64 text; it must be a JPEG or JPEG2000 image. */
    public static final String PORTRAIT = "portrait";

    public static final String ISSUE_DATE = "issue_date";

    public static final String EXPIRY_DATE = "expiry_date";

    public static final String ISSUING_AUTHORITY = "issuing_authority";

    public static final String ISSUING_COUNTRY = "issuing_country";

    public static final String AGE_OVER_18 = "age_over_18";

    public static final String AGE_IN_YEARS = "age_in_years";

    public static final String AGE_BIRTH_YEAR = "age_birth_year";

    /** An ISO/IEC 5218 code: 0 (not known), 1 (male), 2 (female) or 9 (not applicable). */
    public static final String SEX = "sex";

    public static final String PORTRAIT_CAPTURE_DATE = "portrait_capture_date";

    /** Elements every Photo ID must carry, in Table C.1 order (presence "M"). */
    public static final List<String> MANDATORY = List.of(
            FAMILY_NAME, GIVEN_NAME, BIRTH_DATE, PORTRAIT, ISSUE_DATE, EXPIRY_DATE,
            ISSUING_AUTHORITY, ISSUING_COUNTRY, AGE_OVER_18);

    /** Elements whose value must be a full-date (CBOR tag 1004); unlike the mDL, never a date-time. */
    public static final Set<String> FULL_DATE = Set.of(ISSUE_DATE, EXPIRY_DATE);

    /** Elements whose value must be a date-time, a tdate (CBOR tag 0). */
    public static final Set<String> TDATE = Set.of(PORTRAIT_CAPTURE_DATE);

    /** Elements whose value must be text (tstr, ISO/IEC TS 23220-2, Table 2). */
    public static final Set<String> TEXT = Set.of(FAMILY_NAME, GIVEN_NAME, ISSUING_AUTHORITY, ISSUING_COUNTRY);

    /** Elements whose value must be an unsigned integer. */
    public static final Set<String> UNSIGNED_INTEGER = Set.of(AGE_IN_YEARS, AGE_BIRTH_YEAR);

    /** The keys a birth_date map may have; birth_date is required. */
    public static final Set<String> BIRTH_DATE_KEYS = Set.of(BIRTH_DATE, APPROXIMATE_MASK);

    /** The ISO/IEC 5218 codes: 0 not known, 1 male, 2 female, 9 not applicable. */
    public static final Set<String> ISO_5218_CODES = Set.of("0", "1", "2", "9");

    /** Age attestations, age_over_00 to age_over_99, each a boolean (ISO/IEC TS 23220-2, 6.3.2.2). */
    private static final Pattern AGE_OVER_NN = Pattern.compile("age_over_\\d{2}");

    private PhotoIdDataElements() {
    }

    /** The mandatory elements missing from the given identifiers, in Table C.1 order. */
    public static List<String> missingMandatory(Collection<String> identifiers) {
        return MANDATORY.stream().filter(element -> !identifiers.contains(element)).toList();
    }

    /** Whether the element is an age attestation, age_over_NN. */
    public static boolean isAgeOver(String identifier) {
        return identifier != null && AGE_OVER_NN.matcher(identifier).matches();
    }
}
