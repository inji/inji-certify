package io.mosip.certify.core.dto;

import com.fasterxml.jackson.annotation.JsonAnySetter;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.mosip.certify.core.validation.ValidPhotoId;
import lombok.AccessLevel;
import lombok.Data;
import lombok.Getter;
import lombok.Setter;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The org.iso.23220.1 namespace of an ISO/IEC TS 23220-4 Photo ID (docType org.iso.23220.photoid.1), as
 * the rendered template gives it: one field per element whose value Certify checks, keyed by its element
 * identifier.
 * <p>
 * Values are kept as the template rendered them (text, a number, a boolean, a map, or a value the template
 * tagged itself as {"__cbor_tag": tag, "__cbor_value": value}), so that no type is coerced: a quoted "true"
 * stays text and is rejected. {@link ValidPhotoId} checks each value; an element that is not set is null
 * and is not checked. Elements without a field are kept in {@link #otherElements}.
 */
@Data
@ValidPhotoId
public class PhotoIdDTO {

    /** The Photo ID document type. */
    public static final String DOC_TYPE = "org.iso.23220.photoid.1";

    /** The namespace of the generic ISO/IEC TS 23220-2 data elements, which carries the Photo ID's core elements. */
    public static final String NAMESPACE = "org.iso.23220.1";

    public static final String FAMILY_NAME = "family_name";

    public static final String GIVEN_NAME = "given_name";

    public static final String BIRTH_DATE = "birth_date";

    /** The optional key of a birth_date map: eight digits, each 0 or 1, marking the unknown YYYYMMDD digits. */
    public static final String APPROXIMATE_MASK = "approximate_mask";

    public static final String PORTRAIT = "portrait";

    public static final String ISSUE_DATE = "issue_date";

    public static final String EXPIRY_DATE = "expiry_date";

    public static final String ISSUING_AUTHORITY = "issuing_authority";

    public static final String ISSUING_COUNTRY = "issuing_country";

    public static final String AGE_OVER_18 = "age_over_18";

    public static final String AGE_IN_YEARS = "age_in_years";

    public static final String AGE_BIRTH_YEAR = "age_birth_year";

    public static final String SEX = "sex";

    public static final String PORTRAIT_CAPTURE_DATE = "portrait_capture_date";

    /**
     * The element identifiers every Photo ID must carry, in Table C.1 order (ISO/IEC TS 23220-4, Annex C,
     * Table C.1, presence "M"). Add and Update of a credential configuration reject a template that leaves one
     * out, and issuance fails when one is null.
     */
    private static final List<String> MANDATORY_ELEMENTS = List.of(
            FAMILY_NAME, GIVEN_NAME, BIRTH_DATE, PORTRAIT, ISSUE_DATE, EXPIRY_DATE,
            ISSUING_AUTHORITY, ISSUING_COUNTRY, AGE_OVER_18);

    /** Text (tstr, ISO/IEC TS 23220-2, Table 2). */
    @JsonProperty(FAMILY_NAME)
    private Object familyName;

    /** Text (tstr, ISO/IEC TS 23220-2, Table 2). */
    @JsonProperty(GIVEN_NAME)
    private Object givenName;

    /**
     * A full-date, or a map holding a full-date under the same key, birth_date, and an optional
     * approximate_mask (ISO/IEC TS 23220-2, 6.3.1.1.3).
     */
    @JsonProperty(BIRTH_DATE)
    private Object birthDate;

    /** A byte string, carried in the template as base64 text; Certify requires a JPEG or JPEG2000 image. */
    @JsonProperty(PORTRAIT)
    private Object portrait;

    /** A full-date (CBOR tag 1004); unlike the mDL, never a date-time. */
    @JsonProperty(ISSUE_DATE)
    private Object issueDate;

    /** A full-date (CBOR tag 1004); unlike the mDL, never a date-time. */
    @JsonProperty(EXPIRY_DATE)
    private Object expiryDate;

    @JsonProperty(ISSUING_AUTHORITY)
    private Object issuingAuthority;

    @JsonProperty(ISSUING_COUNTRY)
    private Object issuingCountry;

    /** A boolean, as every age_over_NN is (ISO/IEC TS 23220-2, 6.3.2.2). */
    @JsonProperty(AGE_OVER_18)
    private Object ageOver18;

    /** An unsigned integer. */
    @JsonProperty(AGE_IN_YEARS)
    private Object ageInYears;

    /** An unsigned integer. */
    @JsonProperty(AGE_BIRTH_YEAR)
    private Object ageBirthYear;

    /** An ISO/IEC 5218 code: 0 (not known), 1 (male), 2 (female) or 9 (not applicable). */
    @JsonProperty(SEX)
    private Object sex;

    /** A date-time, a tdate (CBOR tag 0). */
    @JsonProperty(PORTRAIT_CAPTURE_DATE)
    private Object portraitCaptureDate;

    /**
     * Every other element of the namespace, by element identifier. Any age_over_NN other than age_over_18
     * lands here and must be a boolean; the rest are not checked. It has no generated getter or setter, so
     * Jackson sees no otherElements property: an element named otherElements is added here like any other
     * instead of replacing the map, which would drop the age_over_NN values collected before it.
     */
    @Getter(AccessLevel.NONE)
    @Setter(AccessLevel.NONE)
    private final Map<String, Object> otherElements = new LinkedHashMap<>();

    /** Collects an element that has no field of its own. */
    @JsonAnySetter
    public void addOtherElement(String identifier, Object value) {
        otherElements.put(identifier, value);
    }

    /** The elements that have no field of their own, by element identifier, in template order. */
    public Map<String, Object> otherElements() {
        return otherElements;
    }

    /** The element identifiers every Photo ID must carry, in Table C.1 order. */
    public static List<String> mandatoryElements() {
        return MANDATORY_ELEMENTS;
    }

    /** The mandatory elements missing from the given element identifiers, in Table C.1 order. */
    public static List<String> missingMandatory(Collection<String> identifiers) {
        return MANDATORY_ELEMENTS.stream().filter(element -> !identifiers.contains(element)).toList();
    }
}
