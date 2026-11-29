package io.mosip.certify.core.util;

import io.mosip.certify.core.constants.Constants;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Checks on the values of a rendered mso_mdoc template that more than one data element set needs: dates,
 * date-times, values the template tagged itself as {"__cbor_tag": tag, "__cbor_value": value}, base64 text and
 * JPEG or JPEG2000 images. Each caller reports a failure with its own message.
 */
public final class MdocValueUtils {

    /** The CBOR tag of a full-date (RFC 8943). */
    public static final int FULL_DATE_TAG = 1004;

    /** The CBOR tag of a tdate, an RFC 3339 date-time (RFC 8949). */
    public static final int TDATE_TAG = 0;

    private static final Pattern FULL_DATE = Pattern.compile("\\d{4}-\\d{2}-\\d{2}");

    private static final Pattern RFC_3339_DATE_TIME =
            Pattern.compile("\\d{4}-\\d{2}-\\d{2}[Tt]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:[Zz]|[+-]\\d{2}:\\d{2})");

    /** The leading bytes of a JPEG (SOI marker). */
    private static final byte[] JPEG_SIGNATURE = {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF};

    /** The leading bytes of a JPEG2000 codestream (SOC and SIZ markers). */
    private static final byte[] JPEG2000_CODESTREAM_SIGNATURE = {(byte) 0xFF, 0x4F, (byte) 0xFF, 0x51};

    /** The leading bytes of a JP2 file (the JPEG2000 signature box). */
    private static final byte[] JP2_SIGNATURE = {0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20};

    private MdocValueUtils() {
    }

    /** Whether the text is a date (YYYY-MM-DD) that exists in the calendar. */
    public static boolean isDateOnly(String text) {
        if (text == null || !FULL_DATE.matcher(text).matches()) {
            return false;
        }
        try {
            LocalDate.parse(text, DateTimeFormatter.ISO_LOCAL_DATE);
            return true;
        } catch (DateTimeParseException e) {
            return false;
        }
    }

    /** An RFC 3339 date-time in UTC, preserving precision for boundary calculations, or null. */
    public static ZonedDateTime parseDateTime(String text) {
        if (text == null || !RFC_3339_DATE_TIME.matcher(text).matches()) {
            return null;
        }
        try {
            return OffsetDateTime.parse(text, DateTimeFormatter.ISO_OFFSET_DATE_TIME).atZoneSameInstant(ZoneOffset.UTC);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /** The content of a value the template tagged with this CBOR tag, or null. */
    public static Object tagContent(Object value, int tag) {
        if (value instanceof Map<?, ?> tagged && Integer.valueOf(tag).equals(tagged.get(Constants.__CBOR_TAG))) {
            return tagged.get(Constants.__CBOR_VALUE);
        }
        return null;
    }

    /** Whether the value is a date (YYYY-MM-DD) as text, or one the template already tagged 1004. */
    public static boolean isFullDate(Object value) {
        Object date = value instanceof String ? value : tagContent(value, FULL_DATE_TAG);
        return date instanceof String text && isDateOnly(text);
    }

    /** A date-time, as text or already tagged 0 by the template, in UTC; null when the value is not one. */
    public static ZonedDateTime tdate(Object value) {
        Object dateTimeText = value instanceof String ? value : tagContent(value, TDATE_TAG);
        if (dateTimeText instanceof String text && !isDateOnly(text)) {
            return parseDateTime(text);
        }
        return null;
    }

    /**
     * Decodes base64 or base64url, with or without padding, alone or as a base64 data URI
     * (data:image/jpeg;base64,...), the form identity sources keep photos in; null when the text is not base64.
     */
    public static byte[] decodeBase64(String text) {
        String base64 = text.trim();
        int comma = base64.indexOf(',');
        if (base64.startsWith("data:") && comma > 0 && base64.substring(0, comma).endsWith(";base64")) {
            base64 = base64.substring(comma + 1);
        }
        try {
            return Base64.getDecoder().decode(base64.replace('-', '+').replace('_', '/'));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Whether the bytes are a JPEG or JPEG2000 image (ISO/IEC 18013-5, 7.2.2), recognised by their leading bytes:
     * a JPEG, a JPEG2000 codestream or a JP2 file.
     */
    public static boolean isJpegOrJpeg2000(byte[] image) {
        return startsWith(image, JPEG_SIGNATURE)
                || startsWith(image, JPEG2000_CODESTREAM_SIGNATURE)
                || startsWith(image, JP2_SIGNATURE);
    }

    private static boolean startsWith(byte[] bytes, byte[] prefix) {
        return bytes.length >= prefix.length
                && Arrays.equals(bytes, 0, prefix.length, prefix, 0, prefix.length);
    }
}
