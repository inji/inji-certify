package io.mosip.certify.core.util;

import org.junit.jupiter.api.Test;

import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MdocValueUtilsTest {

    private static final byte[] JPEG = {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xE0};

    @Test
    void should_acceptOnlyCalendarDates_when_textIsCheckedAsADate() {
        assertTrue(MdocValueUtils.isDateOnly("2026-01-15"));
        assertTrue(MdocValueUtils.isDateOnly("2024-02-29"));
        for (String text : List.of("2026-02-30", "2026-1-5", "15/01/2026", "2026-01-15T00:00:00Z", "+12026-01-15", "")) {
            assertFalse(MdocValueUtils.isDateOnly(text), text);
        }
        assertFalse(MdocValueUtils.isDateOnly(null));
    }

    @Test
    void should_parseToUtc_when_textIsAnRfc3339DateTime() {
        assertEquals(ZonedDateTime.of(2026, 1, 10, 4, 0, 0, 0, ZoneOffset.UTC),
                MdocValueUtils.parseDateTime("2026-01-10T09:30:00+05:30"));
        assertEquals(ZonedDateTime.of(2026, 1, 10, 9, 30, 0, 123_000_000, ZoneOffset.UTC),
                MdocValueUtils.parseDateTime("2026-01-10t09:30:00.123z"));
        for (String text : List.of("2026-01-10", "2026-01-10T09:30:00", "2026-01-10 09:30:00Z", "2026-13-10T09:30:00Z")) {
            assertNull(MdocValueUtils.parseDateTime(text), text);
        }
        assertNull(MdocValueUtils.parseDateTime(null));
    }

    @Test
    void should_returnTheContent_when_valueCarriesTheGivenTag() {
        Map<String, Object> tagged = Map.of("__cbor_tag", 1004, "__cbor_value", "2026-01-15");

        assertEquals("2026-01-15", MdocValueUtils.tagContent(tagged, MdocValueUtils.FULL_DATE_TAG));
        assertNull(MdocValueUtils.tagContent(tagged, MdocValueUtils.TDATE_TAG));
        assertNull(MdocValueUtils.tagContent("2026-01-15", MdocValueUtils.FULL_DATE_TAG));
    }

    @Test
    void should_acceptTextOrTag1004_when_valueIsCheckedAsAFullDate() {
        assertTrue(MdocValueUtils.isFullDate("2026-01-15"));
        assertTrue(MdocValueUtils.isFullDate(Map.of("__cbor_tag", 1004, "__cbor_value", "2026-01-15")));
        for (Object value : List.of("2026-01-15T00:00:00Z", 20260115,
                Map.of("__cbor_tag", 0, "__cbor_value", "2026-01-15"),
                Map.of("__cbor_tag", 1004, "__cbor_value", "2026-01-15T00:00:00Z"))) {
            assertFalse(MdocValueUtils.isFullDate(value), String.valueOf(value));
        }
    }

    @Test
    void should_returnTheDateTime_when_valueIsTextOrTag0() {
        ZonedDateTime expected = ZonedDateTime.of(2026, 1, 10, 9, 30, 0, 0, ZoneOffset.UTC);

        assertEquals(expected, MdocValueUtils.tdate("2026-01-10T09:30:00Z"));
        assertEquals(expected, MdocValueUtils.tdate(Map.of("__cbor_tag", 0, "__cbor_value", "2026-01-10T09:30:00Z")));
        for (Object value : List.of("2026-01-10", 1768037400,
                Map.of("__cbor_tag", 1004, "__cbor_value", "2026-01-10T09:30:00Z"),
                Map.of("__cbor_tag", 0, "__cbor_value", "2026-01-10"))) {
            assertNull(MdocValueUtils.tdate(value), String.valueOf(value));
        }
    }

    @Test
    void should_decodeBase64_when_textIsBase64Base64UrlOrADataUri() {
        String base64 = Base64.getEncoder().encodeToString(JPEG);

        assertArrayEquals(JPEG, MdocValueUtils.decodeBase64(base64));
        assertArrayEquals(JPEG, MdocValueUtils.decodeBase64(" " + base64 + " "));
        assertArrayEquals(JPEG, MdocValueUtils.decodeBase64("data:image/jpeg;base64," + base64));
        assertArrayEquals(JPEG, MdocValueUtils.decodeBase64(Base64.getUrlEncoder().withoutPadding().encodeToString(JPEG)));
        assertNull(MdocValueUtils.decodeBase64("not base64!"));
    }

    @Test
    void should_recogniseJpegAndJpeg2000_when_imageBytesAreChecked() {
        assertTrue(MdocValueUtils.isJpegOrJpeg2000(JPEG));
        assertTrue(MdocValueUtils.isJpegOrJpeg2000(new byte[]{(byte) 0xFF, 0x4F, (byte) 0xFF, 0x51, 0x00}));
        assertTrue(MdocValueUtils.isJpegOrJpeg2000(new byte[]{0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D}));
        for (byte[] image : List.of(new byte[]{(byte) 0x89, 0x50, 0x4E, 0x47}, new byte[]{(byte) 0xFF, (byte) 0xD8}, new byte[0])) {
            assertFalse(MdocValueUtils.isJpegOrJpeg2000(image));
        }
    }
}
