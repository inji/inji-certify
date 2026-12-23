package io.inji.testrig.apirig.injicertify.utils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.json.JSONArray;
import org.json.JSONObject;

import com.nimbusds.jwt.SignedJWT;

import io.mosip.testrig.apirig.dto.OutputValidationDto;
import io.mosip.testrig.apirig.utils.GlobalConstants;
import io.mosip.testrig.apirig.utils.OutputValidationUtil;
import io.restassured.response.Response;

/** Validates the issued SD-JWT and returns rows for the standard output validation report. */
public final class SdJwtResponseValidator {
	private SdJwtResponseValidator() {
	}

	public static Map<String, List<OutputValidationDto>> validate(Response response, String expectedOutput) {
		JSONObject expectedValues = new JSONObject(expectedOutput);
		Map<String, String> expected = new LinkedHashMap<>();
		Map<String, String> actual = new LinkedHashMap<>();
		add(expected, actual, "HTTP status", "200", String.valueOf(response.getStatusCode()));

		JSONObject body = null;
		try {
			body = new JSONObject(response.asString());
		} catch (RuntimeException ignored) {
			// Missing fields below appear as failed expected-versus-actual rows.
		}

		JSONArray credentials = body == null ? null : body.optJSONArray("credentials");
		add(expected, actual, "Credential count", "1",
				credentials == null ? "<missing>" : String.valueOf(credentials.length()));
		String credential = null;
		if (credentials != null && credentials.length() > 0) {
			JSONObject first = credentials.optJSONObject(0);
			if (first != null && first.opt("credential") instanceof String value && !value.isBlank()) {
				credential = value;
			}
		}
		add(expected, actual, "Credential is a non-empty string", "true", String.valueOf(credential != null));

		SignedJWT jwt = null;
		JSONObject payload = null;
		List<String> disclosures = new ArrayList<>();
		if (credential != null) {
			String[] parts = credential.split("~", -1);
			try {
				jwt = SignedJWT.parse(parts[0]);
				payload = new JSONObject(jwt.getPayload().toString());
			} catch (ParseException | RuntimeException ignored) {
				// A malformed JWT is reported in the rows below.
			}
			for (int i = 1; i < parts.length; i++) {
				if (!parts[i].isBlank()) {
					disclosures.add(parts[i]);
				}
			}
		}
		add(expected, actual, "Signed JWT", "true", String.valueOf(jwt != null));
		add(expected, actual, "JWT type", "dc+sd-jwt",
				jwt == null || jwt.getHeader().getType() == null ? "<missing>" : jwt.getHeader().getType().toString());
		add(expected, actual, "Issuer signing algorithm", expectedValues.getString("expectedIssuerAlg"),
				jwt == null ? "<missing>" : jwt.getHeader().getAlgorithm().getName());
		add(expected, actual, "Credential type (vct)", expectedValues.getString("expectedVct"),
				payload == null ? "<missing>" : payload.optString("vct", "<missing>"));
		JSONObject cnf = payload == null ? null : payload.optJSONObject("cnf");
		add(expected, actual, "Holder binding (cnf.jwk)",
				String.valueOf(expectedValues.optBoolean("expectHolderBinding", true)),
				String.valueOf(cnf != null && cnf.optJSONObject("jwk") != null));

		if (expectedValues.has("expectDisclosures")) {
			add(expected, actual, "Disclosures present",
				String.valueOf(expectedValues.getBoolean("expectDisclosures")),
				String.valueOf(!disclosures.isEmpty()));
		}
		Set<String> digests = new HashSet<>();
		collectDigests(payload, digests);
		boolean validDisclosures = payload != null;
		for (String disclosure : disclosures) {
			try {
				JSONArray decoded = new JSONArray(new String(Base64.getUrlDecoder().decode(disclosure), StandardCharsets.UTF_8));
				if (decoded.length() < 3 || !(decoded.opt(1) instanceof String)) {
					validDisclosures = false;
					continue;
				}
				collectDigests(decoded, digests);
				String digest = Base64.getUrlEncoder().withoutPadding()
						.encodeToString(MessageDigest.getInstance("SHA-256")
								.digest(disclosure.getBytes(StandardCharsets.US_ASCII)));
				if (!digests.contains(digest)) {
					validDisclosures = false;
				}
			} catch (RuntimeException | NoSuchAlgorithmException ignored) {
				validDisclosures = false;
			}
		}
		add(expected, actual, "Returned disclosures are valid", "true", String.valueOf(validDisclosures));
		return OutputValidationUtil.compareActuExpValue(actual, expected, GlobalConstants.EXPECTED_VS_ACTUAL);
	}

	private static void add(Map<String, String> expected, Map<String, String> actual,
			String label, String expectedValue, String actualValue) {
		expected.put(label, expectedValue);
		actual.put(label, actualValue);
	}

	private static void collectDigests(Object value, Set<String> digests) {
		if (value instanceof JSONObject object) {
			JSONArray sd = object.optJSONArray("_sd");
			if (sd != null) {
				for (int i = 0; i < sd.length(); i++) {
					if (sd.opt(i) instanceof String digest) {
						digests.add(digest);
					}
				}
			}
			for (String key : object.keySet()) {
				collectDigests(object.opt(key), digests);
			}
		} else if (value instanceof JSONArray array) {
			for (int i = 0; i < array.length(); i++) {
				collectDigests(array.opt(i), digests);
			}
		}
	}
}
