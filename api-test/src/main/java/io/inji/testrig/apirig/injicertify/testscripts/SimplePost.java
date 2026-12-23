package io.inji.testrig.apirig.injicertify.testscripts;

import java.lang.reflect.Field;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;
import org.testng.ITest;
import org.testng.ITestContext;
import org.testng.ITestResult;
import org.testng.Reporter;
import org.testng.SkipException;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.testng.internal.BaseTestMethod;
import org.testng.internal.TestResult;

import com.nimbusds.jwt.SignedJWT;

import io.inji.testrig.apirig.injicertify.utils.InjiCertifyConfigManager;
import io.inji.testrig.apirig.injicertify.utils.InjiCertifyUtil;
import io.inji.testrig.apirig.injicertify.utils.SdJwtResponseValidator;
import io.mosip.testrig.apirig.dto.OutputValidationDto;
import io.mosip.testrig.apirig.dto.TestCaseDTO;
import io.mosip.testrig.apirig.testrunner.BaseTestCase;
import io.mosip.testrig.apirig.testrunner.HealthChecker;
import io.mosip.testrig.apirig.utils.AdminTestException;
import io.mosip.testrig.apirig.utils.AdminTestUtil;
import io.mosip.testrig.apirig.utils.AuthenticationTestException;
import io.mosip.testrig.apirig.utils.GlobalConstants;
import io.mosip.testrig.apirig.utils.OutputValidationUtil;
import io.mosip.testrig.apirig.utils.ReportUtil;
import io.mosip.testrig.apirig.utils.SecurityXSSException;
import io.restassured.response.Response;

public class SimplePost extends InjiCertifyUtil implements ITest {
	private static final Logger logger = Logger.getLogger(SimplePost.class);
	protected String testCaseName = "";
	public Response response = null;
	public boolean sendEsignetToken = false;
	public boolean auditLogCheck = false;

	@BeforeClass
	public static void setLogLevel() {
		if (InjiCertifyConfigManager.IsDebugEnabled())
			logger.setLevel(Level.ALL);
		else
			logger.setLevel(Level.ERROR);
	}

	/**
	 * get current testcaseName
	 */
	@Override
	public String getTestName() {
		return testCaseName;
	}

	/**
	 * Data provider class provides test case list
	 * 
	 * @return object of data provider
	 */
	@DataProvider(name = "testcaselist")
	public Object[] getTestCaseList(ITestContext context) {
		String ymlFile = context.getCurrentXmlTest().getLocalParameters().get("ymlFile");
		sendEsignetToken = context.getCurrentXmlTest().getLocalParameters().containsKey("sendEsignetToken");
		logger.info("Started executing yml: " + ymlFile);
		return getYmlTestData(ymlFile);
	}

	/**
	 * Test method for OTP Generation execution
	 * 
	 * @param objTestParameters
	 * @param testScenario
	 * @param testcaseName
	 * @throws AuthenticationTestException
	 * @throws AdminTestException
	 */
	@Test(dataProvider = "testcaselist")
	public void test(TestCaseDTO testCaseDTO) throws AuthenticationTestException, AdminTestException, SecurityXSSException {
		testCaseName = testCaseDTO.getTestCaseName();
		testCaseDTO = InjiCertifyUtil.isTestCaseValidForExecution(testCaseDTO);
		auditLogCheck = testCaseDTO.isAuditLogCheck();
		String[] templateFields = testCaseDTO.getTemplateFields();
		if (HealthChecker.signalTerminateExecution) {
			throw new SkipException(
					GlobalConstants.TARGET_ENV_HEALTH_CHECK_FAILED + HealthChecker.healthCheckFailureMapS);
		}

		if (testCaseDTO.getTestCaseName().contains("VID") || testCaseDTO.getTestCaseName().contains("Vid")) {
			if (!BaseTestCase.getSupportedIdTypesValueFromActuator().contains("VID")
					&& !BaseTestCase.getSupportedIdTypesValueFromActuator().contains("vid")) {
				throw new SkipException(GlobalConstants.VID_FEATURE_NOT_SUPPORTED);
			}
		}

		String inputJson = getJsonFromTemplate(testCaseDTO.getInput(), testCaseDTO.getInputTemplate());

		if (testCaseDTO.getTemplateFields() != null && templateFields.length > 0) {
			ArrayList<JSONObject> inputtestCases = AdminTestUtil.getInputTestCase(testCaseDTO);
			ArrayList<JSONObject> outputtestcase = AdminTestUtil.getOutputTestCase(testCaseDTO);
			for (int i = 0; i < languageList.size(); i++) {
				response = postWithBodyAndCookie(ApplnURI + testCaseDTO.getEndPoint(),
						getJsonFromTemplate(inputtestCases.get(i).toString(), testCaseDTO.getInputTemplate()),
						COOKIENAME, testCaseDTO.getRole(), testCaseDTO.getTestCaseName());

				Map<String, List<OutputValidationDto>> ouputValid = OutputValidationUtil.doJsonOutputValidation(
						response.asString(),
						getJsonFromTemplate(outputtestcase.get(i).toString(), testCaseDTO.getOutputTemplate()),
						testCaseDTO, response.getStatusCode());
				Reporter.log(ReportUtil.getOutputValidationReport(ouputValid));

				if (!OutputValidationUtil.publishOutputResult(ouputValid))
					throw new AdminTestException("Failed at output validation");
			}
		}

		else {
			inputJson = inputStringKeyWordHandeler(inputJson, testCaseName);
			inputJson = applyCredentialRequestOverrides(inputJson, testCaseDTO.getInput());
			InjiCertifyUtil.refreshMosipIdCertificateCache(testCaseName, inputJson);
			InjiCertifyUtil.ensureMdocDrivingLicenseTemplateHasSigned(testCaseDTO);
			String tempUrl = InjiCertifyConfigManager.getEsignetBaseUrl();
			if (testCaseName.contains("ESignet_") || testCaseName.contains("InjiCertify")) {

				String endPointKeyWord = "";

				if (testCaseDTO.getEndPoint().contains("BASEURL$")) {
					tempUrl = InjiCertifyUtil.getTempURL(testCaseDTO);
					endPointKeyWord = InjiCertifyUtil.getKeyWordFromEndPoint(testCaseDTO.getEndPoint());

					if (!(endPointKeyWord.isBlank()) && testCaseDTO.getEndPoint().startsWith(endPointKeyWord)) {
						testCaseDTO.setEndPoint(testCaseDTO.getEndPoint().replace(endPointKeyWord, ""));
					}
				}
				response = postRequestWithCookieAuthHeaderAndXsrfToken(tempUrl + testCaseDTO.getEndPoint(), inputJson,
						COOKIENAME, testCaseDTO.getTestCaseName());
			} else {
				response = postWithBodyAndCookie(ApplnURI + testCaseDTO.getEndPoint(), inputJson, auditLogCheck,
						COOKIENAME, testCaseDTO.getRole(), testCaseDTO.getTestCaseName(), sendEsignetToken);
			}
				Map<String, List<OutputValidationDto>> ouputValid = null;
				if (testCaseName.contains("_StatusCode")) {

					OutputValidationDto customResponse = customStatusCodeResponse(
							String.valueOf(response.getStatusCode()), testCaseDTO.getOutput());

					ouputValid = new HashMap<>();
					ouputValid.put(GlobalConstants.EXPECTED_VS_ACTUAL, List.of(customResponse));
				} else if (testCaseDTO.getOutput().contains("\"expectedHttpStatus\"")) {
					ouputValid = validateCredentialRequestResponse(response, testCaseDTO.getOutput());
				} else if (testCaseName.startsWith("InjiCertify_GetCredentialForLandRegistry_")
						&& testCaseDTO.getOutput().contains("\"expectedVct\"")) {
					ouputValid = SdJwtResponseValidator.validate(response, testCaseDTO.getOutput());
				} else {
					ouputValid = OutputValidationUtil.doJsonOutputValidation(response.asString(),
							getJsonFromTemplate(testCaseDTO.getOutput(), testCaseDTO.getOutputTemplate()), testCaseDTO,
							response.getStatusCode());
				}

				boolean mdlSmoke = testCaseName.contains("_GetCredentialFormdl_")
						&& (testCaseName.contains("_all_Valid_Smoke")
								|| testCaseName.contains("_CustomMetadataConfig_Valid_Smoke"))
						&& expectsCredential(testCaseDTO.getOutput());
				if (mdlSmoke && response.getStatusCode() == 200) {
					byte[] issuedCredential = InjiCertifyUtil.validateMdocCredentialResponse(response, testCaseName);
					String expectedDocType = new JSONObject(testCaseDTO.getInput()).getString("expected_mso_doctype");
					Map<String, String> actual = InjiCertifyUtil.mdlCredentialValidationResults(issuedCredential);
					Map<String, String> expected = InjiCertifyUtil.expectedMdlCredentialValidationResults(expectedDocType);
					Map<String, List<OutputValidationDto>> mdlValidation = OutputValidationUtil.compareActuExpValue(
							actual, expected, GlobalConstants.EXPECTED_VS_ACTUAL);
					Map<String, List<OutputValidationDto>> combinedValidation = new LinkedHashMap<>();
					for (Map.Entry<String, List<OutputValidationDto>> entry : ouputValid.entrySet()) {
						combinedValidation.put(entry.getKey(), new ArrayList<>(entry.getValue()));
					}
					for (Map.Entry<String, List<OutputValidationDto>> entry : mdlValidation.entrySet()) {
						combinedValidation.computeIfAbsent(entry.getKey(), ignored -> new ArrayList<>())
								.addAll(entry.getValue());
					}
					ouputValid = combinedValidation;
				}

				if (mdlSmoke && response.getStatusCode() == 200) {
					Reporter.log("<h4>Issued mDL: required fields and value formats</h4>");
				}
				Reporter.log(ReportUtil.getOutputValidationReport(ouputValid));

				if (!OutputValidationUtil.publishOutputResult(ouputValid)) {
					if (response.asString().contains("IDA-OTA-001"))
						throw new AdminTestException(
								"Exceeded number of OTP requests in a given time, Increase otp.request.flooding.max-count");
					else
						throw new AdminTestException("Failed at otp output validation");
				}
				InjiCertifyUtil.cacheMosipIdentityVcFromCredentialResponse(response, testCaseName);
				if ((!mdlSmoke || response.getStatusCode() != 200)
						&& (testCaseName.contains("_GetCredentialFormdl_") || testCaseName.contains("_GetCredentialFormdocvp_"))
						&& expectsCredential(testCaseDTO.getOutput())) {
					InjiCertifyUtil.validateMdocCredentialResponse(response, testCaseName);
				}
			}

		}

	

	/**
	 * The method ser current test name to result
	 * 
	 * @param result
	 */
	@AfterMethod(alwaysRun = true)
	public void setResultTestName(ITestResult result) {
		result.setAttribute("TestCaseName", testCaseName);
	}

	private String applyCredentialRequestOverrides(String renderedRequest, String testInput) {
		if (testInput == null || (!testInput.contains("\"requestOverrides\"")
				&& !testInput.contains("\"rawCredentialRequest\""))) {
			return renderedRequest;
		}
		JSONObject parameters = new JSONObject(testInput);
		JSONObject overrides = parameters.optJSONObject("requestOverrides");
		if (overrides == null && !parameters.has("rawCredentialRequest")) {
			return renderedRequest;
		}
		JSONObject request = new JSONObject(renderedRequest);
		if (overrides != null) {
			for (String key : overrides.keySet()) {
				Object value = overrides.get(key);
				if (JSONObject.NULL.equals(value)) {
					request.remove(key);
				} else {
					request.put(key, value);
				}
			}
		}
		if (parameters.has("rawCredentialRequest")) {
			request.put("rawCredentialRequest", parameters.getString("rawCredentialRequest"));
		}
		return request.toString();
	}

	private Map<String, List<OutputValidationDto>> validateCredentialRequestResponse(
			Response response, String expectedOutput) {
		JSONObject expectation = new JSONObject(expectedOutput);
		Map<String, String> expected = new LinkedHashMap<>();
		Map<String, String> actual = new LinkedHashMap<>();
		addComparison(expected, actual, "HTTP status", String.valueOf(expectation.getInt("expectedHttpStatus")),
				String.valueOf(response.getStatusCode()));

		JSONObject body = null;
		try {
			body = new JSONObject(response.asString());
		} catch (RuntimeException ignored) {
			// Missing fields below are reported as failed comparisons.
		}
		if (expectation.optBoolean("expectCredential")) {
			addComparison(expected, actual, "Error absent", "true",
					String.valueOf(body != null && !body.has("error")));
			JSONArray credentials = body == null ? null : body.optJSONArray("credentials");
			addComparison(expected, actual, "Credential count", "1",
					credentials == null ? "<missing>" : String.valueOf(credentials.length()));
			JSONObject credential = null;
			String encodedCredential = null;
			if (credentials != null && credentials.length() > 0) {
				JSONObject wrapper = credentials.optJSONObject(0);
				if (wrapper != null) {
					credential = wrapper.optJSONObject("credential");
					if (wrapper.opt("credential") instanceof String value && !value.isBlank()) {
						encodedCredential = value;
					}
				}
			}
			if ("mso_mdoc".equals(expectation.optString("expectedCredentialFormat"))) {
				addComparison(expected, actual, "Issued mDoc value", "true",
						String.valueOf(encodedCredential != null));
			} else if ("vc+sd-jwt".equals(expectation.optString("expectedCredentialFormat"))) {
				addComparison(expected, actual, "Issued credential (SD-JWT)", "Valid SD-JWT",
						encodedCredential == null ? "Credential missing"
								: isParsableSdJwt(encodedCredential) ? "Valid SD-JWT" : "Invalid SD-JWT format");
			} else {
				addComparison(expected, actual, "Issued VC object", "true",
						String.valueOf(credential != null && credential.length() > 0));
				addComparison(expected, actual, "VC has credential subject", "true",
						String.valueOf(credential != null && credential.optJSONObject("credentialSubject") != null));
				addComparison(expected, actual, "VC has proof", "true",
						String.valueOf(credential != null && credential.optJSONObject("proof") != null));
			}
		} else {
			addComparison(expected, actual, "Error code", expectation.getString("expectedError"),
					body == null ? "<missing>" : body.optString("error", "<missing>"));
			addComparison(expected, actual, "Error description present", "true",
					String.valueOf(body != null && !body.optString("error_description", "").isBlank()));
			addComparison(expected, actual, "Credentials absent", "true",
					String.valueOf(body != null && !body.has("credentials")));
		}
		return OutputValidationUtil.compareActuExpValue(actual, expected, GlobalConstants.EXPECTED_VS_ACTUAL);
	}

	private static void addComparison(Map<String, String> expected, Map<String, String> actual,
			String label, String expectedValue, String actualValue) {
		expected.put(label, expectedValue);
		actual.put(label, actualValue);
	}

	private static boolean isParsableSdJwt(String credential) {
		try {
			SignedJWT.parse(credential.split("~", -1)[0]);
			return true;
		} catch (ParseException | RuntimeException e) {
			return false;
		}
	}

	private static boolean expectsCredential(String output) {
		return !output.contains("\"error\"")
				&& (!output.contains("\"expectedHttpStatus\"")
						|| new JSONObject(output).optBoolean("expectCredential"));
	}
}
