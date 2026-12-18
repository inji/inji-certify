package io.mosip.certify.credential;

import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import io.mosip.certify.api.dto.VCResult;
import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.utils.X509CertificateUtil;
import io.mosip.certify.vcformatters.VCFormatter;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateResponseDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import io.mosip.kernel.signature.dto.CWTSignRequestDto;
import io.mosip.kernel.signature.dto.CoseSignResponseDto;
import io.mosip.kernel.signature.dto.JWSSignatureRequestDto;
import io.mosip.kernel.signature.dto.JWTSignatureResponseDto;
import io.mosip.kernel.signature.service.CoseSignatureService;
import io.mosip.kernel.signature.service.SignatureService;
import io.mosip.kernel.signature.service.impl.CoseSignatureServiceImpl;
import lombok.extern.slf4j.Slf4j;
import org.json.JSONArray;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.util.StringUtils;
import org.springframework.web.util.UriComponentsBuilder;


@Slf4j
public abstract class Credential{

    protected VCFormatter vcFormatter;

    protected SignatureService signatureService;

    private final CoseSignatureService coseSignatureService;

    private final KeymanagerService keymanagerService;

    // Reuses Keymanager's CWT expiry property and 180-day default as the upper limit
    // for QR validity. The expireDays we send overrides Keymanager's own value.
    @Value("${mosip.kernel.keymanager.signature.cwt.exp:180}")
    private int maxQrValidityDays;

    /**
     * Constructor for credentials
     * @param vcFormatter
     * @param signatureService
     * @param coseSignatureService
     * @param keymanagerService
     */
    protected Credential(VCFormatter vcFormatter, SignatureService signatureService,
                         CoseSignatureService coseSignatureService, KeymanagerService keymanagerService){
        this.vcFormatter = vcFormatter;
        this.signatureService = signatureService;
        this.coseSignatureService = coseSignatureService;
        this.keymanagerService = keymanagerService;
    }

    /**
     * lets the factory know if the instance can handle the given format or not.
     * @param format
     * @return
     */
    public abstract boolean canHandle(String format);


    /**
     * createCredential method is resposible to convert the given template and
     * templateparams into the requested credential format. This not just a
     * template replacement but should also have all logics necessary to conver
     * this to a proper verifiable credential.Any additional VC level atributes
     * or context or etc should be handled by the inherrited class.
     *
     * @param updatedTemplateParams The params map that would be used to replace the
     *                       template
     * @param templateName   The actual template
     */
    public String createCredential(Map<String, Object> updatedTemplateParams, String templateName) {

        updatedTemplateParams.put(Constants.TEMPLATE_NAME, templateName);
        return vcFormatter.format(updatedTemplateParams);
    }

    /**
     * Creates the QR data(JSON Array) based on the final template and template name
     * @param updatedTemplateParams The params map that would be used to replace the
     *                       template
     * @param templateName   The actual template
     * @return JSON Array representing the QR data
     */
    public JSONArray createQRData(Map<String, Object> updatedTemplateParams, String templateName) {
        updatedTemplateParams.put(Constants.TEMPLATE_NAME, templateName);
        return vcFormatter.formatQRData(updatedTemplateParams);
    }

    /**
     * Creates a signature/proof and based on the actual implementation the input
     * could be different, for eg: Base64, Sringified JSON etc.
     * <p>In the defaulat abstract implementation we assume
     * ```Base64.getUrlEncoder().encodeToString(vcInBytes)``` </p>
     * @param vcToSign actual vc bytes
     * @param headers headers to be added. Can be null.
     * @param signAlgorithm Signature algorithm RS256, PS256, ES256, etc
     * @param appID application id as per the keymanager table
     * @param refID reference id as per the keyamanger table
     * @param didUrl URL/URI of the public key
     */
    public VCResult<?> addProof(String vcToSign, String headers, String signAlgorithm, String appID, String refID, String didUrl, String signatureCryptoSuite) {

        JWSSignatureRequestDto payload = new JWSSignatureRequestDto();
        payload.setDataToSign(vcToSign);
        payload.setApplicationId(appID);
        payload.setReferenceId(refID);
        payload.setIncludePayload(false);
        payload.setIncludeCertificate(false);
        payload.setIncludeCertHash(true);
        payload.setValidateJson(false);
        payload.setB64JWSHeaderParam(false);
        payload.setCertificateUrl(didUrl);
        payload.setSignAlgorithm(signAlgorithm); // RSSignature2018 --> RS256, PS256, ES256
        JWTSignatureResponseDto jwsSignedData = signatureService.jwsSign(payload);
        VCResult<String> vc = new VCResult<>();
        //TODO: Get the correct default
        vc.setFormat("vc");
        vc.setCredential(jwsSignedData.getJwtSignedData());
        return vc;
    }

    /*
     * RFC 9360: x5u must be paired with x5t in the protected header so the fetched cert is
     * integrity protected. certificateUrl is x5uBaseUrl?applicationId=..&referenceId=..&x5t=..
     * where x5t pins one certificate, so QRs keep verifying after key rotation.
     * without x5u, verifiers use kid with the JWKS.
     */
    public String signQRData(String payload, String qrSignAlgorithm, String appID, String refID,
                             String didUrl, String x5uBaseUrl) {
        X509Certificate signingCert = getSigningCertificate(appID, refID);

        CWTSignRequestDto cwtSignRequestDto = new CWTSignRequestDto();
        cwtSignRequestDto.setClaim169Payload(payload);
        cwtSignRequestDto.setApplicationId(appID);
        cwtSignRequestDto.setReferenceId(refID);
        cwtSignRequestDto.setAlgorithm(qrSignAlgorithm);
        cwtSignRequestDto.setIssuer(didUrl);
        cwtSignRequestDto.setExpireDays(qrValidityDays(signingCert, appID, refID));

        Map<String, Object> protectedHeaders = new HashMap<>();
        if (StringUtils.hasText(x5uBaseUrl)) {
            protectedHeaders.put("certificateUrl", buildX5uUrl(x5uBaseUrl, appID, refID, thumbprintOf(signingCert)));
            protectedHeaders.put("includeCertificateHash", true);
        }
        protectedHeaders.put("kid", true);

        cwtSignRequestDto.setProtectedHeader(protectedHeaders);
        log.info("CWT sign request DTO built successfully");
        CoseSignResponseDto coseSignResponseDto = coseSignatureService.cwtSign(cwtSignRequestDto);

        return coseSignResponseDto.getSignedData();
    }

    // Keymanager rotates the key lazily while signing. getCertificate applies the same rotation
    // rule, so this certificate belongs to the key cwtSign is about to use.
    private X509Certificate getSigningCertificate(String appID, String refID) {
        try {
            KeyPairGenerateResponseDto key = keymanagerService.getCertificate(appID, Optional.ofNullable(refID));
            if (key == null || !StringUtils.hasText(key.getCertificate())) {
                throw new CertifyException(ErrorConstants.INVALID_CERTIFICATE,
                        "No signing certificate returned for " + appID + "/" + refID);
            }
            return X509CertificateUtil.parse(key.getCertificate());
        } catch (CertifyException e) {
            throw e;
        } catch (Exception e) {
            throw new CertifyException(ErrorConstants.INVALID_CERTIFICATE,
                    "Unable to read the QR signing certificate for " + appID + "/" + refID, e);
        }
    }

    // Rounded down so the QR always expires before its certificate does.
    private int qrValidityDays(X509Certificate cert, String appID, String refID) {
        long remainingDays = Duration.between(Instant.now(), cert.getNotAfter().toInstant()).toDays();
        if (remainingDays < 1) {
            throw new CertifyException(ErrorConstants.INVALID_CERTIFICATE,
                    "Signing certificate for " + appID + "/" + refID + " expires in under a day");
        }
        return (int) Math.min(maxQrValidityDays, remainingDays);
    }

    private static String thumbprintOf(X509Certificate cert) {
        try {
            return X509CertificateUtil.x5tS256(cert);
        } catch (Exception e) {
            throw new CertifyException(ErrorConstants.INVALID_CERTIFICATE, "Unable to hash the signing certificate", e);
        }
    }

    private static String buildX5uUrl(String baseUrl, String appID, String refID, String certThumbprint) {
        Map<String, String> uriVariables = new HashMap<>();
        uriVariables.put("applicationId", appID);
        UriComponentsBuilder builder = UriComponentsBuilder.fromUriString(baseUrl)
                .queryParam(Constants.APPLICATION_ID, "{applicationId}");
        if (StringUtils.hasText(refID)) {
            builder.queryParam(Constants.REFERENCE_ID, "{referenceId}");
            uriVariables.put("referenceId", refID);
        }
        if (StringUtils.hasText(certThumbprint)) {
            builder.queryParam(Constants.X5T, certThumbprint);
        }
        return builder.encode().buildAndExpand(uriVariables).toUriString();
    }

}
