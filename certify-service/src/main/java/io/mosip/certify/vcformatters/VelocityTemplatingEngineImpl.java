package io.mosip.certify.vcformatters;

import java.io.StringWriter;
import java.util.*;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.mosip.certify.config.VelocityEnvConfig;
import io.mosip.certify.core.constants.*;
import org.apache.commons.codec.binary.Base64;
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.VelocityEngine;
import org.apache.velocity.runtime.RuntimeConstants;
import org.apache.velocity.util.introspection.SecureUberspector;
import org.apache.velocity.tools.generic.DateTool;
import org.apache.velocity.tools.generic.EscapeTool;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.cache.annotation.Cacheable;


import org.json.JSONArray;
import org.json.JSONObject;

import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.core.exception.RenderingTemplateException;
import io.mosip.certify.entity.CredentialConfig;
import io.mosip.certify.repository.CredentialConfigRepository;
import io.mosip.certify.core.spi.RenderingTemplateService;
import io.mosip.certify.services.CredentialUtils;
import jakarta.annotation.PostConstruct;
import lombok.SneakyThrows;
import lombok.extern.slf4j.Slf4j;

import static io.mosip.certify.core.constants.Constants.*;


@Slf4j
@Service
public class VelocityTemplatingEngineImpl implements VCFormatter {
    VelocityEngine engine;

    private final CredentialConfigRepository credentialConfigRepository;
    private final RenderingTemplateService renderingTemplateService;

    private final ObjectMapper objectMapper;

    @Value("${mosip.certify.data-provider-plugin.vc-expiry-duration:P730d}")
    String defaultExpiryDuration;

    @Value("${mosip.certify.data-provider-plugin.id-field-prefix-uri:}")
    String idPrefix;

    public VelocityTemplatingEngineImpl(CredentialConfigRepository credentialConfigRepository,
                                        RenderingTemplateService renderingTemplateService,
                                        ObjectMapper objectMapper) {
        this.credentialConfigRepository = credentialConfigRepository;
        this.renderingTemplateService = renderingTemplateService;
        this.objectMapper = objectMapper;
    }

    @PostConstruct
    public void initialize() {
        engine = new VelocityEngine();
        engine.setProperty(RuntimeConstants.UBERSPECT_CLASSNAME,
                SecureUberspector.class.getName());
        engine.init();
        log.info("VelocityTemplatingEngineImpl initialized. Using Spring Cache for CredentialConfig.");
    }

    /**
     * Internal method to fetch CredentialConfig, leveraging Spring Cache.
     * The key is expected to be "credentialType:context:credentialFormat".
     */
    @Cacheable(cacheNames = "credentialConfig", key = "#templateKey")
    protected CredentialConfig getCachedCredentialConfig(String templateKey) {
        log.debug("Cache miss for credentialConfig with key: {}. Fetching from DB.", templateKey);
        if (templateKey == null || !templateKey.contains(DELIMITER)) {
            log.error("Invalid templateKey format for getCachedCredentialConfig: {}", templateKey);
            throw new CertifyException(ErrorConstants.EXPECTED_TEMPLATE_NOT_FOUND, "Invalid template key format: " + templateKey);
        }

        String[] parts = templateKey.split(DELIMITER, 3);
        if (parts.length < 2) {
            log.error("Invalid templateKey format for getCachedCredentialConfig: {}. Expected 3 parts.", templateKey);
            throw new CertifyException(ErrorConstants.EXPECTED_TEMPLATE_NOT_FOUND, "Template key format requires 3 parts: " + templateKey);
        } else if(parts.length == 2) {
            String credentialFormat = parts[0];
            if (Objects.equals(credentialFormat, VCFormats.MSO_MDOC)) {
                String doctype = parts[1];
                return credentialConfigRepository.findByCredentialFormatAndDocType(credentialFormat, doctype)
                        .orElseThrow(() -> {
                            log.error("CredentialConfig not found in DB for key: {}", templateKey);
                            return new CertifyException(ErrorConstants.EXPECTED_TEMPLATE_NOT_FOUND, "CredentialConfig not found for key: " + templateKey);
                        });
            } else if (Objects.equals(credentialFormat, VCFormats.DC_SD_JWT)) {
                String vct = parts[1];
                return credentialConfigRepository.findByCredentialFormatAndSdJwtVct(credentialFormat, vct)
                        .orElseThrow(() -> {
                            log.error("CredentialConfig not found in DB for key: {}", templateKey);
                            return new CertifyException(ErrorConstants.EXPECTED_TEMPLATE_NOT_FOUND, "CredentialConfig not found for key: " + templateKey);
                        });
            } else {
                throw new CertifyException(ErrorConstants.EXPECTED_TEMPLATE_NOT_FOUND, "Undefined VC Format");
            }
        }

        String credentialType = parts[0];
        String context = parts[1];
        String credentialFormat = parts[2];

        // TemplateId constructor order: context, credentialType, credentialFormat
//        TemplateId tid = new TemplateId(context, credentialType, credentialFormat);

        return credentialConfigRepository
                .findByCredentialFormatAndCredentialTypeAndContext(credentialFormat, credentialType, context)
                .orElseThrow(() -> {
                    log.error("CredentialConfig not found in DB for key: {}", templateKey);
                    return new CertifyException(ErrorConstants.EXPECTED_TEMPLATE_NOT_FOUND, "CredentialConfig not found for key: " + templateKey);
                });
    }


    /**
     * Gets the proof/signature algorithm for this template
     * @param templateName is the name of the template.
     * @return Signature Algorithm name. This can also be null
     */
    @Override
    public String getProofAlgorithm(String templateName){
        // return templateCache.get(templateName).get("signatureAlgo"); // OLD
        return getCachedCredentialConfig(templateName).getSignatureAlgo(); // NEW
    }

    /**
     * Get the URL of the public key for this template
     * @param templateName is the name of the template.
     * @return URL of the public key.
     */
    @Override
    public String getDidUrl(String templateName){
        // return templateCache.get(templateName).get("didUrl"); // OLD
        return getCachedCredentialConfig(templateName).getDidUrl(); // NEW
    }

    /**
     * Get the refid of the key stored in keymanager.
     * @param templateName is the name of the template.
     * @return refid for the keymanager.
     */
    @Override
    public String getRefID(String templateName){
        // return templateCache.get(templateName).get("keyManagerRefId"); // OLD
        return getCachedCredentialConfig(templateName).getKeyManagerRefId(); // NEW
    }

    /**
     * Get the appid of the key stored in keymanager
     * @param templateName is the name of the template.
     * @return appid of the keymanager.
     */
    @Override
    public String getAppID(String templateName){

        return getCachedCredentialConfig(templateName).getKeyManagerAppId(); // NEW
    }

    /**
     * Gets the selective disclosure information.
     * @param templateName is the name of the template
     * @return the list of selective disclosure paths. In case of null
     * it returns an empty list.
     */
    @Override
    public List<String> getSelectiveDisclosureInfo(String templateName){
        String sdClaimValue = getCachedCredentialConfig(templateName).getSdClaim(); // NEW
        return Optional.ofNullable(sdClaimValue)
                .map(sd -> Arrays.asList(sd.split(",")))
                .orElseGet(ArrayList::new);
    }

    /**
     * Gets the raw VC template, decoded but not yet templated.
     * @param templateName is the name of the template
     * @return the Velocity template as stored for this credential configuration
     */
    @Override
    public String getTemplate(String templateName) {
        return new String(Base64.decodeBase64(getCachedCredentialConfig(templateName).getVcTemplate()));
    }

    /**
     * Gets the crypto suite used for VC signature or proof generation
     * @param templateName is the name of the template
     * @return the crypto suite used for VC signature or proof generation
     */
    @Override
    public String getSignatureCryptoSuite(String templateName) {
        return getCachedCredentialConfig(templateName).getSignatureCryptoSuite(); // NEW
    }

    @Override
    public String getDocType(String templateName) {
        return getCachedCredentialConfig(templateName).getDocType();
    }

    @Override
    public List<String> getCredentialStatusPurpose(String templateName) {
        return getCachedCredentialConfig(templateName).getCredentialStatusPurposes();
    }

    @Override
    public List<Map<String, Object>> getQRSettings(String templateName) {
        return getCachedCredentialConfig(templateName).getQrSettings();
    }

    @Override
    public String getQRSignatureAlgo(String templateName) {
        return getCachedCredentialConfig(templateName).getQrSignatureAlgo();
    }

    /**
     * performs the templating
     * NOTE: the defaultSettings map should have the "templateName" key set to
     * "${sort(CREDENTIALTYPE1,CREDENTIALTYPE2,CREDENTIALTYPE3...)}:${sort(VC_CONTEXT1,VC_CONTENXT2,VC_CONTEXT3...)}"
     *
     * @param updatedTemplateParams is the merged input from the DataProvider plugin and all the default settings as one single map
     * @return templated VC as a String
     */
    @SneakyThrows
    @Override
    public String format(Map<String, Object> updatedTemplateParams) {
        // TODO: Isn't template name becoming too complex with VC_CONTEXTS & CREDENTIAL_TYPES both?
        String templateName = updatedTemplateParams.get(TEMPLATE_NAME).toString();
        String issuer = updatedTemplateParams.get(DID_URL).toString();
        String vcTemplateString = getTemplate(templateName);
        StringWriter writer = new StringWriter();
        // TODO: Eventually, the credentialSubject from the plugin will be templated as-is
        // Date: https://velocity.apache.org/tools/3.1/apidocs/org/apache/velocity/tools/generic/DateTool.html
        updatedTemplateParams.put("_dateTool", new DateTool());
        // Escape: https://velocity.apache.org/tools/3.1/apidocs/org/apache/velocity/tools/generic/EscapeTool.html
        updatedTemplateParams.put("_esc", new EscapeTool());
        // add the issuer value
        updatedTemplateParams.put("_issuer", issuer);
        if (updatedTemplateParams.containsKey(Constants.RENDERING_TEMPLATE_ID) && templateName.contains(VCDM2Constants.URL)) {
            try {
                updatedTemplateParams.put("_renderMethodSVGdigest",
                        CredentialUtils.getDigestMultibase(renderingTemplateService.getTemplate(
                                (String) updatedTemplateParams.get(Constants.RENDERING_TEMPLATE_ID)).getTemplate()));
            } catch (RenderingTemplateException e) {
                String configuredRenderTemplateId = (String) updatedTemplateParams.get(Constants.RENDERING_TEMPLATE_ID);
                if (vcTemplateString.contains("_renderMethodSVGdigest")) {
                    log.error("Rendering template id '{}' configured in mosip.certify.data-provider-plugin.rendering-template-id " +
                            "was not found in the rendering_template table.", configuredRenderTemplateId, e);
                    throw new CertifyException(ErrorConstants.INVALID_TEMPLATE_ID,
                            "The rendering template configured for this credential is not available.");
                }
                log.warn("Rendering template id '{}' was not found in the rendering_template table, but the template " +
                        "does not use ${_renderMethodSVGdigest}; continuing.", configuredRenderTemplateId);
            }
        }
        VelocityContext context = new VelocityContext(updatedTemplateParams);
        engine.evaluate(context, writer, /*logTag */ templateName, vcTemplateString); // use vcTemplateString
        JSONObject jsonObject = new JSONObject(writer.toString());
        removeUnresolvedHolderId(jsonObject, updatedTemplateParams);
        if (updatedTemplateParams.containsKey(VCDMConstants.CREDENTIAL_ID)) {
            jsonObject.put(VCDMConstants.ID, updatedTemplateParams.get(VCDMConstants.CREDENTIAL_ID));
        }
        if(updatedTemplateParams.containsKey(VCDM2Constants.CREDENTIAL_STATUS) && templateName.contains(VCDM2Constants.URL)) {
            jsonObject.put(VCDM2Constants.CREDENTIAL_STATUS, updatedTemplateParams.get(VCDM2Constants.CREDENTIAL_STATUS));
        }
        if (updatedTemplateParams.containsKey(VCTYPE) && updatedTemplateParams.containsKey(ISSUER)) {
            jsonObject.put(VCTYPE, updatedTemplateParams.get(VCTYPE));
            jsonObject.put(ISSUER, updatedTemplateParams.get(ISSUER));
        }
        // cnf is only present when holder binding is required. A Bearer SD-JWT has no holder key, so a cnf
        // rendered by the template itself is dropped rather than signed into the credential.
        if (updatedTemplateParams.containsKey(CONFIRMATION)) {
            jsonObject.put(CONFIRMATION, updatedTemplateParams.get(CONFIRMATION));
        } else if (updatedTemplateParams.containsKey(VCTYPE)) {
            jsonObject.remove(CONFIRMATION);
        }

        return jsonObject.toString();
    }

    /**
     * A Bearer Credential has no _holderId. Velocity renders an unguarded
     * ${_holderId} reference as literal text, so an unresolved or blank credentialSubject.id is
     * removed instead of being signed into the credential.
     */
    private void removeUnresolvedHolderId(JSONObject jsonObject, Map<String, Object> templateParams) {
        if (templateParams.get(Constants._HOLDER_ID) != null) {
            return;
        }
        // credentialSubject is one object, or an array of them (VCDM 2.0 allows several subjects)
        Object credentialSubject = jsonObject.opt("credentialSubject");
        if (credentialSubject instanceof JSONObject subject) {
            removeUnresolvedSubjectId(subject);
        } else if (credentialSubject instanceof JSONArray subjects) {
            for (int i = 0; i < subjects.length(); i++) {
                JSONObject subject = subjects.optJSONObject(i);
                if (subject != null) {
                    removeUnresolvedSubjectId(subject);
                }
            }
        }
    }

    private void removeUnresolvedSubjectId(JSONObject credentialSubject) {
        Object subjectId = credentialSubject.opt(VCDMConstants.ID);
        if (subjectId instanceof String id
                && (id.isBlank() || id.contains("${" + Constants._HOLDER_ID + "}") || id.contains("$" + Constants._HOLDER_ID))) {
            credentialSubject.remove(VCDMConstants.ID);
        }
    }

    /**
     * performs the QR data templating
     *
     * @param updatedTemplateParams is the merged input from the DataProvider plugin and all the default settings as one single map
     * @return templated QR data as a JSONArray
     */
    @Override
    public JSONArray formatQRData(Map<String, Object> updatedTemplateParams) {
        String templateName = updatedTemplateParams.get(TEMPLATE_NAME).toString();
        List<Map<String, Object>> qrSettings = getQRSettings(templateName);
        if(qrSettings == null || qrSettings.isEmpty()) {
            return null;
        }
        String qrTemplateString = "";
        try {
            qrTemplateString = objectMapper.writeValueAsString(qrSettings);
        } catch (JsonProcessingException e) {
            log.error(e.getMessage(), e);
            throw new CertifyException(ErrorConstants.JSON_PROCESSING_ERROR, "Error processing JSON data for QR code generation.");
        }
        StringWriter writer = new StringWriter();
        updatedTemplateParams.put("_esc", new EscapeTool());
        VelocityContext context = new VelocityContext(updatedTemplateParams);
        engine.evaluate(context, writer, /*logTag */ templateName, qrTemplateString); // use qrTemplateString
        return new JSONArray(writer.toString());
    }
}