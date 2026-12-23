package io.mosip.certify.credential;

import java.time.ZonedDateTime;
import java.util.*;

import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.constants.VCFormats;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.utils.KeymanagerError;
import io.mosip.certify.utils.MDocProcessor;
import io.mosip.certify.utils.IacaDocTypes;
import io.mosip.kernel.core.exception.BaseUncheckedException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.fasterxml.jackson.databind.ObjectMapper;

import io.mosip.certify.api.dto.VCResult;
import io.mosip.certify.vcformatters.VCFormatter;
import io.mosip.kernel.signature.service.SignatureService;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import io.mosip.kernel.signature.service.CoseSignatureService;
import lombok.extern.slf4j.Slf4j;

/**
 * MDocCredential implementation for ISO 18013-5 compliant mobile documents
 * Handles mDoc structure creation, namespace processing, and COSE signing
 */
@Slf4j
@Component
public class MDocCredential extends Credential {

    private final ObjectMapper objectMapper;

    private final MDocProcessor mDocProcessor;

    @Value("${mosip.certify.mdoc.iaca.enabled:false}")
    private boolean mdocIacaEnabled;

    public MDocCredential(VCFormatter vcFormatter, SignatureService signatureService,
                          CoseSignatureService coseSignatureService, KeymanagerService keymanagerService,
                          ObjectMapper objectMapper, MDocProcessor mDocProcessor) {
        super(vcFormatter, signatureService, coseSignatureService, keymanagerService);
        this.objectMapper = objectMapper;
        this.mDocProcessor = mDocProcessor;
    }

    @Override
    public boolean canHandle(String format) {
        return VCFormats.MSO_MDOC.equals(format);
    }

    @Override
    public String createCredential(Map<String, Object> updatedTemplateParams, String templateName) {
        requireIaca(templateName);
        try {
            String templatedJSON = super.createCredential(updatedTemplateParams, templateName);
            // addProof signs with this key, so the MSO's signed timestamp must not precede its certificate.
            ZonedDateTime certificateNotBefore = mDocProcessor.signingCertificateNotBefore(
                    vcFormatter.getAppID(templateName), vcFormatter.getRefID(templateName));
            Map<String, Object> finalMDoc = mDocProcessor.processTemplatedJson(
                    templatedJSON, updatedTemplateParams, certificateNotBefore);
            requireConfiguredDocType(finalMDoc, vcFormatter.getDocType(templateName));
            return objectMapper.writeValueAsString(finalMDoc);

        } catch (CertifyException e) {
            // Keep the specific error code, e.g. mdoc_template_processing_failed for a rejected template.
            throw e;
        } catch (BaseUncheckedException e) {
            if (KeymanagerError.of(e).isNoCurrentKey()) {
                // The key names stay in the log: the response goes to a wallet
                log.error("The signing key {} / {} of the mdoc configuration {} has no current key ({}). For the "
                                + "Document Signer key, check that mosip.certify.mdoc.iaca.enabled is true and that the key "
                                + "was not revoked without a replacement.",
                        vcFormatter.getAppID(templateName), vcFormatter.getRefID(templateName), templateName,
                        e.getErrorCode(), e);
                throw new CertifyException(ErrorConstants.MDOC_CREATION_FAILED, "Failed to create mDoc credential: "
                        + "the issuer's signing key for this credential is not available", e);
            }
            log.error("Error creating mDoc credential: {}", e.getMessage(), e);
            throw new CertifyException(ErrorConstants.MDOC_CREATION_FAILED, "Failed to create mDoc credential", e);
        } catch (Exception e) {
            log.error("Error creating mDoc credential: {}", e.getMessage(), e);
            throw new CertifyException(ErrorConstants.MDOC_CREATION_FAILED, "Failed to create mDoc credential", e);
        }
    }

    /**
     * The IACA root issues the Document Signer certificate and publishes the CRL, so an mdoc signed with the
     * Document Signer key needs mosip.certify.mdoc.iaca.enabled=true, and an mDL or Photo ID (see IacaDocTypes) needs
     * both that key and the flag. Add and Update reject any other configuration, but one stored before that check
     * (seeded by certify_init.sql, moved to the Document Signer key by the upgrade script, or left on another key by
     * it) can still be requested. With the flag off but an earlier root in the database, keymanager would sign it
     * with a Document Signer key that no published root covers. Other mdocs may be signed with any key. The key and
     * the flag stay in the log: the response goes to a wallet.
     */
    private void requireIaca(String templateName) {
        String appId = vcFormatter.getAppID(templateName);
        boolean documentSignerKey = Constants.CERTIFY_ISO_MDL.equals(appId);
        boolean needsIaca = documentSignerKey || IacaDocTypes.requiresIaca(vcFormatter.getDocType(templateName));
        if (!needsIaca || (mdocIacaEnabled && documentSignerKey)) {
            return;
        }
        log.error("The mdoc configuration {} (key {}) cannot be issued: an mDL and a Photo ID must be signed with the "
                + "Document Signer key, {}, and that key needs the IACA root, mosip.certify.mdoc.iaca.enabled=true "
                + "(now {}).", templateName, appId, Constants.CERTIFY_ISO_MDL, mdocIacaEnabled);
        throw new CertifyException(ErrorConstants.MDOC_CREATION_FAILED, "Failed to create mDoc credential: "
                + "the issuer is not set up to sign this credential with its IACA Document Signer key");
    }

    /**
     * The rendered docType must be the configuration's doctype: a template reference such as ${docType}, or a
     * data provider value that replaces ${_doctype}, could otherwise sign the mdoc with a docType the issuer
     * metadata does not advertise and skip the mDL and Photo ID checks. The message names only the configured
     * doctype, not the rendered value, which may be the holder's data.
     */
    private static void requireConfiguredDocType(Map<String, Object> finalMDoc, String configuredDocType) {
        if (!Objects.equals(configuredDocType, finalMDoc.get("_docType"))) {
            throw new CertifyException(ErrorConstants.MDOC_TEMPLATE_PROCESSING_FAILED,
                    "The rendered docType must be the configured doctype, " + configuredDocType + ".");
        }
    }

    @Override
    public VCResult<?> addProof(String vcToSign, String headers, String signAlgorithm, String appID, String refID, String didUrl, String signatureCryptoSuite) {
        try {
            VCResult<String> vcResult = new VCResult<>();

            // Parse the input mDoc JSON
            Map<String, Object> mDocJson = objectMapper.readValue(vcToSign, Map.class);
            Map<String, Object> saltedNamespaces = MDocProcessor.addRandomSalts(mDocJson);
            Map<String, Map<Integer, byte[]>> namespaceDigests = new HashMap<>();
            // Read once, so that the MSO declares the algorithm its value digests are calculated with
            String digestAlgorithm = mDocProcessor.getDigestAlgorithm();
            Map<String, Object> taggedNamespaces = MDocProcessor.calculateDigests(
                    (String) mDocJson.get("_docType"), saltedNamespaces, namespaceDigests, digestAlgorithm);

            // Create Mobile Security Object (MSO)
            Map<String, Object> mso = mDocProcessor.createMobileSecurityObject(mDocJson, namespaceDigests, digestAlgorithm);
            byte[] signedMSO = mDocProcessor.signMSO(mso, appID, refID, signAlgorithm);
            MDocProcessor.requireSignedWithinCertificate(mso, signedMSO);
            Map<String, Object> issuerSigned = MDocProcessor.createIssuerSignedStructure(taggedNamespaces, signedMSO);

            // Encode to CBOR, then to Base64
            byte[] cborIssuerSigned = MDocProcessor.encodeToCBOR(issuerSigned);
            String base64UrlCredential = Base64.getUrlEncoder().withoutPadding().encodeToString(cborIssuerSigned);

            vcResult.setCredential(base64UrlCredential);
            vcResult.setFormat(VCFormats.MSO_MDOC);
            return vcResult;

        } catch (Exception e) {
            log.error("Error adding proof to mDoc: {}", e.getMessage(), e);
            throw new CertifyException("MDOC_PROOF_FAILED", "Failed to add proof to mDoc", e);
        }
    }
}