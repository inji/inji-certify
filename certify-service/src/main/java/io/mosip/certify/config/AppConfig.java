package io.mosip.certify.config;

import io.mosip.pixelpass.PixelPass;
import org.apache.hc.client5.http.impl.classic.HttpClientBuilder;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.http.client.HttpComponentsClientHttpRequestFactory;
import org.springframework.util.ObjectUtils;
import org.springframework.web.client.RestTemplate;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.fasterxml.jackson.module.afterburner.AfterburnerModule;

import io.mosip.certify.core.constants.Constants;
import io.mosip.kernel.core.exception.BaseUncheckedException;
import io.mosip.kernel.keymanagerservice.constant.KeymanagerErrorConstant;
import io.mosip.kernel.keymanagerservice.dto.AllCertificatesDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.CertificateDataResponseDto;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateResponseDto;
import io.mosip.kernel.keymanagerservice.dto.SymmetricKeyGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import lombok.extern.slf4j.Slf4j;

import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

@Configuration
@EnableJpaRepositories(basePackages = {
        "io.mosip.kernel.keymanagerservice.repository",
        "io.mosip.certify.repository",
        "io.inji.verify.repository"
})
@EntityScan(basePackages = {
        "io.mosip.kernel.keymanagerservice.entity",
        "io.mosip.certify.entity",
        "io.inji.verify.models"
})
@Slf4j
public class AppConfig implements ApplicationRunner {

    @Value("${mosip.certify.default.httpclient.connections.max.per.host:20}")
    private int defaultMaxConnectionPerRoute;

    @Value("${mosip.certify.default.httpclient.connections.max:100}")
    private int defaultTotalMaxConnection;

    private final KeymanagerService keymanagerService;

    @Value("${mosip.certify.cache.security.secretkey.reference-id}")
    private String cacheSecretKeyRefId;

    @Value("${mosip.certify.plugin-mode}")
    private String pluginMode;

    @Value("${mosip.certify.mdoc.iaca.enabled:false}")
    private boolean mdocIacaEnabled;

    public AppConfig(KeymanagerService keymanagerService) {
        this.keymanagerService = keymanagerService;
    }

    @Bean
    public ObjectMapper objectMapper() {
        return JsonMapper.builder()
                .addModule(new AfterburnerModule())
                .addModule(new JavaTimeModule())
                .build();
    }

    @Bean
    public RestTemplate restTemplate() {
        HttpClientBuilder httpClientBuilder = HttpClients.custom()
                .setConnectionManager(PoolingHttpClientConnectionManagerBuilder.create()
                        .setMaxConnPerRoute(defaultMaxConnectionPerRoute)
                        .setMaxConnTotal(defaultTotalMaxConnection)
                        .build())
                .disableCookieManagement();
        HttpComponentsClientHttpRequestFactory requestFactory = new HttpComponentsClientHttpRequestFactory();
        requestFactory.setHttpClient(httpClientBuilder.build());
        
        return new RestTemplate(requestFactory);
    }

    @Bean("certifyPixelPass")
    public PixelPass pixelPass() {
        return new PixelPass();
    }

    @Override
    public void run(ApplicationArguments args) throws Exception {
            initKeys();
    }

    private void initKeys(){
        log.info("===================== CERTIFY_SERVICE ROOT KEY CHECK ========================");
        String objectType = "CSR";
        KeyPairGenerateRequestDto rootKeyRequest = new KeyPairGenerateRequestDto();
        rootKeyRequest.setApplicationId(Constants.ROOT_KEY);
        // Set the reference id to empty string, as keymanager is expecting the same for initialization
        rootKeyRequest.setReferenceId(org.apache.commons.lang3.StringUtils.EMPTY);
        keymanagerService.generateMasterKey(objectType, rootKeyRequest);
        log.info("===================== CERTIFY_SERVICE MASTER KEY CHECK ========================");
        KeyPairGenerateRequestDto masterKeyRequest = new KeyPairGenerateRequestDto();
        masterKeyRequest.setApplicationId(Constants.CERTIFY_SERVICE_APP_ID);
        // Set the reference id to empty string, as keymanager is expecting the same for initialization
        masterKeyRequest.setReferenceId(org.apache.commons.lang3.StringUtils.EMPTY);
        keymanagerService.generateMasterKey(objectType, masterKeyRequest);
        // TODO: Generate an EC & ED key via K8s Job(INJICERT-469)
        if(!ObjectUtils.isEmpty(cacheSecretKeyRefId)) {
            SymmetricKeyGenerateRequestDto symmetricKeyGenerateRequestDto = new SymmetricKeyGenerateRequestDto();
            symmetricKeyGenerateRequestDto.setApplicationId(Constants.CERTIFY_SERVICE_APP_ID);
            symmetricKeyGenerateRequestDto.setReferenceId(cacheSecretKeyRefId);
            symmetricKeyGenerateRequestDto.setForce(false);
            keymanagerService.generateSymmetricKey(symmetricKeyGenerateRequestDto);
            log.info("============= CERTIFY_SERVICE CACHE SYMMETRIC KEY CHECK COMPLETED =============");
        }

        log.info("===================== CERTIFY_PARTNER MASTER KEY CHECK ========================");
        KeyPairGenerateRequestDto partnerMasterKeyRequest = new KeyPairGenerateRequestDto();
        partnerMasterKeyRequest.setApplicationId(Constants.CERTIFY_PARTNER_APP_ID);
        // Set the reference id to empty string, as keymanager is expecting the same for initialization
        partnerMasterKeyRequest.setReferenceId(org.apache.commons.lang3.StringUtils.EMPTY);
        keymanagerService.generateMasterKey(objectType, partnerMasterKeyRequest);
        if(pluginMode.equals("DataProvider")) {
            // Generate RSA Key Certificate
            log.info("===================== CERTIFY_VC_SIGN_RSA KEY CHECK ========================");
            KeyPairGenerateRequestDto rsaKeyRequest = new KeyPairGenerateRequestDto();
            rsaKeyRequest.setApplicationId(Constants.CERTIFY_VC_SIGN_RSA);
            rsaKeyRequest.setReferenceId(Constants.EMPTY_REF_ID);
            rsaKeyRequest.setForce(false);
            keymanagerService.generateMasterKey("certificate", rsaKeyRequest);
            // Generate an Ed25519Key:
            // 1. Generate a master key first to enable Keymanager to store the key.
            log.info("===================== CERTIFY_VC_SIGN_ED25519 KEY CHECK ========================");
            KeyPairGenerateRequestDto storeKey = new KeyPairGenerateRequestDto();
            storeKey.setApplicationId(Constants.CERTIFY_VC_SIGN_ED25519);
            storeKey.setReferenceId(Constants.EMPTY_REF_ID);
            keymanagerService.generateMasterKey("certificate", storeKey);
            // 2. Generate an Ed25519 key later
            KeyPairGenerateRequestDto ed25519Req = new KeyPairGenerateRequestDto();
            ed25519Req.setApplicationId(Constants.CERTIFY_VC_SIGN_ED25519);
            ed25519Req.setReferenceId(Constants.ED25519_REF_ID);
            keymanagerService.generateECSignKey("certificate", ed25519Req);

            // Generate an EC K1 Key
            KeyPairGenerateRequestDto ecK1Req = new KeyPairGenerateRequestDto();
            ecK1Req.setApplicationId(Constants.CERTIFY_VC_SIGN_EC_K1);
            ecK1Req.setReferenceId(Constants.EC_SECP256K1_SIGN);
            keymanagerService.generateECSignKey("certificate", ecK1Req);

            // Generate an EC R1 Key
            KeyPairGenerateRequestDto ecR1Req = new KeyPairGenerateRequestDto();
            ecR1Req.setApplicationId(Constants.CERTIFY_VC_SIGN_EC_R1);
            ecR1Req.setReferenceId(Constants.EC_SECP256R1_SIGN);
            keymanagerService.generateECSignKey("certificate", ecR1Req);

            if (mdocIacaEnabled) {
                initIacaKeys();
            }
        }
        log.info("===================== CERTIFY KEY SETUP COMPLETED ========================");
        log.info("===================== INJI Certify -- Started ============================");
    }

    /**
     * Generates the ISO/IEC 18013-5 IACA root key and the mDL Document Signer (DS) key, unless a current one exists.
     * Keymanager rejects the request when the mosip.kernel.keymanager.iaca.* properties are incomplete, which stops
     * Certify at startup; hence the mosip.certify.mdoc.iaca.enabled flag.
     */
    private void initIacaKeys() {
        // The IACA root issues the DS certificate, so it must exist first
        log.info("===================== IACA_ROOT KEY CHECK ========================");
        Set<String> rootsBefore = iacaRootCertificates();
        KeyPairGenerateRequestDto iacaRootReq = new KeyPairGenerateRequestDto();
        iacaRootReq.setApplicationId(Constants.IACA_ROOT);
        iacaRootReq.setReferenceId(Constants.EMPTY_REF_ID);
        // force=true would replace the key on every restart
        iacaRootReq.setForce(false);
        KeyPairGenerateResponseDto iacaRoot = generateIacaKey(iacaRootReq);
        warnIfNewIacaRoot(rootsBefore, iacaRoot);
        log.info("===================== IACA_ROOT KEY SETUP COMPLETED ========================");

        log.info("===================== CERTIFY_ISO_MDL KEY CHECK ========================");
        KeyPairGenerateRequestDto mdlDsReq = new KeyPairGenerateRequestDto();
        mdlDsReq.setApplicationId(Constants.CERTIFY_ISO_MDL);
        mdlDsReq.setReferenceId(Constants.EC_SECP256R1_SIGN);
        mdlDsReq.setForce(false);
        generateIacaKey(mdlDsReq);
        log.info("===================== CERTIFY_ISO_MDL KEY SETUP COMPLETED ========================");
    }

    /**
     * A failure stops Certify at startup, so it names what to correct and keeps keymanager's own error as the cause.
     */
    private KeyPairGenerateResponseDto generateIacaKey(KeyPairGenerateRequestDto request) {
        try {
            return keymanagerService.generateIACAKey("certificate", request);
        } catch (BaseUncheckedException e) {
            throw new IllegalStateException("The " + request.getApplicationId() + " key could not be generated ("
                    + e.getErrorCode() + ", " + e.getErrorText() + "). " + iacaKeyGenerationHint(e.getErrorCode()), e);
        }
    }

    private static String iacaKeyGenerationHint(String keymanagerErrorCode) {
        if (KeymanagerErrorConstant.APPLICATIONID_NOT_VALID.getErrorCode().equals(keymanagerErrorCode)) {
            return "The key_policy_def table has no row for this application id: apply the database upgrade script, "
                    + "which adds the IACA_ROOT and CERTIFY_ISO_MDL key policies.";
        }
        if (KeymanagerErrorConstant.INVALID_REQUEST.getErrorCode().equals(keymanagerErrorCode)) {
            return "Set the mosip.kernel.keymanager.iaca.* properties: the issuer contact, the CRL URL and the common "
                    + "names are required, and crl.validity-days must be between 1 and 90.";
        }
        if (KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode().equals(keymanagerErrorCode)) {
            return "The key_alias table holds more than one current key for this application id.";
        }
        if (KeymanagerErrorConstant.KEY_GENERATION_NOT_DONE.getErrorCode().equals(keymanagerErrorCode)) {
            return "There is no current IACA root to issue the Document Signer certificate.";
        }
        if (KeymanagerErrorConstant.REFERENCE_ID_NOT_SUPPORTED.getErrorCode().equals(keymanagerErrorCode)) {
            return "Keymanager does not accept this application id and reference id as an IACA root or Document Signer key.";
        }
        return "To start without the IACA keys, set mosip.certify.mdoc.iaca.enabled=false.";
    }

    /**
     * The IACA root certificates keymanager already holds, current or not. Null when they cannot be read:
     * the lookup only feeds a log message, so it must not stop the startup.
     */
    private Set<String> iacaRootCertificates() {
        try {
            AllCertificatesDataResponseDto roots = keymanagerService.getAllCertificates(Constants.IACA_ROOT, Optional.empty());
            if (roots == null || roots.getAllCertificates() == null) {
                return Set.of();
            }
            return Arrays.stream(roots.getAllCertificates())
                    .filter(Objects::nonNull)
                    .map(CertificateDataResponseDto::getCertificateData)
                    .filter(Objects::nonNull)
                    .map(AppConfig::withoutWhitespace)
                    .collect(Collectors.toSet());
        } catch (RuntimeException e) {
            log.warn("Could not read the existing IACA root certificates, so a newly generated IACA root will not be reported", e);
            return null;
        }
    }

    /**
     * Keymanager returns the current IACA root when there is one and generates a root otherwise, also when the
     * previous root has reached its pre-expiry period. Verifiers trust a root only once they are given it.
     */
    private void warnIfNewIacaRoot(Set<String> rootsBefore, KeyPairGenerateResponseDto iacaRoot) {
        if (rootsBefore == null || iacaRoot == null || iacaRoot.getCertificate() == null
                || rootsBefore.contains(withoutWhitespace(iacaRoot.getCertificate()))) {
            return;
        }
        log.warn("A new IACA root certificate was generated{}, valid until {} UTC. Give it to the verifiers as their trust anchor: "
                        + "an mDL signed with a Document Signer key that this root issued does not verify against an earlier root.",
                rootsBefore.isEmpty() ? "" : " in place of the previous one", iacaRoot.getExpiryAt());
    }

    private static String withoutWhitespace(String pem) {
        return pem.replaceAll("\\s", "");
    }
}
