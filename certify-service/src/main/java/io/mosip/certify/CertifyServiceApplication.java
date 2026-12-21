package io.mosip.certify;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.cache.annotation.EnableCaching;
import org.springframework.context.annotation.Import;
import org.springframework.scheduling.annotation.EnableAsync;

@EnableAsync
@EnableCaching
@Import(io.inji.verify.config.AppConfig.class)
// Keymanager packages are listed one by one so that its REST controllers (signature, cryptomanager) are not registered
@SpringBootApplication(scanBasePackages = "io.mosip.certify," +
        "io.mosip.kernel.crypto," +
        "io.mosip.kernel.keymanager.hsm," +
        "io.mosip.kernel.cryptomanager.service," +
        "io.mosip.kernel.keymanagerservice.validator," +
        "io.mosip.kernel.keymanager," +
        "io.mosip.kernel.cryptomanager.util," +
        "io.mosip.kernel.keymanagerservice.helper," +
        "io.mosip.kernel.keymanagerservice.repository," +
        "io.mosip.kernel.keymanagerservice.service," +
        "io.mosip.kernel.keymanagerservice.util," +
        "io.mosip.kernel.keygenerator.bouncycastle," +
        "io.mosip.kernel.signature.service," +
        "io.mosip.kernel.signature.util," +
        "io.mosip.kernel.signature.builder," +
        "io.mosip.kernel.pdfgenerator.*," +
        "io.mosip.kernel.partnercertservice.service," +
        "io.mosip.kernel.keymanagerservice.repository," +
        "io.mosip.kernel.keymanagerservice.entity," +
        "io.mosip.kernel.partnercertservice.helper," +
        "io.inji.verify.services," +
        "io.inji.verify.key.impl," +
        "io.inji.verify.repository," +
        "io.inji.verify.validator," +
        "${mosip.certify.integration.scan-base-package}")
public class CertifyServiceApplication {
    public static void main(String[] args) {
        SpringApplication.run(CertifyServiceApplication.class, args);
    }
}