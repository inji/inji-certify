package io.mosip.certify.services;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.mosip.certify.core.spi.CredentialConfigurationService;
import io.mosip.certify.repository.CredentialConfigRepository;
import io.mosip.certify.utils.AccessTokenJwtUtil;
import jakarta.validation.Validator;
import org.junit.jupiter.api.Test;
import org.springframework.boot.LazyInitializationBeanFactoryPostProcessor;
import org.springframework.boot.convert.ApplicationConversionService;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class PreAuthorizedCodeServiceLazyInitTest {

    // What spring.main.lazy-initialization=true installs. Nothing asks for the service here,
    // so it is only created, and checkCacheTtls only runs, if it is kept out of lazy initialization.
    private final ApplicationContextRunner lazyContextRunner = new ApplicationContextRunner()
            .withInitializer(context -> context.addBeanFactoryPostProcessor(new LazyInitializationBeanFactoryPostProcessor()))
            // Splits mosip.certify.cache.names on commas, as in the running application.
            .withInitializer(context -> context.getBeanFactory().setConversionService(ApplicationConversionService.getSharedInstance()))
            .withBean(VCICacheService.class, () -> mock(VCICacheService.class))
            .withBean(AccessTokenJwtUtil.class, () -> mock(AccessTokenJwtUtil.class))
            .withBean(ObjectMapper.class, ObjectMapper::new)
            .withBean(CredentialConfigurationService.class, () -> mock(CredentialConfigurationService.class))
            .withBean(CredentialConfigRepository.class, () -> mock(CredentialConfigRepository.class))
            .withBean(Validator.class, () -> mock(Validator.class))
            .withUserConfiguration(PreAuthorizedCodeService.class)
            .withPropertyValues(
                    "mosip.certify.pre-auth.max-expiry-seconds=3600",
                    "mosip.certify.cache.names=preAuthCodeCache,credentialOfferCache");

    @Test
    void should_refuseToStart_when_lazyInitializationIsEnabledAndCodeCacheTtlShorterThanMaxExpiry() {
        lazyContextRunner
                .withPropertyValues("mosip.certify.cache.expire-in-seconds={'preAuthCodeCache': 600, 'credentialOfferCache': 3600}")
                .run(context -> assertThat(context).hasFailed()
                        .getFailure()
                        .rootCause()
                        .isInstanceOf(IllegalStateException.class)
                        .hasMessageContaining("'preAuthCodeCache' TTL"));
    }

    @Test
    void should_start_when_lazyInitializationIsEnabledAndTtlsMatchMaxExpiry() {
        lazyContextRunner
                .withPropertyValues("mosip.certify.cache.expire-in-seconds={'preAuthCodeCache': 3600, 'credentialOfferCache': 3600}")
                .run(context -> assertThat(context).hasNotFailed());
    }
}
