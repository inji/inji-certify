package io.mosip.certify.core.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;

import java.lang.annotation.Documented;
import java.lang.annotation.Retention;
import java.lang.annotation.Target;

import static java.lang.annotation.ElementType.TYPE;
import static java.lang.annotation.RetentionPolicy.RUNTIME;

@Target({ TYPE })
@Retention(RUNTIME)
@Constraint(validatedBy = PhotoIdValidator.class)
@Documented
public @interface ValidPhotoId {
    String message() default "Invalid Photo ID element";

    Class<?>[] groups() default {};

    Class<? extends Payload>[] payload() default {};
}
