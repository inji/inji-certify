package io.mosip.certify.utils;

import io.mosip.kernel.keymanagerservice.constant.KeymanagerErrorConstant;
import io.mosip.kernel.keymanagerservice.exception.KeymanagerServiceException;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class KeymanagerErrorTest {

    @Test
    public void should_readEachHandledKeymanagerCode_when_codeIsHandled() {
        assertEquals(KeymanagerError.NO_KEY_GENERATED, KeymanagerError.of("KER-KMS-012"));
        assertEquals(KeymanagerError.NO_SINGLE_CURRENT_KEY, KeymanagerError.of("KER-KMS-003"));
        assertEquals(KeymanagerError.NO_KEY_POLICY, KeymanagerError.of("KER-KMS-002"));
        assertEquals(KeymanagerError.UNSUPPORTED_KEY, KeymanagerError.of("KER-KMS-010"));
        assertEquals(KeymanagerError.INVALID_REQUEST, KeymanagerError.of("KER-KMS-005"));
    }

    @Test
    public void should_readOther_when_codeIsNotHandledOrMissing() {
        assertEquals(KeymanagerError.OTHER, KeymanagerError.of("KER-KMS-999"));
        assertEquals(KeymanagerError.OTHER, KeymanagerError.of((String) null));
        assertEquals(KeymanagerError.OTHER, KeymanagerError.of((KeymanagerServiceException) null));
    }

    @Test
    public void should_readTheExceptionsErrorCode_when_exceptionIsProvided() {
        KeymanagerServiceException e = new KeymanagerServiceException(
                KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorCode(),
                KeymanagerErrorConstant.NO_UNIQUE_ALIAS.getErrorMessage());

        assertEquals(KeymanagerError.NO_SINGLE_CURRENT_KEY, KeymanagerError.of(e));
    }

    @Test
    public void should_reportNoCurrentKey_when_errorIsNoKeyGeneratedOrNoSingleCurrentKey() {
        for (KeymanagerError error : KeymanagerError.values()) {
            boolean expected = error == KeymanagerError.NO_KEY_GENERATED
                    || error == KeymanagerError.NO_SINGLE_CURRENT_KEY;
            assertEquals(error.name(), expected, error.isNoCurrentKey());
        }
        assertTrue(KeymanagerError.of("KER-KMS-012").isNoCurrentKey());
        assertFalse(KeymanagerError.of("KER-KMS-005").isNoCurrentKey());
    }
}
