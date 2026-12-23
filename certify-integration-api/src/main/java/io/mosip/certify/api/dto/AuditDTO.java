package io.mosip.certify.api.dto;

import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
public class AuditDTO {

    String transactionId;
    String clientId;
    String idType;

    // Set for Action.IACA_KEY_REVOCATION only: the revoked key and the reason the caller gave
    String applicationId;
    String referenceId;
    String reasonCode;
}
