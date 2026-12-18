package io.mosip.certify.core.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.Serializable;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class PublicCertificateDTO  implements Serializable {
    private static final long serialVersionUID = 1L;

    private String mediaType;
    private byte[] body;
}