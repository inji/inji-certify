package io.mosip.certify.core.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import jakarta.validation.constraints.NotEmpty;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class CredentialConfigResponse {

    @NotEmpty
    private String id;

    @NotEmpty
    private String status;

    @JsonInclude(JsonInclude.Include.NON_EMPTY)
    private List<Warning> warnings = new ArrayList<>();
}
