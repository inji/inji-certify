package io.mosip.certify;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.List;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Security filters are off so that the request reaches the dispatcher: with them on, CSRF or the
// missing access token rejects every path, mapped or not, before the dispatcher looks for a handler.
@SpringBootTest
@AutoConfigureMockMvc(addFilters = false)
class RequestMappingScanTest {

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping handlerMapping;

    @Autowired
    private MockMvc mockMvc;

    @Test
    void should_notRegisterKeymanagerControllers_when_contextStarts() {
        List<String> keymanagerControllers = handlerMapping.getHandlerMethods().values().stream()
                .map(handler -> handler.getBeanType().getName())
                .filter(name -> name.startsWith("io.mosip.kernel."))
                .distinct()
                .sorted()
                .toList();

        Assertions.assertEquals(List.of(), keymanagerControllers);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/jwtSign", "/coseSign1", "/encrypt"})
    void should_return404_when_keymanagerEndpointIsCalled(String path) throws Exception {
        mockMvc.perform(post(path).contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isNotFound());
    }
}
