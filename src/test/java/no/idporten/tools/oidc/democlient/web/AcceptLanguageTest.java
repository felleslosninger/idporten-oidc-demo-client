package no.idporten.tools.oidc.democlient.web;

import com.nimbusds.oauth2.sdk.jarm.JARMValidator;
import no.idporten.tools.oidc.democlient.config.OIDCIntegrationTestConfiguration;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

// Runs against the real Tomcat connector; MockMvc does not apply server.tomcat.max-locale-count.
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles({"test", "unitporten"})
@Import(OIDCIntegrationTestConfiguration.class)
class AcceptLanguageTest {

    @MockitoBean
    private JARMValidator jarmValidator;

    @LocalServerPort
    private int port;

    @Nested
    @DisplayName("When the browser sends many locales in Accept-Language")
    class ManyLocales {

        @Test
        @DisplayName("then the start page renders")
        void startPageRenders() throws Exception {
            String acceptLanguage = IntStream.range(0, 30)
                    .mapToObj(i -> "x-l%02d;q=0.%d".formatted(i, 9 - i % 9))
                    .collect(Collectors.joining(","));
            HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/"))
                    .header("Accept-Language", acceptLanguage)
                    .GET()
                    .build();

            HttpResponse<String> response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());

            assertThat(response.statusCode()).isEqualTo(200);
        }
    }
}
