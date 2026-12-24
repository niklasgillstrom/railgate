package eu.gillstrom.railgate;

import jakarta.servlet.Filter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * The limit on requests per caller as the running application applies it
 * (1.9.0): before the login is checked, so that wrong passwords are counted
 * too, and per address.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.MOCK)
@TestPropertySource(locations = "classpath:tls-test.properties", properties = {
    "railgate.gatekeeper.base-url=https://gatekeeper.test:8443",
    "railgate.limits.rate.capacity=3",
    "railgate.limits.rate.period-seconds=3600"})
class RateLimitServedTest {

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private List<Filter> filters;

    private static MockHttpServletRequestBuilder wrongPasswordFrom(String address) {
        return get("/api/v1/audit/health")
                .header("Authorization", "Basic " + Base64.getEncoder().encodeToString("x:wrong".getBytes()))
                .with(request -> {
                    request.setRemoteAddr(address);
                    return request;
                });
    }

    @Test
    void theFourthRequestFromAnAddressIsRefusedBeforeItsLoginIsLookedAt() throws Exception {
        MockMvc mvc = MockMvcBuilders.webAppContextSetup(context)
                .addFilters(filters.toArray(new Filter[0])).build();

        for (int i = 0; i < 3; i++) {
            assertThat(mvc.perform(wrongPasswordFrom("198.51.100.1")).andReturn().getResponse().getStatus())
                    .as("request %d reaches the login check", i + 1).isEqualTo(401);
        }
        MvcResult fourth = mvc.perform(wrongPasswordFrom("198.51.100.1")).andReturn();

        assertThat(fourth.getResponse().getStatus()).isEqualTo(429);
        assertThat(Long.parseLong(fourth.getResponse().getHeader("Retry-After"))).isBetween(1L, 1200L);
        assertThat(fourth.getResponse().getContentAsString()).contains("rate_limit_exceeded");
        assertThat(mvc.perform(wrongPasswordFrom("198.51.100.2")).andReturn().getResponse().getStatus())
                .as("another address is not affected").isEqualTo(401);
    }
}
