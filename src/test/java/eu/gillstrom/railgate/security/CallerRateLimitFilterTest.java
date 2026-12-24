package eu.gillstrom.railgate.security;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.security.MessageDigest;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** A caller's requests beyond the limit are answered 429 before anything else runs (1.9.0). */
class CallerRateLimitFilterTest {

    private static final long SECOND = 1_000_000_000L;

    private final AtomicLong now = new AtomicLong(1_000 * SECOND);
    private final FilterChain chain = mock(FilterChain.class);
    private final ListAppender<ILoggingEvent> log = new ListAppender<>();

    @BeforeEach
    void attach() {
        log.start();
        ((Logger) LoggerFactory.getLogger(CallerRateLimitFilter.class)).addAppender(log);
    }

    @AfterEach
    void detach() {
        ((Logger) LoggerFactory.getLogger(CallerRateLimitFilter.class)).detachAppender(log);
    }

    private CallerRateLimitFilter filter(long capacity) {
        return new CallerRateLimitFilter(capacity, 60, 100, now::get);
    }

    private static MockHttpServletRequest from(String address) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/v1/anything");
        request.setRemoteAddr(address);
        return request;
    }

    private MockHttpServletResponse call(CallerRateLimitFilter filter, MockHttpServletRequest request)
            throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, chain);
        return response;
    }

    private List<String> warnings() {
        return log.list.stream().filter(event -> event.getLevel() == Level.WARN)
                .map(ILoggingEvent::getFormattedMessage).toList();
    }

    @Test
    void requestsWithinTheLimitGoOnAndTheNextIsAnswered429() throws Exception {
        CallerRateLimitFilter filter = filter(2);

        assertThat(call(filter, from("192.0.2.1")).getStatus()).isEqualTo(200);
        assertThat(call(filter, from("192.0.2.1")).getStatus()).isEqualTo(200);
        MockHttpServletResponse refused = call(filter, from("192.0.2.1"));

        verify(chain, times(2)).doFilter(any(), any());
        assertThat(refused.getStatus()).isEqualTo(429);
        assertThat(refused.getHeader("Retry-After")).isEqualTo("30");
        assertThat(refused.getContentType()).isEqualTo("application/json;charset=UTF-8");
        assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"rate_limit_exceeded\",\"message\":"
                + "\"Too many requests from this caller. Retry after the number of seconds in the Retry-After "
                + "header.\"}");
        assertThat(call(filter, from("192.0.2.2")).getStatus()).as("another address has its own budget")
                .isEqualTo(200);
    }

    @Test
    void theWaitIsGivenInWholeSecondsRoundedUp() throws Exception {
        CallerRateLimitFilter filter = filter(1);
        call(filter, from("192.0.2.1"));

        now.addAndGet(59 * SECOND + 1);
        assertThat(call(filter, from("192.0.2.1")).getHeader("Retry-After")).isEqualTo("1");
        now.addAndGet(-SECOND);
        assertThat(call(filter, from("192.0.2.1")).getHeader("Retry-After")).isEqualTo("2");

        assertThat(CallerRateLimitFilter.wholeSeconds(1)).isEqualTo(1);
        assertThat(CallerRateLimitFilter.wholeSeconds(SECOND)).isEqualTo(1);
        assertThat(CallerRateLimitFilter.wholeSeconds(SECOND + 1)).isEqualTo(2);
    }

    @Test
    void refusalsAreLoggedOncePerPeriodWithTheirNumber() throws Exception {
        CallerRateLimitFilter filter = filter(1);
        call(filter, from("192.0.2.1"));
        assertThat(warnings()).isEmpty();

        call(filter, from("192.0.2.1"));
        call(filter, from("192.0.2.1"));
        now.addAndGet(60 * SECOND - 1);
        call(filter, from("192.0.2.1"));
        assertThat(warnings()).as("the first refusal is logged, the rest of the period is not").containsExactly(
                "Rate limit: 1 request(s) refused since the last such line; the latest from addr:192.0.2.1");

        now.addAndGet(1);
        call(filter, from("192.0.2.1"));
        call(filter, from("192.0.2.1"));
        call(filter, from("192.0.2.1"));
        assertThat(warnings()).hasSize(2).last().isEqualTo(
                "Rate limit: 3 request(s) refused since the last such line; the latest from addr:192.0.2.1");
    }

    @Test
    void aCallerWithAClientCertificateIsCountedByItWhateverAddressItComesFrom() throws Exception {
        X509Certificate certificate = mock(X509Certificate.class);
        when(certificate.getEncoded()).thenReturn(new byte[] {1, 2, 3});
        String key = "cert:" + HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(new byte[] {1, 2, 3}));
        CallerRateLimitFilter filter = filter(1);
        MockHttpServletRequest first = from("192.0.2.1");
        first.setAttribute("jakarta.servlet.request.X509Certificate", new X509Certificate[] {certificate});
        MockHttpServletRequest second = from("192.0.2.99");
        second.setAttribute("jakarta.servlet.request.X509Certificate", new X509Certificate[] {certificate});

        assertThat(CallerRateLimitFilter.callerKey(first)).isEqualTo(key);
        assertThat(call(filter, first).getStatus()).isEqualTo(200);
        assertThat(call(filter, second).getStatus()).as("the same certificate from another address").isEqualTo(429);
        assertThat(call(filter, from("192.0.2.1")).getStatus())
                .as("the address without the certificate is another caller").isEqualTo(200);
    }

    @Test
    void withoutAUsableCertificateTheCallerIsItsAddress() throws Exception {
        MockHttpServletRequest none = from("192.0.2.7");
        MockHttpServletRequest empty = from("192.0.2.7");
        empty.setAttribute("jakarta.servlet.request.X509Certificate", new X509Certificate[0]);
        MockHttpServletRequest odd = from("192.0.2.7");
        odd.setAttribute("jakarta.servlet.request.X509Certificate", "not certificates");
        X509Certificate broken = mock(X509Certificate.class);
        when(broken.getEncoded()).thenThrow(new CertificateEncodingException("cannot encode"));
        MockHttpServletRequest unencodable = from("192.0.2.7");
        unencodable.setAttribute("jakarta.servlet.request.X509Certificate", new X509Certificate[] {broken});
        MockHttpServletRequest header = from("192.0.2.7");
        header.addHeader("X-Forwarded-For", "203.0.113.5");

        assertThat(CallerRateLimitFilter.callerKey(none)).isEqualTo("addr:192.0.2.7");
        assertThat(CallerRateLimitFilter.callerKey(empty)).isEqualTo("addr:192.0.2.7");
        assertThat(CallerRateLimitFilter.callerKey(odd)).isEqualTo("addr:192.0.2.7");
        assertThat(CallerRateLimitFilter.callerKey(unencodable)).isEqualTo("addr:192.0.2.7");
        assertThat(CallerRateLimitFilter.callerKey(header)).as("no header says who the caller is")
                .isEqualTo("addr:192.0.2.7");
    }

    @Test
    void aSettingBelowOneStopsTheStartAndNamesTheSetting() {
        assertThatThrownBy(() -> filter(0)).isInstanceOf(IllegalStateException.class)
                .hasMessage("railgate.limits.rate: capacity, period and tracked callers must each be at least 1 "
                        + "(capacity=0, periodSeconds=60, maxTracked=100)");
    }

    @Test
    void theDefaultIs6000PerMinuteAndTheFilterRunsFirst() throws Exception {
        var settings = CallerRateLimitFilter.class.getConstructor(long.class, long.class, int.class).getParameters();
        assertThat(settings[0].getAnnotation(org.springframework.beans.factory.annotation.Value.class).value())
                .isEqualTo("${railgate.limits.rate.capacity:6000}");
        assertThat(settings[1].getAnnotation(org.springframework.beans.factory.annotation.Value.class).value())
                .isEqualTo("${railgate.limits.rate.period-seconds:60}");
        assertThat(settings[2].getAnnotation(org.springframework.beans.factory.annotation.Value.class).value())
                .isEqualTo("${railgate.limits.rate.max-tracked-callers:10000}");

        // With the clock of the machine: one request an hour, so the second is refused whatever time passes here.
        CallerRateLimitFilter filter = new CallerRateLimitFilter(1, 3600, 10000);
        assertThat(call(filter, from("192.0.2.1")).getStatus()).isEqualTo(200);
        assertThat(call(filter, from("192.0.2.1")).getStatus()).isEqualTo(429);

        assertThat(CallerRateLimitFilter.class.getAnnotation(Order.class).value())
                .isEqualTo(Ordered.HIGHEST_PRECEDENCE + 10);
        assertThat(log.list.stream().filter(event -> event.getLevel() == Level.INFO)
                .map(ILoggingEvent::getFormattedMessage))
                .contains("Requests are limited to 1 per caller in 3600 s (railgate.limits.rate)");
    }
}
