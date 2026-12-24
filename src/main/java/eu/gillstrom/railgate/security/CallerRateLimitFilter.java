package eu.gillstrom.railgate.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

/**
 * Refuses a caller's requests beyond {@code railgate.limits.rate.capacity}
 * (default 6000) in {@code railgate.limits.rate.period-seconds} (default
 * 60) with 429 and a {@code Retry-After} header (1.9.0). Until 1.8.0 there
 * was no limit: each request costs a call to the payment network and one to the
 * gatekeeper, and the password could be guessed at whatever rate the network allowed.
 *
 * <p>The caller is the client certificate of the TLS connection when there
 * is one, and otherwise the address the connection comes from. No request
 * header is read for it, so a caller cannot choose what it is counted as;
 * behind a proxy that ends TLS, every caller shares the proxy's address and
 * one budget. The filter runs before everything else, so a refused request
 * costs no more than the count. At most
 * {@code railgate.limits.rate.max-tracked-callers} (default 10 000) callers
 * are followed ({@link CallerRateLimiter}).</p>
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class CallerRateLimitFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(CallerRateLimitFilter.class);

    static final String REFUSAL = "{\"error\":\"rate_limit_exceeded\",\"message\":\"Too many requests from this "
            + "caller. Retry after the number of seconds in the Retry-After header.\"}";

    /** Where the servlet container puts the client's certificates. */
    private static final String CERTIFICATES = "jakarta.servlet.request.X509Certificate";

    private final CallerRateLimiter limiter;
    private final LongSupplier nanoClock;
    private final long periodNanos;
    private final AtomicLong refusedSinceLine = new AtomicLong();
    private final AtomicLong lastLineAt;

    @Autowired
    public CallerRateLimitFilter(
            @Value("${railgate.limits.rate.capacity:6000}") long capacity,
            @Value("${railgate.limits.rate.period-seconds:60}") long periodSeconds,
            @Value("${railgate.limits.rate.max-tracked-callers:10000}") int maxTrackedCallers) {
        this(capacity, periodSeconds, maxTrackedCallers, System::nanoTime);
    }

    CallerRateLimitFilter(long capacity, long periodSeconds, int maxTrackedCallers, LongSupplier nanoClock) {
        try {
            this.limiter = new CallerRateLimiter(capacity, periodSeconds, maxTrackedCallers, nanoClock);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("railgate.limits.rate: " + e.getMessage(), e);
        }
        this.nanoClock = nanoClock;
        this.periodNanos = periodSeconds * 1_000_000_000L;
        // One period back, so that the first refusal is logged.
        this.lastLineAt = new AtomicLong(nanoClock.getAsLong() - periodNanos);
        log.info("Requests are limited to {} per caller in {} s (railgate.limits.rate)", capacity, periodSeconds);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String caller = callerKey(request);
        long wait = limiter.tryAcquire(caller);
        if (wait > 0) {
            noteRefusal(caller);
            response.setStatus(429);
            response.setHeader("Retry-After", String.valueOf(wholeSeconds(wait)));
            response.setContentType("application/json;charset=UTF-8");
            response.getWriter().write(REFUSAL);
            return;
        }
        chain.doFilter(request, response);
    }

    /** One line per period at most, however many requests are refused. */
    private void noteRefusal(String caller) {
        refusedSinceLine.incrementAndGet();
        long now = nanoClock.getAsLong();
        long last = lastLineAt.get();
        if (now - last >= periodNanos && lastLineAt.compareAndSet(last, now)) {
            log.warn("Rate limit: {} request(s) refused since the last such line; the latest from {}",
                    refusedSinceLine.getAndSet(0), caller);
        }
    }

    /** The client certificate's SHA-256 when the connection has one, otherwise the peer address. */
    static String callerKey(HttpServletRequest request) {
        if (request.getAttribute(CERTIFICATES) instanceof X509Certificate[] certificates && certificates.length > 0) {
            try {
                return "cert:" + HexFormat.of().formatHex(
                        MessageDigest.getInstance("SHA-256").digest(certificates[0].getEncoded()));
            } catch (CertificateEncodingException | NoSuchAlgorithmException e) {
                // A certificate that cannot be encoded is counted by address.
                return "addr:" + request.getRemoteAddr();
            }
        }
        return "addr:" + request.getRemoteAddr();
    }

    /** Nanoseconds as whole seconds, rounded up. */
    static long wholeSeconds(long nanos) {
        return (nanos + 999_999_999L) / 1_000_000_000L;
    }
}
