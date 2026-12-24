package eu.gillstrom.railgate.security;

import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * At most {@code capacity} requests per caller in any period, and after a
 * burst of that many, one more each {@code period / capacity} (1.9.0).
 *
 * <p>One number is kept per caller: the time at which its budget is whole
 * again. A request moves it forward by {@code period / capacity} and is
 * refused when that would put it more than a period ahead of now. The times
 * are those of a monotonic nanosecond clock and are only ever compared by
 * their difference.</p>
 *
 * <p>At most {@code maxTracked} callers are followed. When the table is full,
 * callers whose budget is whole again are dropped from it, and a caller that
 * still does not fit shares one budget with every other such caller, so that
 * requests from many addresses cannot grow the table without bound.</p>
 */
public final class CallerRateLimiter {

    /** The budget shared by callers that do not fit in the table; no caller key starts with a NUL. */
    static final String OVERFLOW = "\u0000overflow";

    private final long periodNanos;
    private final long intervalNanos;
    private final int maxTracked;
    private final LongSupplier nanoClock;
    private final ConcurrentHashMap<String, Long> wholeAgainAt = new ConcurrentHashMap<>();

    /**
     * @param capacity requests per period, at least 1
     * @param periodSeconds the period, at least 1
     * @param maxTracked callers followed at the same time, at least 1
     * @param nanoClock a monotonic clock in nanoseconds
     */
    public CallerRateLimiter(long capacity, long periodSeconds, int maxTracked, LongSupplier nanoClock) {
        if (capacity < 1 || periodSeconds < 1 || maxTracked < 1) {
            throw new IllegalArgumentException("capacity, period and tracked callers must each be at least 1 "
                    + "(capacity=" + capacity + ", periodSeconds=" + periodSeconds + ", maxTracked=" + maxTracked
                    + ")");
        }
        this.periodNanos = Math.multiplyExact(periodSeconds, 1_000_000_000L);
        this.intervalNanos = Math.max(1, periodNanos / capacity);
        this.maxTracked = maxTracked;
        this.nanoClock = nanoClock;
    }

    /**
     * Count one request of {@code caller}.
     *
     * @return 0 when the request is within the limit, otherwise the
     *     nanoseconds until one would be
     */
    public long tryAcquire(String caller) {
        long now = nanoClock.getAsLong();
        long[] wait = new long[1];
        wholeAgainAt.compute(tracked(caller, now), (key, at) -> {
            long from = at == null || at - now < 0 ? now : at;
            long next = from + intervalNanos;
            if (next - now > periodNanos) {
                wait[0] = next - now - periodNanos;
                return at;
            }
            return next;
        });
        return wait[0];
    }

    /** The key {@code caller} is counted under: its own, or the shared one when the table is full. */
    private String tracked(String caller, long now) {
        if (wholeAgainAt.containsKey(caller) || wholeAgainAt.size() < maxTracked) {
            return caller;
        }
        wholeAgainAt.values().removeIf(at -> at - now <= 0);
        return wholeAgainAt.size() < maxTracked ? caller : OVERFLOW;
    }

    /** For tests: how many callers are followed, the shared budget included once it is used. */
    int trackedCallers() {
        return wholeAgainAt.size();
    }
}
