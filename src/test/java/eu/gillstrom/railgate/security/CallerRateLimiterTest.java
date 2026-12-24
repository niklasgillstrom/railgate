package eu.gillstrom.railgate.security;

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The limit on requests per caller (1.9.0): a burst of the capacity, then one each period / capacity. */
class CallerRateLimiterTest {

    private static final long SECOND = 1_000_000_000L;

    /** A clock that starts below zero, as System.nanoTime may. */
    private final AtomicLong now = new AtomicLong(-5 * SECOND);

    private CallerRateLimiter limiter(long capacity, long periodSeconds, int maxTracked) {
        return new CallerRateLimiter(capacity, periodSeconds, maxTracked, now::get);
    }

    @Test
    void aBurstOfTheCapacityIsAllowedAndTheNextRequestIsNot() {
        CallerRateLimiter limiter = limiter(60, 60, 10);

        for (int i = 0; i < 60; i++) {
            assertThat(limiter.tryAcquire("a")).as("request %d", i + 1).isZero();
        }

        assertThat(limiter.tryAcquire("a")).as("the 61st must wait for one interval").isEqualTo(SECOND);
        assertThat(limiter.tryAcquire("a")).as("a refused request costs nothing").isEqualTo(SECOND);
    }

    @Test
    void oneMoreRequestIsAllowedEachInterval() {
        CallerRateLimiter limiter = limiter(60, 60, 10);
        for (int i = 0; i < 60; i++) {
            limiter.tryAcquire("a");
        }

        now.addAndGet(SECOND - 1);
        assertThat(limiter.tryAcquire("a")).as("a nanosecond too early").isEqualTo(1);
        now.addAndGet(1);
        assertThat(limiter.tryAcquire("a")).as("exactly one interval later").isZero();
        assertThat(limiter.tryAcquire("a")).isEqualTo(SECOND);
        now.addAndGet(3 * SECOND);
        assertThat(limiter.tryAcquire("a")).isZero();
        assertThat(limiter.tryAcquire("a")).isZero();
        assertThat(limiter.tryAcquire("a")).isZero();
        assertThat(limiter.tryAcquire("a")).isEqualTo(SECOND);
    }

    @Test
    void afterAWholePeriodTheBudgetIsWholeAgainAndNoLarger() {
        CallerRateLimiter limiter = limiter(3, 60, 10);
        for (int i = 0; i < 3; i++) {
            assertThat(limiter.tryAcquire("a")).isZero();
        }
        assertThat(limiter.tryAcquire("a")).isEqualTo(20 * SECOND);

        now.addAndGet(600 * SECOND);

        for (int i = 0; i < 3; i++) {
            assertThat(limiter.tryAcquire("a")).as("request %d after a long pause", i + 1).isZero();
        }
        assertThat(limiter.tryAcquire("a")).as("ten idle periods give one budget, not ten")
                .isEqualTo(20 * SECOND);
    }

    @Test
    void aBudgetThatIsWholeAgainExactlyNowCountsFromNow() {
        CallerRateLimiter limiter = limiter(2, 2, 10);
        assertThat(limiter.tryAcquire("a")).isZero();
        now.addAndGet(SECOND);

        assertThat(limiter.tryAcquire("a")).isZero();
        assertThat(limiter.tryAcquire("a")).isZero();
        assertThat(limiter.tryAcquire("a")).isEqualTo(SECOND);
    }

    @Test
    void eachCallerHasItsOwnBudget() {
        CallerRateLimiter limiter = limiter(1, 60, 10);

        assertThat(limiter.tryAcquire("a")).isZero();
        assertThat(limiter.tryAcquire("a")).isEqualTo(60 * SECOND);
        assertThat(limiter.tryAcquire("b")).isZero();
        assertThat(limiter.trackedCallers()).isEqualTo(2);
    }

    @Test
    void aCapacityAboveThePeriodInNanosecondsStillAdvances() {
        CallerRateLimiter limiter = limiter(3_000_000_000L, 1, 10);

        assertThat(limiter.tryAcquire("a")).isZero();
        now.addAndGet(-SECOND + 1);
        // Had the interval been zero, the budget would never have been used up.
        assertThat(limiter.tryAcquire("a")).as("one nanosecond of budget was used").isEqualTo(1);
    }

    @Test
    void anIntervalThatDoesNotDivideThePeriodIsRoundedDown() {
        CallerRateLimiter limiter = limiter(7, 1, 10);
        for (int i = 0; i < 7; i++) {
            assertThat(limiter.tryAcquire("a")).isZero();
        }
        // 1 s / 7 = 142 857 142 ns; seven of them leave 6 ns of the period.
        assertThat(limiter.tryAcquire("a")).isEqualTo(8 * 142_857_142L - SECOND);
    }

    @Test
    void whenTheTableIsFullCallersWithAWholeBudgetMakeRoom() {
        CallerRateLimiter limiter = limiter(1, 60, 2);
        limiter.tryAcquire("a");
        limiter.tryAcquire("b");
        now.addAndGet(60 * SECOND);

        assertThat(limiter.tryAcquire("c")).isZero();

        assertThat(limiter.trackedCallers()).as("a and b were whole again and are dropped").isEqualTo(1);
        assertThat(limiter.tryAcquire("c")).as("c has its own budget").isEqualTo(60 * SECOND);
    }

    @Test
    void callersThatDoNotFitShareOneBudget() {
        CallerRateLimiter limiter = limiter(1, 60, 2);
        limiter.tryAcquire("a");
        limiter.tryAcquire("b");
        now.addAndGet(60 * SECOND - 1);

        assertThat(limiter.tryAcquire("c")).as("the first that does not fit uses the shared budget").isZero();
        assertThat(limiter.tryAcquire("d")).as("the next finds it used").isEqualTo(60 * SECOND);
        assertThat(limiter.tryAcquire("a")).as("a caller already followed keeps its own").isEqualTo(1);
        assertThat(limiter.trackedCallers()).as("a, b and the shared budget").isEqualTo(3);
        assertThat(CallerRateLimiter.OVERFLOW).startsWith("\u0000");
    }

    @Test
    void aCallerAlreadyFollowedIsNotMovedToTheSharedBudgetWhenTheTableIsFull() {
        CallerRateLimiter limiter = limiter(2, 60, 1);
        assertThat(limiter.tryAcquire("a")).isZero();

        assertThat(limiter.tryAcquire("a")).as("its second request, from its own budget").isZero();
        assertThat(limiter.tryAcquire("b")).as("b does not fit and uses the shared one").isZero();
        assertThat(limiter.tryAcquire("b")).isZero();
        assertThat(limiter.tryAcquire("b")).isEqualTo(30 * SECOND);
    }

    @Test
    void theSettingsMustEachBeAtLeastOne() {
        assertThatThrownBy(() -> limiter(0, 60, 10)).isInstanceOf(IllegalArgumentException.class)
                .hasMessage("capacity, period and tracked callers must each be at least 1 "
                        + "(capacity=0, periodSeconds=60, maxTracked=10)");
        assertThatThrownBy(() -> limiter(60, 0, 10)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> limiter(60, 60, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThat(limiter(1, 1, 1).tryAcquire("a")).isZero();
        assertThatThrownBy(() -> limiter(1, Long.MAX_VALUE / 1000, 1)).isInstanceOf(ArithmeticException.class);
    }
}
