package eu.gillstrom.railgate.signing;

import org.junit.jupiter.api.Test;

import javax.security.auth.x500.X500Principal;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** What is reported at start about the dates of a pinned certificate (1.9.0). */
class PinnedCertificateValidityTest {

    private static final Instant NOT_BEFORE = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant NOT_AFTER = Instant.parse("2027-01-01T00:00:00Z");
    private static final String STILL = " It is still trusted: a pinned certificate is trusted by its fingerprint, "
            + "not by its dates.";

    private static X509Certificate certificate() {
        X509Certificate certificate = mock(X509Certificate.class);
        when(certificate.getNotBefore()).thenReturn(Date.from(NOT_BEFORE));
        when(certificate.getNotAfter()).thenReturn(Date.from(NOT_AFTER));
        when(certificate.getSubjectX500Principal()).thenReturn(new X500Principal("CN=gatekeeper-signing,O=NCA"));
        return certificate;
    }

    private static String at(Instant now) {
        return PinnedCertificateValidity.warning(certificate(), "some.setting", now).orElse(null);
    }

    @Test
    void nothingIsReportedWhileMoreThanThirtyDaysAreLeft() {
        assertThat(PinnedCertificateValidity.SOON).isEqualTo(Duration.ofDays(30));
        assertThat(at(NOT_BEFORE)).as("the first moment of the period").isNull();
        assertThat(at(Instant.parse("2026-06-01T00:00:00Z"))).isNull();
        assertThat(at(NOT_AFTER.minus(Duration.ofDays(30)).minusMillis(1))).as("thirty days and a moment left")
                .isNull();
    }

    @Test
    void thirtyDaysOrLessLeftIsReportedAsExpiringSoon() {
        String soon = "some.setting: the pinned certificate 'CN=gatekeeper-signing,O=NCA' expires at "
                + "2027-01-01T00:00:00Z, within 30 days." + STILL;

        assertThat(at(NOT_AFTER.minus(Duration.ofDays(30)))).as("exactly thirty days left").isEqualTo(soon);
        assertThat(at(NOT_AFTER.minusSeconds(1))).isEqualTo(soon);
        assertThat(at(NOT_AFTER)).as("the last moment of the period is not yet expired").isEqualTo(soon);
    }

    @Test
    void aCertificatePastItsPeriodIsReportedAsExpired() {
        assertThat(at(NOT_AFTER.plusMillis(1))).isEqualTo("some.setting: the pinned certificate "
                + "'CN=gatekeeper-signing,O=NCA' expired at 2027-01-01T00:00:00Z." + STILL);
    }

    @Test
    void aCertificateBeforeItsPeriodIsReportedAsNotYetValid() {
        assertThat(at(NOT_BEFORE.minusMillis(1))).isEqualTo("some.setting: the pinned certificate "
                + "'CN=gatekeeper-signing,O=NCA' is not valid before 2026-01-01T00:00:00Z." + STILL);
    }

    @Test
    void aPeriodShorterThanThirtyDaysIsReportedFromItsStart() {
        X509Certificate brief = mock(X509Certificate.class);
        when(brief.getNotBefore()).thenReturn(Date.from(NOT_BEFORE));
        when(brief.getNotAfter()).thenReturn(Date.from(NOT_BEFORE.plus(Duration.ofDays(7))));
        when(brief.getSubjectX500Principal()).thenReturn(new X500Principal("CN=brief"));

        assertThat(PinnedCertificateValidity.warning(brief, "p", NOT_BEFORE.minusMillis(1)).orElseThrow())
                .as("before the period it is not yet valid, not expiring").startsWith("p: the pinned certificate "
                        + "'CN=brief' is not valid before ");
        assertThat(PinnedCertificateValidity.warning(brief, "p", NOT_BEFORE).orElseThrow())
                .contains("expires at 2026-01-08T00:00:00Z, within 30 days.");
    }
}
