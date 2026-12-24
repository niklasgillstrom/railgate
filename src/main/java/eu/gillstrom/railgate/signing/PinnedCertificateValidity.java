package eu.gillstrom.railgate.signing;

import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * What to report at start about the validity period of a pinned certificate
 * (1.9.0). Nothing is refused on it: a pinned certificate is trusted by its
 * fingerprint, and its dates are not looked at when a signature is checked.
 * Until 1.8.0 they were not looked at at start either, so a certificate
 * could run out, or be pinned before its period began, without a line in
 * the log.
 */
public final class PinnedCertificateValidity {

    /** A certificate with this much of its period left, or less, is reported. */
    public static final Duration SOON = Duration.ofDays(30);

    private static final String STILL_TRUSTED =
            " It is still trusted: a pinned certificate is trusted by its fingerprint, not by its dates.";

    private PinnedCertificateValidity() {
    }

    /**
     * @param property the setting the certificate was pinned with, for the message
     * @return the line to log, or empty when more than {@link #SOON} of the period is left
     */
    public static Optional<String> warning(X509Certificate certificate, String property, Instant now) {
        Instant notBefore = certificate.getNotBefore().toInstant();
        Instant notAfter = certificate.getNotAfter().toInstant();
        String which = property + ": the pinned certificate '" + certificate.getSubjectX500Principal().getName()
                + "' ";
        if (now.isAfter(notAfter)) {
            return Optional.of(which + "expired at " + notAfter + "." + STILL_TRUSTED);
        }
        if (now.isBefore(notBefore)) {
            return Optional.of(which + "is not valid before " + notBefore + "." + STILL_TRUSTED);
        }
        if (!now.plus(SOON).isBefore(notAfter)) {
            return Optional.of(which + "expires at " + notAfter + ", within " + SOON.toDays() + " days."
                    + STILL_TRUSTED);
        }
        return Optional.empty();
    }
}
