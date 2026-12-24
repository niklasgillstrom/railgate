package eu.gillstrom.railgate.signing;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import eu.gillstrom.railgate.testsupport.TestKeys;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A pinned certificate past its validity period is loaded and trusted as
 * before, and reported in the log at start (1.9.0). Until 1.8.0 nothing was
 * logged about its dates.
 */
class PinnedCertificateDatesAtLoadTest {

    /** Valid 2020-01-01 to 2020-12-31; its private key was discarded when it was made. */
    private static final String EXPIRED_CERT = "signing/expired-cert.pem";

    @TempDir
    Path dir;

    private final ListAppender<ILoggingEvent> log = new ListAppender<>();

    @BeforeEach
    void attach() {
        log.start();
        ((Logger) LoggerFactory.getLogger(TrustedCertificates.class)).addAppender(log);
    }

    @AfterEach
    void detach() {
        ((Logger) LoggerFactory.getLogger(TrustedCertificates.class)).detachAppender(log);
    }

    private List<String> warnings() {
        return log.list.stream().filter(event -> event.getLevel() == Level.WARN)
                .map(ILoggingEvent::getFormattedMessage).toList();
    }

    private static String read(String classpathLocation) throws Exception {
        return new String(new ClassPathResource(classpathLocation).getInputStream().readAllBytes(),
                StandardCharsets.US_ASCII);
    }

    @Test
    void anExpiredPinnedCertificateIsTrustedAndReported() throws Exception {
        Path pem = dir.resolve("trusted.pem");
        Files.writeString(pem, read(TestKeys.GATEKEEPER_CERT) + read(EXPIRED_CERT), StandardCharsets.US_ASCII);

        TrustedCertificates trusted = TrustedCertificates.load(pem.toString(), "railgate.gatekeeper.trusted-keys");

        assertThat(trusted.fingerprints()).as("both are trusted").hasSize(2);
        assertThat(warnings()).containsExactly("railgate.gatekeeper.trusted-keys: the pinned certificate "
                + "'O=test only,CN=railgate test pinned certificate\\, expired' expired at 2020-12-31T23:59:59Z. "
                + "It is still trusted: a pinned certificate is trusted by its fingerprint, not by its dates.");
    }

    @Test
    void aCertificateWellWithinItsPeriodIsNotReported() {
        TrustedCertificates.load("classpath:" + TestKeys.GATEKEEPER_CERT, "railgate.gatekeeper.trusted-keys");

        assertThat(warnings()).isEmpty();
    }
}
