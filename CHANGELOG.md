# Changelog — railgate

This file starts at 1.4.0. Earlier releases are documented in the git history, in `PEER_REVIEW_GUIDE.md` and in `CROSS_REFERENCE.md`.

## 1.9.0 (2026-12-24)

The dependencies are the latest releases of 2026-12-22, and a review of all production code, on 2026-12-22 to 2026-12-24, led to the two corrections below. The request, the verdict form (`sv1`), the operator interface (`op1`) and the audit log are unchanged. railgate 1.9.0 runs with gatekeeper 1.9.0. **A limit is new:** 6,000 requests per caller a minute unless set otherwise.

### Security

- **There was no limit on requests.** Each precheck costs a call to the payment network and one to the gatekeeper, and a wrong password cost a caller nothing, so the password could be guessed at whatever rate the network allowed. `CallerRateLimitFilter` answers a caller's requests beyond `railgate.limits.rate.capacity` (6000) in `railgate.limits.rate.period-seconds` (60) with 429 and `Retry-After`. It runs before the login is checked, so wrong passwords are counted too. The caller is the client certificate of the TLS connection when there is one, otherwise the address the connection comes from; no request header is read for it. At most 10,000 callers are followed, and callers beyond that share one budget.

### Changed

- **The dates of the pinned certificates are reported.** The certificates in `railgate.gatekeeper.trusted-keys` and `railgate.payment-network.trusted-keys` are trusted by their fingerprint, and their validity periods are not looked at when a verdict or an operator answer is checked. One that has expired, is not yet valid or has 30 days or less left is now logged at WARN when the file is loaded, and trusted as before.

### Documentation

- **Two of the seven request fields are never read.** `PEER_REVIEW_GUIDE.md` said that railgate needs the seven fields of `SettlementRequest`. It reads five; `debtorBic` and `creditorBic` are accepted and never read, and no decision or audit entry depends on them. The guide and the field comments now say so.

### API

- New answer: 429 with `Retry-After` and `{"error": "rate_limit_exceeded", …}`.
- New settings: `railgate.limits.rate.capacity`, `.period-seconds` and `.max-tracked-callers` (`RAILGATE_RATE_LIMIT_CAPACITY`, `RAILGATE_RATE_LIMIT_PERIOD_SECONDS`, `RAILGATE_RATE_LIMIT_MAX_TRACKED_CALLERS`).
- New `security.CallerRateLimiter`, `security.CallerRateLimitFilter`, `signing.PinnedCertificateValidity`.

### Dependencies

- Spring Boot parent 4.1.2 → 4.2.1, with Spring Framework 7.1.1, Spring Security 7.2.1 and Tomcat 11.0.30.
- Jackson 3.2.4 → 3.3.1 and 2.22.4 → 2.23.1. Spring Boot 4.2.1 manages 3.1.9 and 2.21.9, which CVE-2026-150521 affects; the overrides in `pom.xml` stay until the parent manages fixed versions. Of Jackson 2 only `jackson-annotations` is left on the class path, which Jackson 3 uses.
- springdoc-openapi 3.2.0 → 3.3.1, `org.webjars:swagger-ui` 5.34.1 → 5.36.0. `application-dev.yml` names the new version.
- dependency-check-maven 13.0.0 → 13.1.0, which reads the OSS Index token from the variable named in `ossIndexPasswordEnvironmentVariable`; until now the token was passed as a value and `mvn -X` printed it. PIT 1.30.2 → 1.31.1.

### Tests

- 296 tests in 35 classes (270 in 1.8.0), 0 failures. New: `CallerRateLimiterTest` (11), `CallerRateLimitFilterTest` (7), `RateLimitServedTest` (1), `PinnedCertificateValidityTest` (5) and `PinnedCertificateDatesAtLoadTest` (2).
- Built and tested on the build machine on 2026-12-24 (JDK 27; `mvn -B clean verify -Powasp` in each repository, then `e2e/run.sh`): hsm 631, gatekeeper 1,249, railgate 296 tests, 0 failures, 0 skipped; e2e 18 tests, 0 failures, 7 skipped. OWASP Dependency-Check 13.1.0 reported no finding in any of the three with the suppressions in `.owasp-suppressions.xml`. The development container gave the same test results on OpenJDK 21 the same day. PIT 1.31.1, run on the build machine the same day over every class, detects every mutant: hsm 2,348, gatekeeper 3,456, railgate 564 (`CROSS_REFERENCE.md`, item 19).
- **The two DOMPurify findings are suppressed.** CVE-2026-144292 (high) and CVE-2026-140391 (medium) concern DOMPurify 3.4.17 inside swagger-ui 5.36.0, the latest release. Both concern the option `SAFE_FOR_TEMPLATES`, which swagger-ui does not set, and the files are served in the `dev` profile only. The entry in `.owasp-suppressions.xml` is pinned to 3.4.17. The scan of 2026-12-22 with this entry reports no finding; see `CROSS_REFERENCE.md`, item 19.
- **The two Spring Security suppressions now cover 7.2.1.** CVE-2026-47838 and CVE-2026-47842 were suppressed for 7.1.2 on 2026-10-31. For 7.2.1 the ground is that the two classes are not used, neither here nor by any library in the built jar outside Spring Security itself. Spring's advisories list no 7.2.x version as affected, but the classes are deprecated rather than changed, and `AesBytesEncryptor` still uses an all-zero IV by default. Both entries stay pinned to one version.

## 1.8.0 (2026-11-10)

### Security

- **Unauthenticated requests no longer create server sessions.** `SecurityConfig` had two filter chains: `/api/v1/**`, stateless, and a second one for every other path that reproduced Spring Boot's default (form login, sessions, CSRF on). Any request without credentials to a path outside `/api/v1/**` — an unknown path is enough — was answered with a redirect to a login page or a 401 and a new session that stayed in memory for the 30-minute session timeout: 3,000 such requests left 3,000 sessions of about 9 kB each, so a caller without credentials could exhaust the heap. The two chains are replaced by one for every path: HTTP Basic only, no form login, no logout endpoint, `SessionCreationPolicy.STATELESS`, and CSRF protection off (there is no state-changing endpoint outside `/api/v1/**`, and with it on an unauthenticated `POST` creates a session to hold the token even under `STATELESS`). A second chain made stateless in the same way would differ from the first in nothing a request can observe, so it is not kept. `/login` and `/logout` no longer exist and answer 401 like any other path. Test: `SecurityConfigStatelessTest` (12), of which 9 fail against 1.7.0.
- **A gatekeeper or operator that answered slowly enough was never timed out.** Both outbound clients used `HttpURLConnection`, whose read timeout applies to each read separately. A peer that sent one byte before each one expired kept the call open for as long as it chose, through the headers and through the body, and the settlement waiting for it was neither allowed nor denied. For the gatekeeper `read-timeout=PT0S` meant no timeout at all, and its answer had no size limit. Both clients now use the JDK `HttpClient` over HTTP/1.1 without following redirects (`OutboundHttp`), where an exchange can be cancelled as a whole: `railgate.gatekeeper.read-timeout` and `railgate.payment-network.read-timeout` bound the whole answer, from the request to its last byte, and the exchange is abandoned when the time is up. Both timeouts of both clients must be greater than zero or start-up fails. At most 65 536 bytes of the gatekeeper's answer are read, as was already the case for the operator's. An SSL bundle is applied as before (key and trust material; one that sets ciphers or protocols is still refused at start-up). **The meaning of `read-timeout` changes**: a deployment that relied on a slow but steady answer taking longer than the timeout in total now gets `NETWORK_ERROR`.
- **The body of a 3xx answer from the gatekeeper was read as a verdict.** `RestTemplate` treats only 4xx and 5xx as errors, so `{"signatureValid":true,"compliant":true}` under 300, 302 or 307 was an allow where no signed verdict was required (the `dev` profile); with a signature required it still had to verify. Every status other than 2xx is now `NETWORK_ERROR`, and the body is not read.
- **A denied settlement could count as allowed after a restart.** `ReplayGuard` writes a record and then syncs it. When the write succeeded and the sync failed, the commit failed and the settlement was denied, but the complete line stayed in the journal, and at the next start-up its transaction reference and payout instruction id were read as settled. A record whose write or sync fails is now cut off again at once (the file is truncated to the end of the last complete record and synced). If that fails too, the ERROR and the exception say that the record may still be in the file and name the length to truncate it to before restarting.
- **An exception message could start a line in the operator's log.** `SettlementExceptionHandler` logged the exception as it was. The message of a JSON parse failure quotes the request body, so an authenticated caller could write a line of its own choosing into the log (`THREAT_MODEL.md` said upstream values could not). The handler now logs a copy in which every message has passed `RailgateAuditLog.sanitise` and is cut to 512 characters; the stack traces are unchanged, and at most eight causes are written.
- **The Swagger UI package was served in every profile.** `springdoc.swagger-ui.enabled=false` removes springdoc's own handler, but the package is a WebJar on the class path and Spring Boot maps `/webjars/**` to every WebJar by default, so `/webjars/swagger-ui/index.html` and the 1.7 MB of JavaScript behind it were served to any authenticated caller. `spring.web.resources.add-mappings=false` (railgate serves no static files). In the `dev` profile, where the UI is wanted, `/swagger-ui.html` redirected to a page that was not found: springdoc 3.2.0 looks for the WebJar version it was built with, 5.34.0, and `pom.xml` pins 5.34.1. `application-dev.yml` now sets `springdoc.swagger-ui.version`, and `OpenApiExposureDevProfileTest` requests the page, not only the redirect.
- **The transaction references `.` and `..` reached the operator as path segments.** `HttpPaymentNetworkClient` leaves `.` unencoded, as RFC 3986 allows, so these two references produced `/v1/payout-artefacts/.` and `/v1/payout-artefacts/..`, which a server or proxy resolves to another path. They are answered `DORA_32_AUDIT_MISSING` without a call.

### Fixed

- **A request that did not accept JSON was evaluated and then answered 406.** With `Accept: application/xml`, `POST /api/v1/settle/precheck` ran the whole evaluation: the decision was recorded, and an allow was entered in the replay record, before Spring found that it could not write the answer. The rail received 406, and a resubmission of the allowed settlement was then refused as `REFERENCE_ALREADY_SETTLED`. The same request against `GET /api/v1/audit` was recorded by `SettlementExceptionHandler` as a denied settlement with `INTERNAL_ERROR`. Every endpoint is now mapped for callers that accept JSON; any other request is answered 406 before a method of the controller runs, and nothing is recorded.
- **`INVALID_REQUEST` and `INTERNAL_ERROR` denials were recorded without a transaction reference**, so the audit entry could not be matched to a settlement (`THREAT_MODEL.md` said every decision is recorded with one). A validation failure now carries the reference the request stated, and a failed evaluation the reference of the request (`SettlementEvaluationException`), each cut to 128 characters and stripped of control characters, in the response and in the audit entry. A body that could not be read as a settlement request still has none.

### Tests

- 270 tests (218 before the changes above, 206 in 1.7.0), 0 failures. New: `OutboundHttpTest` (8). Extended: `GatekeeperClientTest` (26 to 49), `HttpPaymentNetworkClientConnectionTest` (6 to 11, rewritten for the new client), `ReplayGuardDurabilityTest` (8 to 11), `SettlementExceptionHandlerTest` (4 to 11), `SettlementControllerTest` (3 to 8), `OpenApiExposureDefaultProfileTest` (2 to 3); `PEER_REVIEW_GUIDE.md` says what each covers. The slow-answer tests run against a local server that keeps sending one byte every 50 ms.

### Documentation

- `README.md` and `THREAT_MODEL.md` say what the signed verdict covers — the identifiers and the digest, not the signature bytes or a certificate added to the request — and that the conclusion drawn from an `OK` verdict holds with gatekeeper 1.8.0 or later, which looks the certificate up under `certSerial` and `issuerDn` in every case (gatekeeper `CHANGELOG.md`, 1.8.0).

### Build

- **Built and tested as released** on 2026-11-10 (`mvn -B clean verify -Powasp` in each repository, then `e2e/run.sh`): hsm 542, gatekeeper 872, railgate 270 tests, 0 failures, 0 skipped; e2e 17 tests, 0 failures, 7 skipped. OWASP Dependency-Check (threshold CVSS 7) reports the same two findings as at 1.7.0 in all three, CVE-2026-19880 and CVE-2026-104721 in logback-classic 1.5.38 (CVSS 6.3), which need a `SiftingAppender` with an MDC-based discriminator that no repository configures; in gatekeeper and railgate the two Spring Security suppressions of 1.7.0 are still needed (a scan of gatekeeper without them reported CVE-2026-47838, CVSS 8.1, and CVE-2026-47842, CVSS 7.1, and failed). Mutation testing with PIT 1.30.2 detects every mutant in all three: hsm 2,238 (2,235 killed, 3 timed out), gatekeeper 3,160 (3,150 killed, 10 timed out), railgate 502 (all killed). A first hsm run mutated classes that the IDE had compiled and is not counted; mutant totals depend on the compiler and cannot be set against those of 1.7.0 (`CROSS_REFERENCE.md`, item 17).

## 1.7.0 (2026-10-31)

**With its default configuration railgate 1.7.0 requires gatekeeper 1.7.0 and `railgate.gatekeeper.trusted-keys`.** A signed verdict is required by default (`railgate.gatekeeper.require-signed-verdict=true`); gatekeeper 1.6.0 does not sign its verdicts, and without trusted keys railgate starts with a WARN and denies every settlement that reaches the gatekeeper with `VERDICT_SIGNATURE_INVALID`. The request sent to the gatekeeper is unchanged: exactly four fields.

### Security — signed gatekeeper verdict

- **railgate verifies the gatekeeper's settlement verdict.** Until now the verdict was plain JSON and its integrity rested on TLS alone. gatekeeper 1.7.0 signs every `POST /api/v1/verify` response over the `sv1` canonical form (`sv1|verifiedAt|certSerialHex|issuerDn|digestHex|signatureValid|compliant|reason|auditEntryId|auditEntryHashHex`), and `GatekeeperClient` now checks, in this order: all four signature fields present (`verifiedAt`, `verdictSignatureBase64`, `verdictSignatureAlgorithm`, `signingKeyFingerprintHex`); the fingerprint selects a certificate in `railgate.gatekeeper.trusted-keys`; the algorithm is on the fixed allow-list (`SHA256/384/512withRSA`, `SHA256/384/512withECDSA`, `Ed25519`); the signature verifies over `sv1` built from the serial, issuer and digest railgate **sent** (so a verdict signed for another request fails whether or not anything is echoed); optional echoed `certSerial`, `issuerDn`, `digestHex` equal what was sent; `verifiedAt` parses; and `|now − verifiedAt|` is at most `railgate.gatekeeper.verdict-max-skew` (default `PT60S`, inclusive, both directions). A failure of the first six is `VERDICT_SIGNATURE_INVALID`, of the last `VERDICT_STALE`; the verdict's `auditEntryId` and `auditEntryHashHex` are then discarded and a WARN names the failed check.
- **Without a requirement.** With `require-signed-verdict=false` (the `dev` profile, logged at WARN as "MUST NOT be deployed") an unsigned verdict is used as before (`UNSIGNED`); a signed one is verified when `trusted-keys` is set and otherwise used unchecked (`UNVERIFIED`).
- **One fingerprint per key.** `signingKeyFingerprintHex`, and the operator's `operatorKeyFingerprintHex` below, are the lowercase hex SHA-256 of the signing certificate's DER SubjectPublicKeyInfo (`getPublicKey().getEncoded()`), 64 characters, no separators — the `publicKeyFingerprintHex` gatekeeper publishes on `GET /v1/gatekeeper/keys` — not the SHA-256 of the certificate, so a reissued certificate for the same key keeps its fingerprint (`TrustedCertificates`). The start-up INFO line lists the trusted gatekeeper key fingerprints.
- Tests: `VerdictCanonicalizerTest` (4, golden string shared with gatekeeper), `GatekeeperClientSignedVerdictTest` (25), `TrustedCertificatesTest` (4).

### Payment-network operator interface

- **Specified.** New `api/payment-network-operator.openapi.yaml` (OpenAPI 3.0.3): `GET /v1/payout-artefacts/{transactionReference}` over mutual TLS, answering `PayoutArtefacts` with ten string properties — `transactionReference`, `payoutInstructionId`, `certSerial`, `issuerDn`, `digestHex`, `signatureBase64`, `issuedAt`, and the operator's `operatorSignatureBase64`, `operatorSignatureAlgorithm` and `operatorKeyFingerprintHex` — signed over the canonical form `op1|transactionReference|payoutInstructionId|certSerialHex|issuerDn|digestHex|signatureBase64|issuedAt`, with a worked example and its SHA-256. No operator offers this interface; it is specified so that it can be required, for example through participation conditions.
- **Client.** New `railgate.payment-network.mode=http` (`HttpPaymentNetworkClient`): base URL `https://` (`allow-insecure-http` permits `http://` with a WARN), optional SSL bundle for the mTLS client certificate, connect and read timeouts, no redirects, every octet of the reference outside `A-Z a-z 0-9 - . _ ~` percent-encoded. 404 is "no artefacts" (`DORA_32_AUDIT_MISSING`); any other status, a redirect, a timeout or a transport failure is `NETWORK_ERROR`. A 200 answer is used only if the body is at most 65 536 bytes of JSON without duplicate keys, all ten properties are strings, `transactionReference` equals the requested reference, `payoutInstructionId` matches `^[!-~]{1,64}$`, the `op1` bytes can be built, the fingerprint selects a certificate in `railgate.payment-network.trusted-keys`, the algorithm is allow-listed and the signature verifies; otherwise the settlement is denied with `OPERATOR_SIGNATURE_INVALID` without calling the gatekeeper. Not checked: `Content-Type`, the format or age of `issuedAt`, the validity and revocation of the pinned certificates. Tests: `HttpPaymentNetworkClientTest` (22, against a reference operator over `com.sun.net.httpserver`, including mTLS), `OperatorArtefactsCanonicalizerTest` (3). Nothing was tested against Getswish AB or any real operator.

### Security — replay protection

- **A transaction reference or payout instruction id is allowed at most once.** The data-minimisation section said a settlement that reuses the reference of an earlier, genuinely signed payout is verified and allowed, and that no replay store was added. `ReplayGuard` now reserves the reference and, when present, the operator's `payoutInstructionId` atomically after the artefacts are found and before the gatekeeper is called; a key already allowed, or held by an evaluation in flight, is refused at once with `REFERENCE_ALREADY_SETTLED`. An allow commits both keys (with `railgate.replay.path` set: one line appended and `force(true)` before the allow is returned); a deny or an exception releases them. Without `railgate.replay.path` the record is in memory and lost on restart (WARN at start-up). The journal is held under an exclusive file lock, a torn last record is truncated at start-up, any other unreadable line stops start-up, and after a failed write every later allow is `INTERNAL_ERROR` until restart. `NOT_REGULATED` pass-throughs are neither checked nor recorded. Tests: `ReplayGuardTest` (11, including 32 threads × 50 attempts with exactly one commit), `SettlementOrchestratorHardeningTest` (15), `SettlementPipelineIntegrationTest` (4, a reference operator, a reference gatekeeper and a journal on disk, across a restart).

### Gatekeeper 1.7.0

- **`CERT_SUPERSEDED`, `CERT_REVOKED`, `CERT_DECOMMISSIONED` are passed through.** gatekeeper 1.7.0 answers them, with `signatureValid=true`, for a certificate whose key a lifecycle event has rotated, revoked or decommissioned; railgate would otherwise have reported `CERT_NON_COMPLIANT`. Test: `SettlementOrchestratorTest.aCertificateMovedOnByAKeyLifecycleEventIsReportedWithTheGatekeepersReason`.

### Reason codes

- New, all 403 with `allow=false`: `OPERATOR_SIGNATURE_INVALID` (gatekeeper not called), `REFERENCE_ALREADY_SETTLED` (gatekeeper not called), `VERDICT_SIGNATURE_INVALID`, `VERDICT_STALE`; passed through: `CERT_SUPERSEDED`, `CERT_REVOKED`, `CERT_DECOMMISSIONED`.
- Widened: `NETWORK_ERROR` also covers the payment-network operator in `http` mode; `INTERNAL_ERROR` is also produced by the orchestrator when an allow cannot be written to the replay journal.

### Configuration

- New: `railgate.payment-network.base-url`, `allow-insecure-http` (`false`), `ssl-bundle`, `connect-timeout` (`PT2S`), `read-timeout` (`PT5S`), `trusted-keys` (the last required in `http` mode); `railgate.payment-network.mode` value `http`; `railgate.gatekeeper.trusted-keys`, `require-signed-verdict` (`true`; `false` in `application-dev.yml`), `verdict-max-skew` (`PT60S`); `railgate.replay.path`. A `trusted-keys` file that is set but unreadable or holds no certificate stops start-up.

### API changes

- `SettlementDecision.verdictSignature` (`VERIFIED`, `UNSIGNED`, `UNVERIFIED`, `INVALID` or `null` when no verdict was consumed), so the `/api/v1/settle/precheck` response gains `verdictSignature`. `RailgateAuditLog.AuditEntry` gains a final `verdictSignature` component (`GET /api/v1/audit` JSON gains the field) and the `Settlement ALLOWED` log line ends with ` verdictSignature=…`.
- `VerificationResult` ignores unknown properties and gains `verifiedAt`, `verdictSignatureBase64`, `verdictSignatureAlgorithm`, `signingKeyFingerprintHex` and the optional echoes; `verdictSignature` cannot be set from gatekeeper JSON. `PaymentSignature.payoutInstructionId`; `PaymentNetworkClient.lookup` (default wraps `getSignature`, so the in-memory and file modes behave as before). New packages `replay` and `signing`.
- `SettlementOrchestrator`: new 5-argument `@Autowired` constructor with `ReplayGuard`; the 4-argument one remains (in-memory guard). `GatekeeperClient`: the pre-existing constructors accept unsigned verdicts as before; only the Spring constructor reads `railgate.gatekeeper.*`.

### Dependencies

- Spring Boot parent 4.1.1 → 4.1.2, which manages Tomcat 11.0.27, Lombok 1.18.48, Jackson 3.1.7 and Jackson 2.21.7; the `tomcat.version` and `lombok.version` overrides are removed. `jackson-bom.version` 3.2.4 and `jackson-2-bom.version` 2.22.4, ahead of the parent; both fix CVE-2026-110879 (GHSA-m8xf-2cr7-77ph). `org.webjars:swagger-ui` 5.33.1 → 5.34.1; `maven-enforcer-plugin` 3.6.3 → 3.7.0; `pitest-maven` 1.30.0 → 1.30.1 (`pit` profile). `springdoc-openapi-starter-webmvc-ui` 3.1.1 → 3.2.0; the comment above the swagger-ui pin is removed, the pin (5.34.1) stays. Unchanged: pitest-junit5-plugin 1.2.3. `dependency-check-maven` 12.2.2 → 13.0.0 (`owasp` profile). 13.0.0 does not run without an NVD API key (dependency-check/DependencyCheck#8715); the profile reads it from the environment variable `NVD_API_KEY` (`nvdApiKeyEnvironmentVariable`), and `maven-enforcer-plugin` requires Maven 3.8.1, the floor of 13.0.0. The `pit` profile reads its worker-thread count from `pit.threads` (default 4, `-Dpit.threads=N`), as in hsm and gatekeeper. The Sonatype OSS Index analyzer reads a Sonatype Guide token (`sonatype_pat_…`) from the environment variable `OSS_INDEX_TOKEN` (`<ossIndexPassword>${env.OSS_INDEX_TOKEN}</ossIndexPassword>`); without it the analyzer is disabled with a warning. `project.build.outputTimestamp` 2026-10-31T00:00:00Z.
- **Built and tested with these versions** on 2026-10-31 (`mvn -B clean verify -Powasp` in each repository, then `e2e/run.sh`): hsm 485, gatekeeper 723, railgate 185 tests, 0 failures, 0 skipped; e2e 17 tests, 0 failures, 7 skipped (the same seven as before: BankID signature or owner-supplied signature required). Rebuilt with the tests added for mutation testing (`mvn -B clean verify` in each repository, then `e2e/run.sh`): hsm 494, gatekeeper 772, railgate 206 tests, 0 failures, 0 skipped; e2e 17 tests, 0 failures, the same 7 skipped. OWASP Dependency-Check 13.0.0 with NVD and Sonatype OSS Index: no finding at CVSS 7 or higher after the two Spring Security suppressions in gatekeeper's and railgate's `.owasp-suppressions.xml`; logback-classic 1.5.38 reports CVE-2026-19880 and CVE-2026-104721 (CVSS 6.3; an MDC-based discriminator flowing into a nested FileAppender path, which none of the three repositories configures).

### Tests

- `mvn test` runs 206 tests, 0 failures, 0 errors, 0 skipped (93 in 1.6.0), including the context-load tests `HttpModeContextLoadsTest`, `DefaultProfileHardeningDefaultsTest` and `DevProfileHardeningDefaultsTest`.
- **Mutation testing.** PIT 1.30.1 kills every one of the 497 mutants; the `pit` profile's 100 % threshold holds. Tests reach the journal and the operator connection through two package-private seams, `ReplayGuard.ChannelOpener` (a channel that records syncs or fails) and `HttpPaymentNetworkClient.open(URI)`. New for it: `ReplayGuardDurabilityTest` (8), `HttpPaymentNetworkClientConnectionTest` (6), `VerdictVerifierTest` (4), `SignedStatementVerifierTest` (3).
- The gatekeeper repository's `e2e/` runs railgate 1.7.0 with a required signed verdict against gatekeeper 1.7.0 and checks `verdictSignature=VERIFIED` on its decisions and one fingerprint for the gatekeeper key.

### Documentation

- `README.md` (operator interface, `http` mode, replay protection, signed verdicts, reason codes, configuration, audit record), `THREAT_MODEL.md`, `PEER_REVIEW_GUIDE.md`, `CROSS_REFERENCE.md` and `CITATION.cff`. The statements "railgate does not verify signed gatekeeper responses", "a replay store is not added in this release" and "the production HTTP client is a deployment extension point" no longer hold and are replaced.

## 1.6.0 (2026-10-08)

### Security

- **No TLS on railgate's own listener.** `/api/v1/**` is authenticated with HTTP Basic, and the shipped configuration listened on plain HTTP, so the credentials and the settlement verdicts travelled in clear. `ListenerTlsGuard` now refuses to start without `server.ssl` key material (a bundle, a key store or a certificate); `railgate.server.allow-insecure-http=true`, set by the `dev` profile, overrides it for a local run and logs a WARN. Tests: `ListenerTlsGuardTest` (6) and `ListenerTlsStartUpTest`, which starts the shipped configuration on a random port: without TLS it fails, with the test certificate the handshake completes.
- **Unbounded request size.** The JSON body had no limit (Spring Boot bounds headers, multipart and form bodies only), the transaction reference had none, and the declared certificate serial and the BICs had none; the audit log retained the transaction reference and the gatekeeper's audit entry id and hash at whatever length they arrived, for up to 10 000 entries. `THREAT_MODEL.md` nevertheless called per-request resource consumption bounded. Now `RequestSizeLimitFilter` (gatekeeper's) caps bodies at `railgate.limits.max-http-request-size` (16 KB), the transaction reference is at most 36 characters (EndToEndId `Max35Text`, UETR 36), the declared serial 128 and the BICs 11, and the audit log keeps at most 128 characters per field (512 for the message). Tests: `RequestSizeLimitFilterTest` (4), an oversized authenticated request answered 413 in `ListenerTlsStartUpTest`, `SettlementRequestValidationTest`, `RailgateAuditLogTest`.
- **Log sanitising covered CR and LF only.** Other control characters (escape sequences, tab, C1 controls such as NEL) and the Unicode line and paragraph separators reached the operator log and the audit snapshot. All are now replaced with a space.

- **Build:** Jackson 3.1.7 and 2.21.7 instead of the 3.1.5 and 2.21.5 that
  Spring Boot 4.1.1 manages (CVE-2026-83557, listed as fixed in 3.1.6 and
  2.21.6); `project.build.outputTimestamp`, so the same commit builds to a
  byte-identical jar (two builds of railgate compared: different hashes
  without it, identical with it); and the OWASP Dependency-Check scan moved
  to the `owasp` profile (`mvn -Powasp verify`), so a build without
  network access or NVD key can run the tests.

### Gatekeeper 1.6.0

- **`CERT_EXPIRED` is passed through.** gatekeeper 1.6.0 answers `CERT_EXPIRED`, with `signatureValid=true`, for a certificate outside its validity period. railgate did not know the code and reported `CERT_NON_COMPLIANT`; the settlement was denied either way. Test: `SettlementOrchestratorTest.anExpiredCertificateIsReportedAsCertExpired`.

### Documentation

- **Refunds of Swish Handel payments are denied.** A refund goes from organisation to private person, so the structural path classifies it as regulated, and it carries no payout signature, so railgate answers `DORA_32_AUDIT_MISSING`. `README.md` now says so, says who writes the pacs.008 (the SIP model's Instructing Party on Swish's mandate, Anvisningar RIX-INST 14.2.2), which pacs.008 fields RIX-INST checks (Table 64), and what would resolve it: a reference to the original payment, checked against settled RIX-INST payments and required by DORA Article 9(2) and 9(3)(c). Not implemented. The javadoc of `RegulatedPaymentDetector` and `SettlementRequest` said organisation-to-private is Swish utbetalning "by definition"; it is utbetalning or a refund. `application.yml` called "SWISH" the code that identifies Swish utbetalning; it is a placeholder, and the configured code must be one only payouts carry.
- `pom.xml` cited `10.5281/zenodo.19930311` and `…396` for hsm and gatekeeper, where every `CITATION.cff` and `README.md` in the three repositories names the concept DOIs `…310` and `…395`. It now does too.

All 24 guard mutants of these changes are killed.

### Tests

- **Mutation testing.** A `pit` profile (`mvn -Ppit test-compile org.pitest:pitest-maven:mutationCoverage`, PIT 1.30.0) runs over every production class and fails below 100 %. First run 147 of 192 killed; now 185 of 185. New tests cover the audit-log cap and log levels, the material-problem log lines (field named, value withheld), the controller's 200/403, a reasonless gatekeeper deny, an unparseable operator serial, a blank instrument code, the 413 body, the counting stream's delegation and Basic authentication outside `/api/v1`. Three redundant constructs whose mutants no test could kill were removed (see `PEER_REVIEW_GUIDE.md`, Mutation testing). 93 tests.

## 1.5.0

**railgate 1.5.0 requires gatekeeper 1.5.0 or later.** Against gatekeeper 1.4.0 it denies every regulated settlement, exactly as railgate 1.4.0 did.

### Contract defect

- **Every regulated settlement was denied against the real gatekeeper.** railgate calls `POST /api/v1/verify` with four fields: `certSerial`, `issuerDn`, `digestHex`, `signatureBase64`. gatekeeper 1.4.0 required a fifth, `signingCertificatePem`, and answered any request without it with `signatureValid=false, reason=MALFORMED_INPUT` — which is every request railgate sends. `MALFORMED_INPUT` was not in railgate's pass-through set, so the orchestrator fell back to the booleans and reported `SIGNATURE_INVALID`. The result was not a degraded service but a closed one: no regulated settlement could be allowed, and every originating bank was told its signature was bad.

  It survived review because no test ever put the two sides together. `GatekeeperClientTest` drives railgate's client against `MockRestServiceServer` and asserts what railgate *sends*, never what gatekeeper *accepts*; `SettlementOrchestratorTest` mocks `GatekeeperClient` outright; gatekeeper's own tests of `/api/v1/verify` supply the PEM. Both suites were green and the contract between them was never exercised. The documentation did not help: `README.md`'s architecture diagram had gatekeeper "look up cert via (certSerial, issuerDn)", a step gatekeeper 1.4.0 did not have, and the "Known limitation" paragraph described the `MALFORMED_INPUT` → `SIGNATURE_INVALID` mapping as an edge case rather than as the outcome of every call.

  The fix is split across the two repositories and the request stays at four fields. gatekeeper 1.5.0 stores the issued certificate at Step 7 confirmation and resolves it from `(certSerial, issuerDn)`, answering `CERT_NOT_FOUND` when nothing matches. railgate 1.5.0 forwards both identifiers in the agreed form — `certSerial` hexadecimal, case-insensitive, optional `0x`, compared numerically; `issuerDn` an RFC 4514 string, compared by `X500Principal` equality — and checks them, together with gatekeeper's `@NotBlank` and `@Size` limits (128, 512, 256 and 4096 characters), before the call. A request that would fail those checks is answered locally with `INVALID_SIGNATURE_MATERIAL` instead of reaching the gatekeeper and coming back as a 400, which railgate would have reported as `NETWORK_ERROR`.

  `GatekeeperClientTest.requestBodyMatchesTheGatekeeperSignatureVerificationRequest` now pins the field names, the value formats and the absence of `signingCertificatePem` and `algorithm`, cross-checked by hand against gatekeeper's `SignatureVerificationRequest`; further tests pin values at and beyond each size limit. This is still a stub-transport test. It pins railgate's half of the contract as gatekeeper's model states it and would not notice a behavioural change on the gatekeeper side. An end-to-end test that runs both services does not exist yet.

- **`PaymentSignature.certSerial` was documented as a decimal serial.** Under the agreed contract it is hexadecimal. A decimal string is also valid hexadecimal and names a different certificate, so a payment-network client that follows the old javadoc produces `CERT_NOT_FOUND`, not an error. The javadoc and `README.md` now state the format; a `PaymentNetworkClient` implementation must supply the serial in hexadecimal.

### Correctness

- **Gatekeeper input errors are no longer reported as a bad signature.** `MALFORMED_INPUT` and `ALGORITHM_NOT_SUPPORTED` are added to the pass-through set. Both arrive with `signatureValid=false` and both describe a request the gatekeeper could not evaluate, not a signature that failed. With them, the pass-through set covers every non-positive reason gatekeeper's `SignatureVerificationResponse` documents. The 1.4.0 README called the remaining conflation a known limitation; it was the defect above.

- **`declaredCertSerial` was accepted and never read.** `SettlementRequest` took the serial the originating bank declares in pacs.008 `RgltryRptg`, and nothing used it. The documentation implied otherwise in three places: the field's javadoc ("May be null — railgate then queries the payment-network operator"), `SettlementDecision`, which told the bank to populate `RgltryRptg` to cure `DORA_32_AUDIT_MISSING`, and `PaymentNetworkClient`, which said the payment-network operator "cannot misreport the signature or cert serial without immediately producing detectable inconsistency". It is now used: when present, it is compared numerically with the operator's serial, and a difference — or a declared value that is not a hexadecimal serial — is denied as `DECLARED_CERT_MISMATCH` and audited, without a gatekeeper call. Absent or blank means no cross-check, and the operator's serial remains the one verified.

- **The gatekeeper reference in the audit record did not identify the gatekeeper's record of the decision.** `THREAT_MODEL.md` said the audit record "references the gatekeeper audit entry". What railgate stored was gatekeeper's `auditEntryId`, which is the approval-registry `verificationId` the verdict was read from: the same value for every settlement against a certificate, shared with the issuance's own audit entries, and `null` on `CERT_NOT_FOUND`. It survived because railgate's tests stub the gatekeeper with arbitrary identifiers (`ENTRY-X`, `AE-1`) and nothing compared them with what gatekeeper puts in the field. gatekeeper 1.5.0 now also returns `auditEntryHashHex`, the hash of the `SETTLEMENT_VERIFY` entry it wrote for the call, and railgate carries it into `SettlementDecision` and `RailgateAuditLog` next to `auditEntryId`. Against an older gatekeeper the field is absent and stays `null`. Tests: `GatekeeperClientTest.readsTheSettlementAuditEntryHashFromTheGatekeeperResponse`, `SettlementOrchestratorTest.gatekeeperSettlementAuditEntryHashIsCarriedIntoTheDecisionAndTheAuditLog`.

### Security

- **Log injection through values that were logged raw.** `THREAT_MODEL.md` stated that upstream values cannot forge lines in the operator's log. Three could: `GatekeeperClient` logged `certSerial` and the transport exception's message unmodified — and that message carries text from the failed exchange — and `RailgateAuditLog` logged and stored the gatekeeper's `auditEntryId` unmodified on every allowed settlement. All three now go through the existing CR/LF sanitiser (`RailgateAuditLog.sanitise`, now public), and the exception text is capped at 512 characters.

- **The documented TLS configuration had no effect.** `README.md` told deployers to configure the gatekeeper truststore and the mTLS client certificate with `spring.ssl.bundle.jks.*`. `GatekeeperClient` built its own `RestTemplate` on a plain `SimpleClientHttpRequestFactory` and never read a bundle, so a bundle configured as documented was ignored, and against a gatekeeper requiring mTLS every call would have failed as `NETWORK_ERROR`. Only the JVM-wide `javax.net.ssl.*` properties worked. New property `railgate.gatekeeper.ssl-bundle` names a Spring Boot SSL bundle; `GatekeeperClient` resolves it at start-up and sets its `SSLContext` on every gatekeeper connection. An unknown bundle name fails start-up, and so does a bundle that sets ciphers or enabled protocols, which `HttpURLConnection` cannot apply. `RestTemplateBuilder` was not used: in Spring Boot 4 it lives in `spring-boot-restclient`, which is not on this project's classpath. The https requirement, the timeouts and the test constructor are unchanged, and without a bundle the connection is configured exactly as in 1.4.0.

### Documentation

- **Transaction-reference reuse.** `README.md` and `PaymentNetworkClient` presented the residual left by the supplied digest as "an assumption about the payment-network operator". It is wider. railgate looks the artefacts up by transaction reference and never records a reference as consumed, so a settlement that reuses the reference of an earlier, genuinely signed payout verifies and is allowed, whoever submits it, the originating bank included. `README.md`, `PaymentNetworkClient` and `THREAT_MODEL.md` now say so. No replay store is added: to be correct it would have to survive restarts, be shared across instances and tell a replay from a legitimate resubmission after a deny, and an in-memory set does none of that.
- `CROSS_REFERENCE.md`: the rows for Art 2 §5.1 FR5, §5.3 STR3, §6.3 and §8.5 said the gatekeeper's hash chain and signed export were not implemented, while GAP item 3 of the same file said the audit log is hash-chained. The gatekeeper code has both (`AppendOnlyFileAuditLog`, `GET /v1/audit/export`); the rows now say so and keep forward security, COSE and RFC 3161 as open. The claim that the file is shipped identically across the three repositories was not true and is removed. The railgate row carries the new test counts.
- `README.md`: the gatekeeper step in the architecture diagram is marked as gatekeeper 1.5.0 or later; new wire-contract table; `DECLARED_CERT_MISMATCH`, `MALFORMED_INPUT` and `ALGORITHM_NOT_SUPPORTED` in the reason-code table; the "Known limitation" paragraph is replaced; transport section and configuration table cover `railgate.gatekeeper.ssl-bundle`; run instructions name `railgate-1.5.0.jar`.
- `CROSS_REFERENCE.md`: the gatekeeper rows on vendor support (Art 1 §4.3, Art 2 §5.2 NFR5), the Step-7 nonce and the approval-registry journal — which is persistent but not tamper-evident — are brought into line with gatekeeper 1.5.0.
- `THREAT_MODEL.md`, `PEER_REVIEW_GUIDE.md`, and the javadoc of `PaymentSignature`, `SettlementRequest`, `SettlementDecision`, `PaymentNetworkClient` and `SettlementOrchestrator` are brought into line with the above.

### API changes

- New reason code `DECLARED_CERT_MISMATCH`. `MALFORMED_INPUT` and `ALGORITHM_NOT_SUPPORTED` now reach the originating bank instead of `SIGNATURE_INVALID`.
- `INVALID_SIGNATURE_MATERIAL` is also returned for a certificate serial that is not hexadecimal or exceeds 128 characters, an issuer DN that is not an RFC 4514 name or exceeds 512 characters, and a signature over 4096 characters.
- `GatekeeperClient`: the `@Autowired` constructor additionally takes the SSL bundle name and an `ObjectProvider<SslBundles>`. The four-argument public constructor is retained and uses no bundle.
- New `PaymentSignature.MAX_CERT_SERIAL_LENGTH` and `PaymentSignature.parseCertSerial(String)`. `RailgateAuditLog.sanitise(String, int)` is public.
- `VerificationResult.auditEntryHashHex` and `SettlementDecision.auditEntryHashHex` added; `RailgateAuditLog.AuditEntry` gains a trailing `gatekeeperAuditEntryHashHex` component, so code constructing the record directly must pass it. The `Settlement ALLOWED` log line adds `gatekeeperEntryHash=`.

### Configuration

- New key `railgate.gatekeeper.ssl-bundle` (default empty).

### Tests

`mvn -B test` runs 62 tests, up from 39: including 2 from the documentation-versus-code review (the `auditEntryHashHex` entry under Correctness) and 4 in `FilePaymentNetworkClientTest` (Local end-to-end support). New: `RailgateAuditLogTest` (1); five cases in `SettlementOrchestratorTest` (gatekeeper `MALFORMED_INPUT` and `ALGORITHM_NOT_SUPPORTED`, declared-serial mismatch, non-hexadecimal declared serial, numerically equal declared serial); eleven in `GatekeeperClientTest` (the contract test, size limits at and beyond the boundary, non-hexadecimal serial, non-RFC 4514 issuer DN, log injection through a transport error, five for the SSL bundle). `forwardsExactlyTheFourDataMinimisedFields` is unchanged.

### Dependencies

- `tomcat.version` 11.0.25 → 11.0.26, which fixes CVE-2026-73581, -75973, -76183, -77756, -77762, -77791, -78383, -78437, -79677, -86248, -86350 and -87022. Boot 4.1.1 still manages 11.0.24.
- `springdoc-openapi-starter-webmvc-ui` 3.1.0 → 3.1.1. springdoc 3.1.1 ships swagger-ui 5.32.14; `org.webjars:swagger-ui` stays pinned, now at 5.32.15.
- `dependency-check-maven` stays at 12.2.2. 13.0.0 is the latest release, but it cannot update its NVD data without an API key (dependency-check/DependencyCheck#8715); the fix is merged for 13.0.1, which has not been released. gatekeeper and hsm stay on 12.2.2 for the same reason, so all three repositories build with `mvn verify` without a key.
- Unchanged: Spring Boot parent 4.1.1, Lombok 1.18.48, `maven-enforcer-plugin` 3.6.3. `maven-compiler-plugin` is not pinned in this POM and stays at the version the parent manages.

### Local end-to-end support

- **`railgate.payment-network.mode=file`.** `InMemoryPaymentNetworkClient` can only be filled from Java code, so a railgate started from its jar answered every regulated settlement with `DORA_32_AUDIT_MISSING` and never called gatekeeper; the settlement leg could not be exercised across real processes. `FilePaymentNetworkClient` reads signature artefacts from a tab-separated file named by `railgate.payment-network.file` (reference, certificate serial, issuer DN, digest, signature), re-read on every lookup. A missing file or malformed line yields no artefacts, so the orchestrator still denies. Not for production. Tests: `FilePaymentNetworkClientTest` (4). Used by the local end-to-end harness in the gatekeeper repository (`gatekeeper/e2e`).

## 1.4.0

Every item below is a defect that was present in 1.3.0. Where a defect had a reason for surviving review, that reason is stated rather than left out.

### Start-up blocker

- **1.3.0 could not start.** `GatekeeperClient` was given a package-private `GatekeeperClient(RestTemplate)` constructor as a test seam, alongside the public `@Value` constructor. Neither carried `@Autowired` and the class has no no-arg constructor, so Spring had two candidates and no way to choose: context refresh failed and the service did not boot.

  The seam and the defect arrived in the same commit. 1.3.0's headline fix was the connect and read timeout on the outbound gatekeeper call — an unresponsive gatekeeper had been blocking the calling thread instead of producing a deny — and `GatekeeperClientTest` was written at the same time to cover it. Adding the seam is what made the constructor ambiguous. **The timeout fix has therefore never executed in a deployed instance.** It was correct, it was tested, and it was unreachable, because the bean it lives on could not be created.

  Nothing caught this, because no test in the repository loaded the Spring context. `SettlementOrchestratorTest` constructs its collaborators with `new` and injects the detector's configuration by reflection; `GatekeeperClientTest` uses the seam and sets the base URL with `ReflectionTestUtils`. Neither reads `application.yml` and neither builds the bean graph, so a green suite said nothing about whether the application starts. `@Autowired` is now on the public constructor, the seam is retained, and `ApplicationContextLoadsTest` boots the real context from the real configuration so that this class of failure surfaces in CI rather than on a host.

### Security

- **A settlement with no party-type classification was passed through with `allow=true`.** `debtorIsOrganization` and `creditorIsPrivatePerson` were `boolean` primitives. A JSON payload that omitted them deserialised to `false, false`, which `RegulatedPaymentDetector` read as a private-to-private transfer — the one shape railgate does not verify. The minimal payload `{"transactionReference": "..."}` therefore produced `NOT_REGULATED`, `allow=true`, without any call to the gatekeeper. Both fields are now `Boolean` with `@NotNull`, so an omission fails validation; a request that reaches the detector without them is treated as regulated; and `SettlementOrchestrator` requires the classification to be present before it will take the pass-through path at all, so the invariant does not depend on the detector alone. `localInstrumentCode` is bounded at `@Size(max = 35)`, the ISO 20022 `Max35Text` length.

- **Local-instrument-code matching was exact and case-sensitive.** `"swish"` and `" SWISH"` did not match the configured `SWISH`. Matching is now case-insensitive and trimmed on both sides.

- **The documented claim that structural derivation "cannot be circumvented by the originating bank" was not true of the code,** and is corrected in `README.md`, `PEER_REVIEW_GUIDE.md`, `CROSS_REFERENCE.md` and the class javadoc. Both party-type flags are metadata: the settlement system derives them from `Dbtr/Id/OrgId` and `Cdtr/Id/PrvtId` and hands them to railgate in `SettlementRequest`. railgate does not receive the pacs.008, does not parse it, and cannot recompute the derivation. What is now true, and is what the documents say, is that the structural path is harder to suppress than the instrument code and that a missing classification is treated as regulated.

- **The gatekeeper base URL must be `https://`.** The default was `http://localhost:8080` and nothing checked the scheme, so a deployment that left the default in place sent the digest, signature and certificate identifiers in clear text and accepted the verdict back the same way. New key `railgate.gatekeeper.allow-insecure-http` (default `false`); a non-`https` URL without it is an `IllegalStateException` at start-up, and with it a WARN at every start-up. The default is now `https://localhost:8443`.

- **`THREAT_MODEL.md` claimed a protection the code does not implement.** It stated that "the gatekeeper's signed response is what the orchestrator allows on" and that "a fraudulent unsigned response cannot mimic it". `POST /api/v1/verify` returns plain JSON; `GatekeeperClient` deserialises `signatureValid` and `compliant` and verifies no signature over them. The gatekeeper signs its receipts, and the settlement-time verdict is not one of them. The Spoofing, Tampering, Denial-of-service and Elevation-of-privilege sections now describe what the code does — including that there is no role model at the railgate side, no certificate pinning and no rate limiting — and the unsigned verdict is written up as a residual with what closing it would require.

- **Cryptographic material is checked before it is forwarded.** `digestHex` must be exactly 128 hexadecimal characters, `signatureBase64` must decode with `Base64.getDecoder()`, and `certSerial` and `issuerDn` must be non-blank. Otherwise the gatekeeper is not called and the result is `signatureValid=false, compliant=false, reason=INVALID_SIGNATURE_MATERIAL`. Malformed artefacts from the payment-network operator previously consumed a supervisory call and came back as `SIGNATURE_INVALID`, which is an accusation against the originating bank for a defect that is not theirs.

- **An unhandled exception no longer produces an HTTP 500 with a body that is not a `SettlementDecision`.** New `SettlementExceptionHandler` (`@RestControllerAdvice`, scoped to `SettlementController`) returns 403 with `allow=false, reasonCode=INTERNAL_ERROR` for anything unhandled and 400 with `allow=false, reasonCode=INVALID_REQUEST` for a validation failure. Neither response carries the exception message, class name or field-level validation detail; the operator's log gets the stack trace. Both outcomes are written to the audit log, because a denied settlement that left no record is indistinguishable afterwards from one that was never submitted.

- **`/api/v1/**` has a security configuration.** `spring-boot-starter-security` was on the classpath with no `SecurityFilterChain` bean, so Boot's default applied to a stateless machine-to-machine JSON API: session-based, CSRF-protected, form login. New `SecurityConfig` gives `/api/v1/**` a stateless, CSRF-exempt, authenticated chain and reproduces the Boot default for everything else. The authentication mechanism is the deployer's choice — HTTP Basic ships, mTLS with `.x509(...)` is what a central-bank deployment should use — and `README.md` documents how to wire it. railgate has no role model: every authenticated caller of `/api/v1/**` can both submit prechecks and read the audit trail. `THREAT_MODEL.md` previously claimed a `SETTLEMENT_RAIL` role at the railgate side that the reference configuration never contained; `SETTLEMENT_RAIL` exists at the gatekeeper.

- **Log injection via `transactionReference` and `message`.** Both come from upstream and both are written to a line-oriented log, so an embedded CR or LF let the writer forge additional log lines in the supervisory record. They are flattened to spaces before the entry is stored or logged, and `message` is capped at 512 characters.

### Correctness

- **`CERT_NOT_FOUND` is reported as `CERT_NOT_FOUND`.** `reasonCodeFor` derived the code from `signatureValid` and `compliant`, testing only for `NETWORK_ERROR` before that. A gatekeeper answer of `CERT_NOT_FOUND` — the certificate matches no audit entry, i.e. issuance was circumvented, which is the case the whole triad exists to detect — arrived at the originating bank as `SIGNATURE_INVALID`. The gatekeeper's `reason` is now read first and passed through when it is one of `CERT_NOT_FOUND`, `CERT_NON_COMPLIANT`, `SIGNATURE_INVALID`, `NETWORK_ERROR` or railgate's own `INVALID_SIGNATURE_MATERIAL`; anything else falls back to the boolean derivation.

  `INVALID_SIGNATURE_MATERIAL` is in that set although it is not a gatekeeper value: it is produced by `GatekeeperClient` before any call, and mapping it to `SIGNATURE_INVALID` would reintroduce exactly the conflation the 1.3.0 `NETWORK_ERROR` fix removed.

- **The unreachable `VERIFICATION_FAILED` branch is removed.** `reasonCodeFor` is called only when `!isAllowed()`, so either the signature did not verify or it did and the certificate was not compliant. There is no third case and the branch could not be reached. `VERIFICATION_FAILED` no longer appears in `README.md`'s reason-code table either.

### Observability

- **Audit-log eviction is counted and reported.** The 10 000-entry ring buffer introduced in 1.3.0 discarded its oldest records silently, so a gap in the supervisory record was invisible from the snapshot. Discards are counted, a WARN is emitted once per thousand, and `GET /api/v1/audit/health` returns `{entryCount, maxEntries, evictedCount}`.

### Configuration

- **OpenAPI document and Swagger UI are off unless the `dev` profile is active.** `springdoc.api-docs.enabled` and `springdoc.swagger-ui.enabled` are `false` in every shipped configuration file; the new `application-dev.yml` turns them on for local use. Neither endpoint has a run-time function in this service, and swagger-ui is a third-party JavaScript application whose vulnerabilities (see Dependencies) would otherwise be part of the deployed surface.

- New key `railgate.gatekeeper.allow-insecure-http` (default `false`), set in `application.yml`.
- `railgate.gatekeeper.base-url` default changed from `http://localhost:8080` to `https://localhost:8443`.
- `railgate.gatekeeper.connect-timeout` and `railgate.gatekeeper.read-timeout` existed in 1.3.0 but were undocumented; both are now in the configuration tables in `README.md` and `PEER_REVIEW_GUIDE.md`.

### API changes

- `SettlementRequest.debtorIsOrganization` and `creditorIsPrivatePerson` change from `boolean` to `Boolean` and become `@NotNull`. The JSON property names are unchanged, but a payload that omitted them and previously succeeded now receives 400. Callers must supply both.
- `SettlementRequest.localInstrumentCode` gains `@Size(max = 35)`.
- `GatekeeperClient`'s public constructor takes the base URL and the insecure-HTTP flag in addition to the two timeouts. The base URL moved from an injected field to a constructor argument because the scheme check has to run at start-up rather than on the first settlement.
- New reason codes `INVALID_SIGNATURE_MATERIAL`, `INVALID_REQUEST`, `INTERNAL_ERROR`. `VERIFICATION_FAILED` removed.
- New endpoint `GET /api/v1/audit/health`.
- New `RailgateAuditLog.AuditLogHealth` record, `RailgateAuditLog.health()` and `RailgateAuditLog.getEvictedCount()`.

### Tests

`mvn -B test` runs 39 tests, up from 11. New: `ApplicationContextLoadsTest` (2), `OpenApiExposureDefaultProfileTest` (2), `OpenApiExposureDevProfileTest` (2), `SettlementRequestValidationTest` (4), `SettlementExceptionHandlerTest` (4), seven cases added to `SettlementOrchestratorTest` and seven to `GatekeeperClientTest`. `GatekeeperClientTest.forwardsExactlyTheFourDataMinimisedFields` now uses a 128-character digest, since a short one is rejected before the call.

### Dependencies

- Spring Boot parent 4.1.1 (Spring Framework 7, Spring Security 7), Lombok 1.18.48, springdoc-openapi 3.1.0.
- `org.webjars:swagger-ui` is pinned to 5.32.14. springdoc 3.1.0 ships 5.32.11, which bundles DOMPurify 3.4.12 (CVE-2026-75838). The earlier suppression for DOMPurify 3.3.2 (CVE-2026-41238/41239/41240) no longer matches anything and has been removed from `.owasp-suppressions.xml`; the file is now empty.
- `tomcat.version` is overridden to 11.0.25. Boot 4.1.1 manages 11.0.24, for which OWASP Dependency-Check reports eleven CVEs (CVE-2026-65182, -65183, -65637, -65905, -65927, -66299, -66422, -68525, -68569, -68763, -73180); all are listed as fixed in Tomcat 11.0.25 (2026-08-18). The override is to be removed once the parent manages 11.0.25 or later.
- `dependency-check-maven` stays at 12.2.2. 13.0.0 rejects an absent NVD API key as an invalid key of length 0 (jeremylong/DependencyCheck#8715), and this project is scanned without a key. The `<nvdApiKey>` configuration has been removed for the same reason.

### Documentation

- `README.md`: the architecture diagram's verification step was written in Node.js (`createVerify('sha512WithRSAEncryption')`) for a Java implementation that calls `Signature.getInstance("SHA512withRSA")`. The data-minimisation section listed four fields as everything railgate handles, omitting the debtor and creditor BICs and the two party-type flags that `SettlementRequest` also carries; the section now separates what railgate receives from what it forwards to the supervisor, which is the boundary the claim is actually about. The reason-code table is replaced with the complete reachable set and its HTTP statuses, new sections cover transport and authentication, the configuration table carries the timeouts and the new flag, and the run instructions name `railgate-1.4.0.jar`.
- `PEER_REVIEW_GUIDE.md`: expected test count, the seven-field `SettlementRequest` (documented as four), the extension-point list, the configuration knobs, the reason-code enumeration and the corrected non-circumventability claim.
- `CROSS_REFERENCE.md`: the two `[RG]` rows — corrected non-circumventability claim, updated test counts, and the unsigned gatekeeper verdict noted where the quadruple-triangulation claim is made.
- `THREAT_MODEL.md`: see under Security above.
