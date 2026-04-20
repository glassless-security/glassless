# FIPS TLS Cipher Suite Enforcement Gap

## Problem

GlaSSLess correctly excludes non-FIPS algorithms (ChaCha20, Camellia, ARIA, 3DES,
etc.) from its own JCA provider registration when FIPS mode is detected. However,
this is insufficient to enforce FIPS compliance at the TLS level because:

1. **SunJCE fallback**: GlaSSLess is registered at provider position 1 (highest
   priority), but the built-in SunJCE provider still offers non-FIPS algorithms
   like ChaCha20-Poly1305.

2. **JSSE uses all providers**: When JSSE negotiates cipher suites, it queries ALL
   registered JCA providers. Even though GlaSSLess doesn't offer ChaCha20, JSSE
   finds it via SunJCE and happily negotiates `TLS_CHACHA20_POLY1305_SHA256`.

3. **Adoptium Temurin doesn't integrate with system crypto policies**: Unlike
   RHEL's OpenJDK, Temurin does not read `/etc/crypto-policies` to restrict its
   `java.security` configuration. So setting the system crypto policy to FIPS
   has no effect on SunJCE's algorithm availability.

### Observed behavior

On a FIPS-enabled container (UBI10 with `update-crypto-policies --set FIPS`):
- OpenSSL correctly restricts to FIPS ciphers (no CHACHA20)
- GlaSSLess correctly excludes CHACHA20 from its registration
- But a TLS client requesting `TLS_CHACHA20_POLY1305_SHA256` still succeeds
  because SunJCE provides the cipher implementation to JSSE

## Current workaround

Infinispan Server implements its own FIPS cipher filtering in
`SSLEngineConfiguration.build()` using Elytron's `CipherSuiteSelector` API:
- TLS 1.2: `deleteFully(CipherSuitePredicate.matchEncryption(Encryption.CHACHA20))`
  and similar for Camellia, ARIA, 3DES, etc.
- TLS 1.3: string-level filtering to remove `TLS_CHACHA20_POLY1305_SHA256` from
  the cipher suite names

This works but pushes FIPS enforcement responsibility onto each application.

## Potential improvements

### Option A: SSLContext/SSLEngine wrapper

GlaSSLess could provide an `SSLContext` implementation that wraps the default
JSSE `SSLContext` and filters the cipher suites at the TLS level. When FIPS mode
is active:
- `SSLEngine.setEnabledCipherSuites()` would reject non-FIPS suites
- `SSLContext.getDefaultSSLParameters()` would return only FIPS-approved suites
- `SSLContext.getSupportedSSLParameters()` would exclude non-FIPS suites

This would make FIPS enforcement transparent to applications using standard JSSE.

### Option B: Remove SunJCE non-FIPS algorithms

When FIPS mode is detected, GlaSSLess could programmatically remove non-FIPS
algorithm registrations from SunJCE (via `Security.getProvider("SunJCE")` and
`Provider.remove()`). This is aggressive but effective.

Risks:
- Modifying another provider's registrations is unusual and may break assumptions
- `SunJCE` may be immutable in some JDK configurations
- Other code paths (not TLS) that legitimately need these algorithms would break

### Option C: JSSE interception via custom TrustManagerFactory/KeyManagerFactory

Register custom `TrustManagerFactory` and `KeyManagerFactory` implementations
that produce managers with restricted cipher suites. Less invasive than Option B
but may not cover all JSSE code paths.

### Option D: Documentation-only

Document the gap and recommend that applications using GlaSSLess in FIPS mode
must also configure their TLS stack to restrict cipher suites. Provide utility
methods (e.g., `FIPSStatus.getAllowedTLS13CipherSuites()`,
`FIPSStatus.getDisallowedEncryptions()`) to make this easier.

## Recommendation

Option A (SSLContext wrapper) is the cleanest approach. It keeps the enforcement
in GlaSSLess where it belongs, is transparent to applications, and doesn't
interfere with other providers. It could be registered as a JCA `SSLContext`
provider service so that `SSLContext.getInstance("TLS", "GlaSSLess")` returns a
FIPS-filtered context.

At minimum, Option D (utility methods) should be implemented regardless, so that
applications like Infinispan can use `FIPSStatus` to get the definitive list of
disallowed ciphers rather than maintaining their own.
