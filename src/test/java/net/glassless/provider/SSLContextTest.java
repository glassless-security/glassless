package net.glassless.provider;

import static net.glassless.provider.GlaSSLessProvider.PROVIDER_NAME;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.NoSuchAlgorithmException;
import java.security.Security;
import java.util.Arrays;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocketFactory;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

public class SSLContextTest {

   private static GlaSSLessProvider provider;

   @BeforeAll
   public static void setUp() {
      FIPSStatus.clearCache();
      provider = new GlaSSLessProvider();
      Security.addProvider(provider);
   }

   @AfterEach
   public void tearDown() {
      FIPSStatus.clearCache();
   }

   @FunctionalInterface
   interface ThrowingRunnable {
      void run() throws Exception;
   }

   private void withSimulatedFIPSMode(ThrowingRunnable test) throws Exception {
      String original = System.getProperty("glassless.fips.mode");
      try {
         System.setProperty("glassless.fips.mode", "true");
         FIPSStatus.clearCache();

         Security.removeProvider(PROVIDER_NAME);
         GlaSSLessProvider fipsProvider = new GlaSSLessProvider();
         Security.addProvider(fipsProvider);

         test.run();
      } finally {
         if (original != null) {
            System.setProperty("glassless.fips.mode", original);
         } else {
            System.clearProperty("glassless.fips.mode");
         }
         FIPSStatus.clearCache();
         Security.removeProvider(PROVIDER_NAME);
         Security.addProvider(provider);
      }
   }

   private static boolean containsNonFIPS(String[] suites) {
      String[] denied = {
         "CHACHA20", "3DES", "DES_CBC", "DES40", "RC4", "RC2",
         "NULL", "_anon_", "EXPORT", "MD5", "CAMELLIA", "ARIA", "SEED", "IDEA"
      };
      for (String suite : suites) {
         String upper = suite.toUpperCase(java.util.Locale.ROOT);
         for (String pattern : denied) {
            if (upper.contains(pattern)) {
               return true;
            }
         }
      }
      return false;
   }

   @Nested
   @DisplayName("SSLContext Registration Tests")
   class RegistrationTests {

      @Test
      @DisplayName("SSLContext is not registered in non-FIPS mode")
      void testNotRegisteredInNonFIPSMode() throws Exception {
         if (provider.isFIPSMode()) {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            assertNotNull(ctx);
         } else {
            assertThrows(NoSuchAlgorithmException.class,
               () -> SSLContext.getInstance("TLS", PROVIDER_NAME));
         }
      }

      @Test
      @DisplayName("SSLContext TLS is registered in FIPS mode")
      void testTLSRegisteredInFIPSMode() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            assertNotNull(ctx);
         });
      }

      @Test
      @DisplayName("SSLContext TLSv1.3 is registered in FIPS mode")
      void testTLSv13RegisteredInFIPSMode() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLSv1.3", PROVIDER_NAME);
            assertNotNull(ctx);
         });
      }

      @Test
      @DisplayName("SSLContext TLSv1.2 is registered in FIPS mode")
      void testTLSv12RegisteredInFIPSMode() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLSv1.2", PROVIDER_NAME);
            assertNotNull(ctx);
         });
      }
   }

   @Nested
   @DisplayName("SSLEngine Cipher Suite Filtering Tests")
   class SSLEngineCipherSuiteTests {

      @Test
      @DisplayName("SSLEngine enabled cipher suites exclude non-FIPS algorithms")
      void testEnabledCipherSuitesFiltered() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLEngine engine = ctx.createSSLEngine();

            String[] enabled = engine.getEnabledCipherSuites();
            assertTrue(enabled.length > 0, "Should have at least one enabled cipher suite");
            assertFalse(containsNonFIPS(enabled),
               "Enabled cipher suites should not contain non-FIPS algorithms: " +
                  Arrays.toString(enabled));
         });
      }

      @Test
      @DisplayName("SSLEngine supported cipher suites exclude non-FIPS algorithms")
      void testSupportedCipherSuitesFiltered() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLEngine engine = ctx.createSSLEngine();

            String[] supported = engine.getSupportedCipherSuites();
            assertTrue(supported.length > 0, "Should have at least one supported cipher suite");
            assertFalse(containsNonFIPS(supported),
               "Supported cipher suites should not contain non-FIPS algorithms: " +
                  Arrays.toString(supported));
         });
      }

      @Test
      @DisplayName("SSLEngine rejects setting non-FIPS-only cipher suites")
      void testRejectsNonFIPSOnlyCipherSuites() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLEngine engine = ctx.createSSLEngine();

            assertThrows(IllegalArgumentException.class,
               () -> engine.setEnabledCipherSuites(
                  new String[]{"TLS_CHACHA20_POLY1305_SHA256"}));
         });
      }

      @Test
      @DisplayName("SSLEngine silently filters mixed FIPS/non-FIPS cipher suites")
      void testFiltersMixedCipherSuites() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLEngine engine = ctx.createSSLEngine();

            String[] mixed = new String[]{
               "TLS_AES_256_GCM_SHA384",
               "TLS_CHACHA20_POLY1305_SHA256",
               "TLS_AES_128_GCM_SHA256"
            };
            engine.setEnabledCipherSuites(mixed);

            String[] result = engine.getEnabledCipherSuites();
            assertArrayEquals(
               new String[]{"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"},
               result);
         });
      }

      @Test
      @DisplayName("SSLEngine with host/port has filtered cipher suites")
      void testSSLEngineWithHostPort() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLEngine engine = ctx.createSSLEngine("localhost", 8443);

            assertNotNull(engine);
            assertFalse(containsNonFIPS(engine.getEnabledCipherSuites()));
         });
      }
   }

   @Nested
   @DisplayName("SSLParameters Filtering Tests")
   class SSLParametersTests {

      @Test
      @DisplayName("Default SSLParameters have filtered cipher suites")
      void testDefaultSSLParameters() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLParameters params = ctx.getDefaultSSLParameters();

            assertFalse(containsNonFIPS(params.getCipherSuites()),
               "Default SSLParameters should not contain non-FIPS cipher suites");
         });
      }

      @Test
      @DisplayName("Supported SSLParameters have filtered cipher suites")
      void testSupportedSSLParameters() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLParameters params = ctx.getSupportedSSLParameters();

            assertFalse(containsNonFIPS(params.getCipherSuites()),
               "Supported SSLParameters should not contain non-FIPS cipher suites");
         });
      }

      @Test
      @DisplayName("SSLEngine getSSLParameters returns filtered suites")
      void testEngineGetSSLParameters() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLEngine engine = ctx.createSSLEngine();

            SSLParameters params = engine.getSSLParameters();
            assertFalse(containsNonFIPS(params.getCipherSuites()));
         });
      }

      @Test
      @DisplayName("SSLEngine setSSLParameters filters cipher suites")
      void testEngineSetSSLParameters() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLEngine engine = ctx.createSSLEngine();

            SSLParameters params = new SSLParameters();
            params.setCipherSuites(new String[]{
               "TLS_AES_256_GCM_SHA384",
               "TLS_CHACHA20_POLY1305_SHA256"
            });
            engine.setSSLParameters(params);

            String[] enabled = engine.getEnabledCipherSuites();
            assertArrayEquals(new String[]{"TLS_AES_256_GCM_SHA384"}, enabled);
         });
      }

      @Test
      @DisplayName("SSLEngine setSSLParameters rejects all-non-FIPS suites")
      void testEngineSetSSLParametersRejectsAllNonFIPS() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLEngine engine = ctx.createSSLEngine();

            SSLParameters params = new SSLParameters();
            params.setCipherSuites(new String[]{"TLS_CHACHA20_POLY1305_SHA256"});
            assertThrows(IllegalArgumentException.class,
               () -> engine.setSSLParameters(params));
         });
      }
   }

   @Nested
   @DisplayName("Socket Factory Tests")
   class SocketFactoryTests {

      @Test
      @DisplayName("SSLSocketFactory has filtered default cipher suites")
      void testSocketFactoryDefaultCipherSuites() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLSocketFactory factory = ctx.getSocketFactory();

            String[] defaults = factory.getDefaultCipherSuites();
            assertTrue(defaults.length > 0);
            assertFalse(containsNonFIPS(defaults),
               "SSLSocketFactory default cipher suites should not contain non-FIPS algorithms");
         });
      }

      @Test
      @DisplayName("SSLSocketFactory has filtered supported cipher suites")
      void testSocketFactorySupportedCipherSuites() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLSocketFactory factory = ctx.getSocketFactory();

            String[] supported = factory.getSupportedCipherSuites();
            assertTrue(supported.length > 0);
            assertFalse(containsNonFIPS(supported),
               "SSLSocketFactory supported cipher suites should not contain non-FIPS algorithms");
         });
      }

      @Test
      @DisplayName("SSLServerSocketFactory has filtered default cipher suites")
      void testServerSocketFactoryDefaultCipherSuites() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLServerSocketFactory factory = ctx.getServerSocketFactory();

            String[] defaults = factory.getDefaultCipherSuites();
            assertTrue(defaults.length > 0);
            assertFalse(containsNonFIPS(defaults),
               "SSLServerSocketFactory default cipher suites should not contain non-FIPS algorithms");
         });
      }

      @Test
      @DisplayName("SSLServerSocketFactory has filtered supported cipher suites")
      void testServerSocketFactorySupportedCipherSuites() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLServerSocketFactory factory = ctx.getServerSocketFactory();

            String[] supported = factory.getSupportedCipherSuites();
            assertTrue(supported.length > 0);
            assertFalse(containsNonFIPS(supported),
               "SSLServerSocketFactory supported cipher suites should not contain non-FIPS algorithms");
         });
      }
   }

   @Nested
   @DisplayName("FIPS Cipher Suite Content Tests")
   class FIPSCipherSuiteContentTests {

      @Test
      @DisplayName("FIPS mode allows AES-GCM cipher suites")
      void testAllowsAESGCM() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLEngine engine = ctx.createSSLEngine();

            String[] supported = engine.getSupportedCipherSuites();
            boolean hasAES128GCM = Arrays.stream(supported)
               .anyMatch(s -> s.contains("AES_128_GCM"));
            boolean hasAES256GCM = Arrays.stream(supported)
               .anyMatch(s -> s.contains("AES_256_GCM"));

            assertTrue(hasAES128GCM, "Should support AES-128-GCM");
            assertTrue(hasAES256GCM, "Should support AES-256-GCM");
         });
      }

      @Test
      @DisplayName("FIPS mode excludes ChaCha20-Poly1305")
      void testExcludesChaCha20() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLS", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLEngine engine = ctx.createSSLEngine();

            String[] supported = engine.getSupportedCipherSuites();
            boolean hasChacha = Arrays.stream(supported)
               .anyMatch(s -> s.contains("CHACHA20"));

            assertFalse(hasChacha, "Should not support ChaCha20-Poly1305");
         });
      }

      @Test
      @DisplayName("TLSv1.3 context only has FIPS-approved TLS 1.3 suites")
      void testTLS13OnlyFIPSSuites() throws Exception {
         withSimulatedFIPSMode(() -> {
            SSLContext ctx = SSLContext.getInstance("TLSv1.3", PROVIDER_NAME);
            ctx.init(null, null, null);
            SSLEngine engine = ctx.createSSLEngine();

            String[] enabled = engine.getEnabledCipherSuites();
            assertTrue(enabled.length > 0);
            assertFalse(containsNonFIPS(enabled));

            for (String suite : enabled) {
               assertTrue(suite.startsWith("TLS_"),
                  "TLS 1.3 suites should start with TLS_: " + suite);
            }
         });
      }
   }
}
