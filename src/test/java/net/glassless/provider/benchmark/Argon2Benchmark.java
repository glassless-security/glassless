package net.glassless.provider.benchmark;

import static net.glassless.provider.GlaSSLessProvider.PROVIDER_NAME;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.Security;
import java.util.concurrent.TimeUnit;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

import net.glassless.provider.GlaSSLessProvider;
import net.glassless.provider.internal.OpenSSLCrypto;
import net.glassless.provider.internal.secretkeyfactory.Argon2KeySpec;

/**
 * JMH benchmarks for Argon2 key derivation comparing GlaSSLess (OpenSSL 3.2+)
 * with BouncyCastle.
 *
 * <p>Argon2 is not available in the JDK or BouncyCastle FIPS. This benchmark uses
 * bcprov-jdk18on (non-FIPS) for comparison, which conflicts with bc-fips due to
 * shared package signatures. Use the {@code benchmarks-kdf} profile which swaps
 * bc-fips for bcprov-jdk18on:
 *
 * <pre>mvn test -Pbenchmarks-kdf</pre>
 */
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.SECONDS)
@State(Scope.Benchmark)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgs = {"--enable-native-access=ALL-UNNAMED"})
public class Argon2Benchmark {

   @Param({"Argon2id", "Argon2i", "Argon2d"})
   private String algorithm;

   @Param({"65536"})
   private int memoryKB;

   // GlaSSLess (OpenSSL) state
   private SecretKeyFactory glasslessSkf;
   private Argon2KeySpec glasslessSpec;
   private boolean glasslessAvailable;

   // BouncyCastle state
   private Argon2Parameters bcParams;
   private byte[] bcPassword;

   private static final int ITERATIONS = 3;
   private static final int PARALLELISM = 4;
   private static final int KEY_LENGTH_BITS = 256;
   private static final int KEY_LENGTH_BYTES = KEY_LENGTH_BITS / 8;

   @Setup(Level.Trial)
   public void setup() throws Exception {
      Security.addProvider(new GlaSSLessProvider());

      byte[] salt = new byte[16];
      new SecureRandom().nextBytes(salt);
      char[] password = "benchmark-password".toCharArray();

      // Setup GlaSSLess (requires OpenSSL 3.2+)
      String opensslName = algorithm.toUpperCase(java.util.Locale.ROOT);
      glasslessAvailable = OpenSSLCrypto.isAlgorithmAvailable("KDF", opensslName);

      if (glasslessAvailable) {
         glasslessSkf = SecretKeyFactory.getInstance(algorithm, PROVIDER_NAME);
         glasslessSpec = new Argon2KeySpec(password, salt, ITERATIONS, memoryKB, PARALLELISM, KEY_LENGTH_BITS);
      } else {
         System.err.println("GlaSSLess Argon2 not available (requires OpenSSL 3.2+)");
      }

      // Setup BouncyCastle
      int bcArgon2Type = switch (algorithm) {
         case "Argon2i" -> Argon2Parameters.ARGON2_i;
         case "Argon2d" -> Argon2Parameters.ARGON2_d;
         default -> Argon2Parameters.ARGON2_id;
      };
      bcPassword = new String(password).getBytes(StandardCharsets.UTF_8);
      bcParams = new Argon2Parameters.Builder(bcArgon2Type)
         .withSalt(salt)
         .withIterations(ITERATIONS)
         .withMemoryAsKB(memoryKB)
         .withParallelism(PARALLELISM)
         .build();
   }

   @Benchmark
   public SecretKey glasslessArgon2() throws Exception {
      if (!glasslessAvailable) {
         return null;
      }
      return glasslessSkf.generateSecret(glasslessSpec);
   }

   @Benchmark
   public byte[] bouncyCastleArgon2() {
      Argon2BytesGenerator generator = new Argon2BytesGenerator();
      generator.init(bcParams);
      byte[] result = new byte[KEY_LENGTH_BYTES];
      generator.generateBytes(bcPassword, result);
      return result;
   }
}
