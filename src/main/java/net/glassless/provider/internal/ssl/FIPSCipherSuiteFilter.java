package net.glassless.provider.internal.ssl;

import java.util.Arrays;
import java.util.Locale;

final class FIPSCipherSuiteFilter {

   private static final String[] DENIED_PATTERNS = {
      "CHACHA20",
      "3DES",
      "DES_CBC",
      "DES40",
      "RC4",
      "RC2",
      "NULL",
      "_anon_",
      "EXPORT",
      "MD5",
      "CAMELLIA",
      "ARIA",
      "SEED",
      "IDEA",
   };

   private FIPSCipherSuiteFilter() {
   }

   static String[] filter(String[] suites) {
      if (suites == null) {
         return null;
      }
      return Arrays.stream(suites)
         .filter(FIPSCipherSuiteFilter::isFIPSApproved)
         .toArray(String[]::new);
   }

   static boolean isFIPSApproved(String cipherSuite) {
      String upper = cipherSuite.toUpperCase(Locale.ROOT);
      for (String pattern : DENIED_PATTERNS) {
         if (upper.contains(pattern)) {
            return false;
         }
      }
      return true;
   }
}
