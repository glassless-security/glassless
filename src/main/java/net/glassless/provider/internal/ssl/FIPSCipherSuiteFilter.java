package net.glassless.provider.internal.ssl;

import net.glassless.provider.FIPSStatus;

final class FIPSCipherSuiteFilter {

   private FIPSCipherSuiteFilter() {
   }

   static String[] filter(String[] suites) {
      return FIPSStatus.filterCipherSuites(suites);
   }

   static boolean isFIPSApproved(String cipherSuite) {
      return FIPSStatus.isFIPSApprovedCipherSuite(cipherSuite);
   }
}
