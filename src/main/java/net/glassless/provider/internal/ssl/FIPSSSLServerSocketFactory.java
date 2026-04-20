package net.glassless.provider.internal.ssl;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;

import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;

class FIPSSSLServerSocketFactory extends SSLServerSocketFactory {

   private final SSLServerSocketFactory delegate;

   FIPSSSLServerSocketFactory(SSLServerSocketFactory delegate) {
      this.delegate = delegate;
   }

   private ServerSocket applyFilter(ServerSocket socket) {
      if (socket instanceof SSLServerSocket sslSocket) {
         sslSocket.setEnabledCipherSuites(
            FIPSCipherSuiteFilter.filter(sslSocket.getEnabledCipherSuites()));
      }
      return socket;
   }

   @Override
   public ServerSocket createServerSocket() throws IOException {
      return applyFilter(delegate.createServerSocket());
   }

   @Override
   public ServerSocket createServerSocket(int port) throws IOException {
      return applyFilter(delegate.createServerSocket(port));
   }

   @Override
   public ServerSocket createServerSocket(int port, int backlog) throws IOException {
      return applyFilter(delegate.createServerSocket(port, backlog));
   }

   @Override
   public ServerSocket createServerSocket(int port, int backlog, InetAddress ifAddress)
         throws IOException {
      return applyFilter(delegate.createServerSocket(port, backlog, ifAddress));
   }

   @Override
   public String[] getDefaultCipherSuites() {
      return FIPSCipherSuiteFilter.filter(delegate.getDefaultCipherSuites());
   }

   @Override
   public String[] getSupportedCipherSuites() {
      return FIPSCipherSuiteFilter.filter(delegate.getSupportedCipherSuites());
   }
}
