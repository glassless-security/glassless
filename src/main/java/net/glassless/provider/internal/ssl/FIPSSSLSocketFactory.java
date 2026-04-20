package net.glassless.provider.internal.ssl;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

class FIPSSSLSocketFactory extends SSLSocketFactory {

   private final SSLSocketFactory delegate;

   FIPSSSLSocketFactory(SSLSocketFactory delegate) {
      this.delegate = delegate;
   }

   private Socket applyFilter(Socket socket) {
      if (socket instanceof SSLSocket sslSocket) {
         sslSocket.setEnabledCipherSuites(
            FIPSCipherSuiteFilter.filter(sslSocket.getEnabledCipherSuites()));
      }
      return socket;
   }

   @Override
   public Socket createSocket() throws IOException {
      return applyFilter(delegate.createSocket());
   }

   @Override
   public Socket createSocket(String host, int port) throws IOException {
      return applyFilter(delegate.createSocket(host, port));
   }

   @Override
   public Socket createSocket(String host, int port, InetAddress localHost, int localPort)
         throws IOException {
      return applyFilter(delegate.createSocket(host, port, localHost, localPort));
   }

   @Override
   public Socket createSocket(InetAddress host, int port) throws IOException {
      return applyFilter(delegate.createSocket(host, port));
   }

   @Override
   public Socket createSocket(InetAddress host, int port,
         InetAddress localAddress, int localPort) throws IOException {
      return applyFilter(delegate.createSocket(host, port, localAddress, localPort));
   }

   @Override
   public Socket createSocket(Socket s, String host, int port, boolean autoClose)
         throws IOException {
      return applyFilter(delegate.createSocket(s, host, port, autoClose));
   }

   @Override
   public Socket createSocket(Socket s, InputStream consumed, boolean autoClose)
         throws IOException {
      return applyFilter(delegate.createSocket(s, consumed, autoClose));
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
