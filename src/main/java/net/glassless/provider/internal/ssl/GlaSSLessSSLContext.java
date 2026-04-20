package net.glassless.provider.internal.ssl;

import java.security.KeyManagementException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;

public class GlaSSLessSSLContext extends SSLContextSpi {

   private final String protocol;
   private SSLContext delegate;

   protected GlaSSLessSSLContext(String protocol) {
      this.protocol = protocol;
   }

   @Override
   protected void engineInit(KeyManager[] km, TrustManager[] tm, SecureRandom sr)
         throws KeyManagementException {
      try {
         delegate = SSLContext.getInstance(protocol, "SunJSSE");
         delegate.init(km, tm, sr);
      } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
         throw new KeyManagementException("Failed to initialize delegate SSLContext", e);
      }
   }

   @Override
   protected SSLEngine engineCreateSSLEngine() {
      return new FIPSSSLEngine(delegate.createSSLEngine());
   }

   @Override
   protected SSLEngine engineCreateSSLEngine(String host, int port) {
      return new FIPSSSLEngine(delegate.createSSLEngine(host, port));
   }

   @Override
   protected SSLSocketFactory engineGetSocketFactory() {
      return new FIPSSSLSocketFactory(delegate.getSocketFactory());
   }

   @Override
   protected SSLServerSocketFactory engineGetServerSocketFactory() {
      return new FIPSSSLServerSocketFactory(delegate.getServerSocketFactory());
   }

   @Override
   protected SSLSessionContext engineGetClientSessionContext() {
      return delegate.getClientSessionContext();
   }

   @Override
   protected SSLSessionContext engineGetServerSessionContext() {
      return delegate.getServerSessionContext();
   }

   @Override
   protected SSLParameters engineGetDefaultSSLParameters() {
      SSLParameters params = delegate.getDefaultSSLParameters();
      params.setCipherSuites(FIPSCipherSuiteFilter.filter(params.getCipherSuites()));
      return params;
   }

   @Override
   protected SSLParameters engineGetSupportedSSLParameters() {
      SSLParameters params = delegate.getSupportedSSLParameters();
      params.setCipherSuites(FIPSCipherSuiteFilter.filter(params.getCipherSuites()));
      return params;
   }

   public static class TLS extends GlaSSLessSSLContext {
      public TLS() {
         super("TLS");
      }
   }

   public static class TLSv13 extends GlaSSLessSSLContext {
      public TLSv13() {
         super("TLSv1.3");
      }
   }

   public static class TLSv12 extends GlaSSLessSSLContext {
      public TLSv12() {
         super("TLSv1.2");
      }
   }
}
