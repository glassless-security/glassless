package net.glassless.provider.internal.ssl;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.function.BiFunction;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;

class FIPSSSLEngine extends SSLEngine {

   private final SSLEngine delegate;

   FIPSSSLEngine(SSLEngine delegate) {
      super(delegate.getPeerHost(), delegate.getPeerPort());
      this.delegate = delegate;
      delegate.setEnabledCipherSuites(
         FIPSCipherSuiteFilter.filter(delegate.getEnabledCipherSuites()));
   }

   @Override
   public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst)
         throws SSLException {
      return delegate.wrap(srcs, offset, length, dst);
   }

   @Override
   public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length)
         throws SSLException {
      return delegate.unwrap(src, dsts, offset, length);
   }

   @Override
   public void beginHandshake() throws SSLException {
      delegate.beginHandshake();
   }

   @Override
   public void closeInbound() throws SSLException {
      delegate.closeInbound();
   }

   @Override
   public void closeOutbound() {
      delegate.closeOutbound();
   }

   @Override
   public Runnable getDelegatedTask() {
      return delegate.getDelegatedTask();
   }

   @Override
   public String[] getEnabledCipherSuites() {
      return FIPSCipherSuiteFilter.filter(delegate.getEnabledCipherSuites());
   }

   @Override
   public String[] getEnabledProtocols() {
      return delegate.getEnabledProtocols();
   }

   @Override
   public SSLEngineResult.HandshakeStatus getHandshakeStatus() {
      return delegate.getHandshakeStatus();
   }

   @Override
   public boolean getNeedClientAuth() {
      return delegate.getNeedClientAuth();
   }

   @Override
   public SSLSession getSession() {
      return delegate.getSession();
   }

   @Override
   public SSLSession getHandshakeSession() {
      return delegate.getHandshakeSession();
   }

   @Override
   public String[] getSupportedCipherSuites() {
      return FIPSCipherSuiteFilter.filter(delegate.getSupportedCipherSuites());
   }

   @Override
   public String[] getSupportedProtocols() {
      return delegate.getSupportedProtocols();
   }

   @Override
   public boolean getUseClientMode() {
      return delegate.getUseClientMode();
   }

   @Override
   public boolean getWantClientAuth() {
      return delegate.getWantClientAuth();
   }

   @Override
   public boolean isInboundDone() {
      return delegate.isInboundDone();
   }

   @Override
   public boolean isOutboundDone() {
      return delegate.isOutboundDone();
   }

   @Override
   public void setEnabledCipherSuites(String[] suites) {
      String[] filtered = FIPSCipherSuiteFilter.filter(suites);
      if (filtered.length == 0) {
         throw new IllegalArgumentException(
            "None of the specified cipher suites are FIPS-approved");
      }
      delegate.setEnabledCipherSuites(filtered);
   }

   @Override
   public void setEnabledProtocols(String[] protocols) {
      delegate.setEnabledProtocols(protocols);
   }

   @Override
   public void setNeedClientAuth(boolean need) {
      delegate.setNeedClientAuth(need);
   }

   @Override
   public void setUseClientMode(boolean mode) {
      delegate.setUseClientMode(mode);
   }

   @Override
   public void setWantClientAuth(boolean want) {
      delegate.setWantClientAuth(want);
   }

   @Override
   public void setEnableSessionCreation(boolean flag) {
      delegate.setEnableSessionCreation(flag);
   }

   @Override
   public boolean getEnableSessionCreation() {
      return delegate.getEnableSessionCreation();
   }

   @Override
   public SSLParameters getSSLParameters() {
      SSLParameters params = delegate.getSSLParameters();
      params.setCipherSuites(FIPSCipherSuiteFilter.filter(params.getCipherSuites()));
      return params;
   }

   @Override
   public void setSSLParameters(SSLParameters params) {
      if (params.getCipherSuites() != null) {
         String[] filtered = FIPSCipherSuiteFilter.filter(params.getCipherSuites());
         if (filtered.length == 0) {
            throw new IllegalArgumentException(
               "None of the specified cipher suites are FIPS-approved");
         }
         params.setCipherSuites(filtered);
      }
      delegate.setSSLParameters(params);
   }

   @Override
   public String getApplicationProtocol() {
      return delegate.getApplicationProtocol();
   }

   @Override
   public String getHandshakeApplicationProtocol() {
      return delegate.getHandshakeApplicationProtocol();
   }

   @Override
   public void setHandshakeApplicationProtocolSelector(
         BiFunction<SSLEngine, List<String>, String> selector) {
      delegate.setHandshakeApplicationProtocolSelector(selector);
   }

   @Override
   public BiFunction<SSLEngine, List<String>, String> getHandshakeApplicationProtocolSelector() {
      return delegate.getHandshakeApplicationProtocolSelector();
   }
}
