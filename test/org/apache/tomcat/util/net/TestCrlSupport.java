/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.File;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import javax.net.ssl.SSLException;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.core.AprLifecycleListener;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.jni.Library;
import org.apache.tomcat.util.buf.ByteChunk;

@RunWith(Parameterized.class)
public class TestCrlSupport extends TomcatBaseTest {

    private static final Boolean[] booleans = new Boolean[] { Boolean.FALSE, Boolean.TRUE };

    @Parameters(name = "{0} with OpenSSL trust {2}, revoked cert {4}, CRL {5}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        for (Boolean clientCertificateIsRevoked : booleans) {
            for (Boolean crlIsPopulated : booleans) {
                parameterSets.add(new Object[] { "JSSE", Boolean.FALSE, Boolean.FALSE,
                        "org.apache.tomcat.util.net.jsse.JSSEImplementation", clientCertificateIsRevoked, crlIsPopulated});
                parameterSets.add(new Object[] { "OpenSSL", Boolean.TRUE, Boolean.TRUE,
                        "org.apache.tomcat.util.net.openssl.OpenSSLImplementation", clientCertificateIsRevoked, crlIsPopulated });
                parameterSets.add(new Object[] { "OpenSSL", Boolean.TRUE, Boolean.FALSE,
                        "org.apache.tomcat.util.net.openssl.OpenSSLImplementation", clientCertificateIsRevoked, crlIsPopulated });
            }
        }

        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSL;

    @Parameter(2)
    public boolean useOpenSSLTrust;

    @Parameter(3)
    public String sslImplementationName;

    @Parameter(4)
    public boolean clientCertificateIsRevoked;

    @Parameter(5)
    public boolean crlIsPopulated;


    @Override
    public void setUp() throws Exception {
        super.setUp();
        Tomcat tomcat = getTomcatInstance();
        TesterSupport.configureSSLImplementation(tomcat, sslImplementationName, useOpenSSL);
        if (useOpenSSL) {
            assumeTomcatNativeSupportsCrl();
        }
        if (tomcat.getConnector().getProtocolHandlerClassName().contains("Apr")) {
            // The 8.5.27 APR connector only supports the OpenSSL trust configuration
            Assume.assumeTrue("With APR, only run with OpenSSL trust", useOpenSSLTrust);
        }
        TesterSupport.configureClientCertContext(tomcat, useOpenSSLTrust, TesterSupport.CLIENT_JKS, TesterSupport.CLIENT_CRL_JKS);
        if (useOpenSSL) {
            /*
             * The 8.5.27 OpenSSL engine does not obtain the client certificate
             * when CLIENT-CERT authentication triggers a renegotiation, so
             * request it during the initial handshake instead.
             */
            tomcat.getConnector().findSslHostConfigs()[0].setCertificateVerification("required");
        }
        // Configure the CRL
        if (crlIsPopulated) {
            tomcat.getConnector().findSslHostConfigs()[0].setCertificateRevocationListFile(
                    new File(TesterSupport.POPULATED_CRL).getAbsolutePath());
        } else {
            tomcat.getConnector().findSslHostConfigs()[0].setCertificateRevocationListFile(
                    new File(TesterSupport.EMPTY_CRL).getAbsolutePath());
        }
    }


    @Test
    public void testCrlClient() throws Exception {
        if (clientCertificateIsRevoked) {
            TesterSupport.configureClientSsl(TesterSupport.CLIENT_CRL_JKS);
        } else {
            TesterSupport.configureClientSsl(TesterSupport.CLIENT_JKS);
        }

        getTomcatInstance().start();

        // Protected resource
        String body;
        try {
            ByteChunk res = getUrl("https://localhost:" + getPort() + "/protected");
            body = res.toString();
        } catch (SSLException | SocketException e) {
            // May be observed when client certificate is rejected
            body = "FAILED";
        }

        if (!clientCertificateIsRevoked || !crlIsPopulated) {
            Assert.assertEquals("OK-" + TesterSupport.ROLE, body);
        } else {
            Assert.assertFalse(body, body.startsWith("OK-"));
        }
    }


    /*
     * Tomcat Native versions before 1.2.22 crash the JVM on Connector start
     * when a certificate revocation file or path is configured for OpenSSL
     * (https://bz.apache.org/bugzilla/show_bug.cgi?id=63500) so CRL support
     * can only be tested with OpenSSL when a fixed version is available.
     */
    private static void assumeTomcatNativeSupportsCrl() {
        Assume.assumeTrue("Tomcat Native is not available", AprLifecycleListener.isAprAvailable());
        int version = Library.TCN_MAJOR_VERSION * 10000 + Library.TCN_MINOR_VERSION * 100 +
                Library.TCN_PATCH_VERSION;
        Assume.assumeTrue("Tomcat Native " + Library.TCN_MAJOR_VERSION + "." + Library.TCN_MINOR_VERSION +
                "." + Library.TCN_PATCH_VERSION + " crashes when a CRL is configured (BZ 63500)",
                version >= 10222);
    }
}
