// SPDX-License-Identifier: Apache-2.0
// The JSSE peer of the interop matrix, for JDK 11 and later. The groups come from
// jdk.tls.namedGroups. It serves or requests one page and prints what JSSE negotiated.
import java.io.FileInputStream;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

public class Peer {
    /** server|client, address, port, protocol or "", PKCS #12 file or CA file, connections. */
    public static void main(String[] a) throws Exception {
        InetAddress ip = InetAddress.getByName(a[1]);
        int port = Integer.parseInt(a[2]);
        String[] protocols = a[3].isEmpty() ? null : new String[] {a[3]};
        SSLContext ctx = SSLContext.getInstance("TLS");
        if (a[0].equals("server")) {
            char[] pw = "changeit".toCharArray();
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(new FileInputStream(a[4]), pw);
            KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
            kmf.init(ks, pw);
            ctx.init(kmf.getKeyManagers(), null, null);
            check(ctx);
            SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(port, 50, ip);
            if (protocols != null) {
                ss.setEnabledProtocols(protocols);
            }
            while (true) {
                try (SSLSocket s = (SSLSocket) ss.accept()) {
                    s.startHandshake();
                    s.getInputStream().read(new byte[4096]);
                    s.getOutputStream().write("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.US_ASCII));
                    report(s.getSession(), false);
                } catch (Exception e) {
                    System.out.println("handshake failed: " + e);
                }
            }
        }
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        int n = 0;
        try (InputStream in = new FileInputStream(a[4])) {
            for (var c : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                trust.setCertificateEntry("ca" + n++, c);
            }
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
        tmf.init(trust);
        ctx.init(null, tmf.getTrustManagers(), null);
        check(ctx);
        for (int i = 0; i < Integer.parseInt(a[5]); i++) {
            try (SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket()) {
                s.connect(new InetSocketAddress(ip, port), 10_000);
                s.setSoTimeout(10_000);
                if (protocols != null) {
                    s.setEnabledProtocols(protocols);
                }
                s.startHandshake();
                s.getOutputStream().write("GET / HTTP/1.0\r\nHost: server.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                if (s.getInputStream().read() < 0) {
                    throw new Exception("no response");
                }
                report(s.getSession(), true);
            }
        }
    }

    /** JSSE reads the groups at the first handshake. This finds a bad setting before that. */
    static void check(SSLContext ctx) throws Exception {
        SSLEngine e = ctx.createSSLEngine();
        e.setUseClientMode(true);
        e.wrap(ByteBuffer.allocate(0), ByteBuffer.allocate(e.getSession().getPacketBufferSize()));
    }

    static void report(SSLSession s, boolean client) throws Exception {
        String version = s.getProtocol().equals("TLSv1.3") ? "0304" : "0303";
        String cert = client ? s.getPeerCertificates()[0].getPublicKey().getAlgorithm() : "";
        System.out.println("RESULT version=" + version + " cert=" + cert);
    }
}
