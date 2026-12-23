// SPDX-License-Identifier: Apache-2.0
// JDK 27 server of the runtime injection test. It uses the JSSE defaults, so
// jdk.tls.namedGroups from JDK_JAVA_OPTIONS selects the groups.
import java.io.FileInputStream;
import java.security.KeyStore;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

public class Server {
    public static void main(String[] args) throws Exception {
        char[] pw = "changeit".toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(new FileInputStream("/tmp/ks.p12"), pw);
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509");
        kmf.init(ks, pw);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), null, null);
        System.out.println("jdk.tls.namedGroups=" + System.getProperty("jdk.tls.namedGroups"));
        SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(8443);
        while (true) {
            try (SSLSocket s = (SSLSocket) ss.accept()) {
                s.startHandshake();
                System.out.println("handshake " + s.getSession().getProtocol());
            } catch (Exception e) {
                System.out.println("handshake failed: " + e);
            }
        }
    }
}
