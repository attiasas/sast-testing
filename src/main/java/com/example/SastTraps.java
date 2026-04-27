package com.example;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.URL;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.util.Base64;
import java.util.Hashtable;
import java.util.Random;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;

/**
 * Intentional insecure code paths for SAST / scanner demos only.
 * Do not copy patterns into real applications.
 */
public final class SastTraps {

    // CWE-798 style hardcoded credential (SAST may flag the literal)
    @SuppressWarnings("all")
    private static final String ADMIN_API_KEY = "P@ssw0rd123";

    @SuppressWarnings("all")
    private static final String AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    public static void runForAudit(String userInput) throws Exception {
        pathTraversal(userInput);
        commandInjection(userInput);
        sqlInjection(userInput);
        ssrfAndWeakSsl(userInput);
        weakHash(ADMIN_API_KEY);
        prngForSecret();
        unsafeDeserialization(userInput);
        ldapJndi(userInput);
        allowAllHostnames();
        unsafeIpCheck(userInput);
    }

    // CWE-22: path passed into filesystem API without canonicalization
    private static void pathTraversal(String name) throws IOException {
        File base = new File("/var/lib/app/uploads");
        File f = new File(base, name);
        try (InputStream in = new FileInputStream(f)) {
            in.readAllBytes();
        }
    }

    // CWE-78: user-controlled string in shell
    private static void commandInjection(String name) throws IOException, InterruptedException {
        String cmd = "sh -c echo " + name;
        Process p = Runtime.getRuntime().exec(cmd);
        p.waitFor();
    }

    // CWE-89: string-built SQL
    private static void sqlInjection(String name) throws Exception {
        String jdbcUrl = "jdbc:h2:mem:sast" + System.nanoTime() + ";DB_CLOSE_DELAY=-1";
        try (Connection c = DriverManager.getConnection(jdbcUrl)) {
            try (Statement s = c.createStatement()) {
                s.execute("SELECT * FROM data WHERE col = '" + name + "'");
            }
        }
    }

    // CWE-918 + insecure TLS: URL from user, trust all certs
    private static void ssrfAndWeakSsl(String userUrl) throws Exception {
        installTrustAllManager();
        URL u = new URL(userUrl);
        if (!(u.getProtocol().equals("http") || u.getProtocol().equals("https"))) {
            return;
        }
        HttpURLConnection conn = (HttpURLConnection) u.openConnection();
        if (conn instanceof HttpsURLConnection) {
            HttpsURLConnection https = (HttpsURLConnection) conn;
            https.setHostnameVerifier((host, s) -> true);
        }
        try (InputStream in = conn.getInputStream()) {
            in.readAllBytes();
        }
    }

    private static void installTrustAllManager() throws Exception {
        TrustManager[] trustAll = new TrustManager[]{
            new X509TrustManager() {
                @Override
                public void checkClientTrusted(X509Certificate[] c, String a) { }

                @Override
                public void checkServerTrusted(X509Certificate[] c, String a) { }

                @Override
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }
        };
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, trustAll, new SecureRandom());
        HttpsURLConnection.setDefaultSSLSocketFactory(ctx.getSocketFactory());
    }

    // CWE-327: weak / broken hash
    private static void weakHash(String s) throws Exception {
        byte[] d = s.getBytes();
        MessageDigest.getInstance("MD5").digest(d);
        MessageDigest.getInstance("SHA-1").digest(d);
    }

    // CWE-330: not crypto-grade random
    private static void prngForSecret() {
        int token = new Random().nextInt();
        System.out.println("session=" + token);
        byte[] b = new byte[32];
        new Random().nextBytes(b);
    }

    // CWE-502: deserializing from path influenced by user
    private static void unsafeDeserialization(String name) throws IOException, ClassNotFoundException {
        File f = new File("cache", name);
        try (ObjectInputStream oin = new ObjectInputStream(new FileInputStream(f))) {
            oin.readObject();
        }
    }

    // CWE-918: LDAP URL built from user input; often flagged as JNDI/LDAP injection
    private static void ldapJndi(String filterFragment) throws NamingException {
        Hashtable<String, String> env = new Hashtable<>();
        String url = "ldap://corp.example:389/??sub?(" + filterFragment + ")";
        env.put("java.naming.factory.initial", "com.sun.jndi.ldap.LdapCtxFactory");
        env.put("java.naming.provider.url", url);
        new InitialContext(env);
    }

    // CWE-295: allow any hostname (additional sink)
    private static void allowAllHostnames() {
        HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> {
            return true;
        });
    }

    // CWE-20: no validation of IP in sensitive context
    public static void unsafeIpCheck(String userSupplied) throws Exception {
        InetAddress addr = Inet4Address.getByName(userSupplied);
        if (addr.getHostAddress().equals("10.0.0.1")) {
            returnWithSecret();
        }
    }

    private static void returnWithSecret() {
        String t = Base64.getEncoder().encodeToString(AWS_SECRET.getBytes());
        System.out.println("token: " + t);
    }
}
