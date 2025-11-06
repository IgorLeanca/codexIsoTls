package com.example.iso8583;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.Objects;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

/**
 * Client capable of sending ISO 8583 messages either over TLS or plain TCP and returning the
 * response as a hexadecimal string.
 */
public class Iso8583Client {
    public static final String HOST = "hostigor";
    public static final int PORT = 8056;
    public static final boolean DEFAULT_USE_TLS = true;
    public static final boolean DEFAULT_USE_PROXY = true;
    public static final String PROXY_HOST = "12.12.44.3";
    public static final int PROXY_PORT = 3128;
    public static final String[] CUSTOM_CA_CERTIFICATES = {
            "-----BEGIN CERTIFICATE-----\n"
                    + "MIIDuDCCAqCgAwIBAgIQDPCOXAgWpa1Cf/DrJxhZ0DANBgkqhkiG9w0BAQUFADBI\n"
                    + "MQswCQYDVQQGEwJVUzEgMB4GA1UEChMXU2VjdXJlVHJ1c3QgQ29ycG9yYXRpb24x\n"
                    + "FzAVBgNVBAMTDlNlY3VyZVRydXN0IENBMB4XDTA2MTEwNzE5MzExOFoXDTI5MTIz\n"
                    + "MTE5NDA1NVowSDELMAkGA1UEBhMCVVMxIDAeBgNVBAoTF1NlY3VyZVRydXN0IENv\n"
                    + "cnBvcmF0aW9uMRcwFQYDVQQDEw5TZWN1cmVUcnVzdCBDQTCCASIwDQYJKoZIhvcN\n"
                    + "AQEBBQADggEPADCCAQoCggEBAKukgeWVzfX2FI7CT8rU4niVWJxB4Q2ZQCQXOZEz\n"
                    + "Zum+4YOvYlyJ0fwkW2Gz4BERQRwdbvC4u/jep4G6pkjGnx29vo6pQT64lO0pGtSO\n"
                    + "0gMdA+9tDWccV9cGrcrI9f4Or2YlSASWC12juhbDCE/RRvgUXPLIXgGZbf2IzIao\n"
                    + "wW8xQmxSPmjL8xk037uHGFaAJsTQ3MBv396gwpEWoGQRS0S8Hvbn+mPeZqx2pHGj\n"
                    + "7DaUaHp3pLHnDi+BeuK1cobvomuL8A/b01k/unK8RCSc43Oz969XL0Imnal0ugBS\n"
                    + "8kvNU3xHCzaFDmapCJcWNFfBZveA4+1wVMeT4C4oFVmHursCAwEAAaOBnTCBmjAT\n"
                    + "BgkrBgEEAYI3FAIEBh4EAEMAQTALBgNVHQ8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB\n"
                    + "/zAdBgNVHQ4EFgQUQjK2FvoE/f5dS3rD/fdMQB1aQ68wNAYDVR0fBC0wKzApoCeg\n"
                    + "JYYjaHR0cDovL2NybC5zZWN1cmV0cnVzdC5jb20vU1RDQS5jcmwwEAYJKwYBBAGC\n"
                    + "NxUBBAMCAQAwDQYJKoZIhvcNAQEFBQADggEBADDtT0rhWDpSclu1pqNlGKa7UTt3\n"
                    + "6Z3q059c4EVlew3KW+JwULKUBRSuSceNQQcSc5R+DCMh/bwQf2AQWnL1mA6s7Ll/\n"
                    + "3XpvXdMc9P+IBWlCqQVxyLesJugutIxq/3HcuLHfmbx8IVQr5Fiiu1cprp6poxkm\n"
                    + "D5kuCLDv/WnPmRoJjeOnnyvJNjR7JLN4TJUXpAYmHrZkUjZfYGfZnMUFdAvnZyPS\n"
                    + "CPyI6a6Lf+Ew9Dd+/cYy2i2eRDAwbO4H3tI0/NL/QPZL9GZGBlSm8jIKYyYwa5vR\n"
                    + "3ItHuuG51WLQoqD0ZwV4KWMabwTW+MZMo5qxN7SN5ShLHZ4swrhovO0C7jE=\n"
                    + "-----END CERTIFICATE-----\n",
    };

    public static final String[] ENABLED_PROTOCOLS = {"TLSv1.2"};
    public static final int RESPONSE_TIMEOUT_MILLIS = 10_000;

    private final Config config;

    public Iso8583Client() {
        this(new Config(DEFAULT_USE_TLS, DEFAULT_USE_PROXY));
    }

    public Iso8583Client(Config config) {
        this.config = Objects.requireNonNull(config, "config");
    }

    /**
     * Sends the provided ISO 8583 message (encoded as hexadecimal characters) to the configured
     * host and returns the response as a hexadecimal string. When no response is received the method
     * returns {@code null}.
     */
    public String sendHexMessage(String hexMessage) throws IOException {
        System.out.println("Step 1: Preparing ISO 8583 payload from provided hex string.");
        byte[] messageBytes = hexToBytes(hexMessage);
        System.out.println("Hex payload length: " + messageBytes.length + " bytes.");
        return sendMessage(messageBytes);
    }

    private String sendMessage(byte[] messageBytes) throws IOException {
        String connectionLabel = config.useTls ? "TLS" : "TCP";
        if (config.useProxy) {
            System.out.println("Step 2: Establishing " + connectionLabel + " connection to " + HOST + ":"
                    + PORT + " via proxy " + PROXY_HOST + ":" + PROXY_PORT + ".");
        } else {
            System.out.println("Step 2: Establishing " + connectionLabel + " connection to " + HOST + ":"
                    + PORT + ".");
        }

        try (Socket socket = config.useTls ? createSslSocket() : createTcpSocket();
             OutputStream out = new BufferedOutputStream(socket.getOutputStream());
             InputStream in = new BufferedInputStream(socket.getInputStream())) {

            if (config.useTls) {
                SSLSocket sslSocket = (SSLSocket) socket;
                SSLSession session = sslSocket.getSession();
                System.out.println(
                        "Connected using " + session.getProtocol() + " / " + session.getCipherSuite());
                byte[] sessionId = session.getId();
                if (sessionId != null && sessionId.length > 0) {
                    System.out.println("TLS session ID: " + bytesToHex(sessionId, sessionId.length));
                }
                try {
                    System.out.println("Authenticated peer principal: " + session.getPeerPrincipal());
                } catch (SSLPeerUnverifiedException e) {
                    System.out.println("Peer principal not verified: " + e.getMessage());
                }
            } else {
                System.out.println("Connected using plain TCP socket (no TLS encryption).");
            }

            socket.setSoTimeout(RESPONSE_TIMEOUT_MILLIS);

            System.out.println("Step 3: Sending " + messageBytes.length
                    + " bytes to host as a raw ISO 8583 message with no length prefix.");
            System.out.println(bytesToHex(messageBytes, messageBytes.length));
            explainIso8583Framing(messageBytes.length);

            out.write(messageBytes);
            out.flush();
            System.out.println("Payload flushed to socket using direct ISO 8583 framing (no header).");

            System.out.println("Step 4: Waiting for host response.");
            byte[] buffer = new byte[1024];
            try {
                int read = in.read(buffer);
                if (read == -1) {
                    System.out.println("Step 5: No response received before the connection closed.");
                    return null;
                } else {
                    System.out.println("Step 5: Received " + read + " bytes from host.");
                    String responseHex = bytesToHex(buffer, read);
                    System.out.println(responseHex);
                    return responseHex;
                }
            } catch (SocketTimeoutException timeout) {
                System.out.println("Step 5: No response received within " + RESPONSE_TIMEOUT_MILLIS
                        + " ms; closing the connection.");
                return null;
            }
        }
    }

    private SSLSocket createSslSocket() throws IOException {
        try {
            SSLSocketFactory factory = createSslSocketFactory();
            Socket baseSocket = createConnectedSocket();
            SSLSocket socket = (SSLSocket) factory.createSocket(baseSocket, HOST, PORT, true);
            if (ENABLED_PROTOCOLS.length > 0) {
                socket.setEnabledProtocols(ENABLED_PROTOCOLS);
            }
            System.out.println("Performing TLS handshake with " + HOST + ":" + PORT + "...");
            socket.startHandshake();
            SSLSession session = socket.getSession();
            System.out.println("TLS handshake completed. Session established with peer host "
                    + session.getPeerHost() + ".");
            try {
                if (session.getPeerCertificates().length > 0
                        && session.getPeerCertificates()[0] instanceof X509Certificate) {
                    X509Certificate leaf = (X509Certificate) session.getPeerCertificates()[0];
                    System.out.println("Peer certificate subject: " + leaf.getSubjectX500Principal());
                    System.out.println("Peer certificate issuer: " + leaf.getIssuerX500Principal());
                }
            } catch (SSLPeerUnverifiedException e) {
                System.out.println("Peer did not present a verifiable certificate: " + e.getMessage());
            }
            return socket;
        } catch (GeneralSecurityException e) {
            throw new IOException("Unable to initialize SSL context", e);
        }
    }

    private Socket createTcpSocket() throws IOException {
        return createConnectedSocket();
    }

    private Socket createConnectedSocket() throws IOException {
        if (!config.useProxy) {
            return new Socket(HOST, PORT);
        }

        System.out.println("Connecting to proxy " + PROXY_HOST + ":" + PROXY_PORT + "...");
        Socket proxySocket = new Socket(PROXY_HOST, PROXY_PORT);
        establishProxyTunnel(proxySocket);
        return proxySocket;
    }

    private void establishProxyTunnel(Socket proxySocket) throws IOException {
        String connectRequest = "CONNECT " + HOST + ":" + PORT + " HTTP/1.1\r\n"
                + "Host: " + HOST + ":" + PORT + "\r\n"
                + "Connection: keep-alive\r\n\r\n";

        OutputStream proxyOut = proxySocket.getOutputStream();
        proxyOut.write(connectRequest.getBytes(StandardCharsets.ISO_8859_1));
        proxyOut.flush();

        InputStream proxyIn = proxySocket.getInputStream();

        String responseLine = readProxyResponseLine(proxyIn);
        if (!(responseLine.startsWith("HTTP/1.1 200") || responseLine.startsWith("HTTP/1.0 200"))) {
            throw new IOException("Proxy CONNECT failed: " + responseLine);
        }

        // Drain the remaining headers until the blank line delimiter so the socket is ready for
        // ISO 8583 payload traffic.
        discardProxyHeaders(proxyIn);
        System.out.println("Proxy tunnel established successfully.");
    }

    private String readProxyResponseLine(InputStream in) throws IOException {
        StringBuilder status = new StringBuilder();
        int previous = -1;
        int current;
        while ((current = in.read()) != -1) {
            if (current == '\n' && previous == '\r') {
                status.setLength(status.length() - 1); // remove carriage return
                break;
            }
            status.append((char) current);
            previous = current;
        }
        if (status.length() == 0) {
            throw new IOException("Empty response from proxy when establishing tunnel");
        }
        return status.toString();
    }

    private void discardProxyHeaders(InputStream in) throws IOException {
        int state = 0;
        int b;
        while ((b = in.read()) != -1) {
            switch (state) {
                case 0:
                case 2:
                    if (b == '\r') {
                        state++;
                    } else {
                        state = 0;
                    }
                    break;
                case 1:
                    if (b == '\n') {
                        state++;
                    } else {
                        state = 0;
                    }
                    break;
                case 3:
                    if (b == '\n') {
                        return;
                    } else {
                        state = 0;
                    }
                    break;
                default:
                    throw new IllegalStateException("Unexpected state while discarding proxy headers");
            }
        }
        throw new IOException("Unexpected end of stream while reading proxy response headers");
    }

    private SSLSocketFactory createSslSocketFactory() throws GeneralSecurityException, IOException {
        if (CUSTOM_CA_CERTIFICATES.length == 0) {
            return (SSLSocketFactory) SSLSocketFactory.getDefault();
        }

        SSLContext context = SSLContext.getInstance("TLS");
        TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(
                TrustManagerFactory.getDefaultAlgorithm());
        KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
        keyStore.load(null, null);

        CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
        System.out.println("Loading custom certificates from embedded configuration.");

        String combinedCertificates = String.join("\n", CUSTOM_CA_CERTIFICATES);
        if (!combinedCertificates.endsWith("\n")) {
            combinedCertificates += "\n";
        }

        byte[] rawCertificates = combinedCertificates.getBytes(StandardCharsets.UTF_8);

        int index = 0;
        try (InputStream certStream = new ByteArrayInputStream(rawCertificates)) {
            Collection<?> certificates = certificateFactory.generateCertificates(certStream);
            for (Object certificate : certificates) {
                if (certificate instanceof X509Certificate) {
                    String alias = "custom-ca-" + index++;
                    keyStore.setCertificateEntry(alias, (X509Certificate) certificate);
                }
            }
        }

        if (index == 0) {
            throw new IOException("No certificates were found in the embedded configuration");
        }

        System.out.println("Loaded " + index + " custom certificate(s) into the trust store.");

        trustManagerFactory.init(keyStore);
        context.init(null, trustManagerFactory.getTrustManagers(), new SecureRandom());
        return context.getSocketFactory();
    }

    static byte[] hexToBytes(String hex) {
        String normalized = hex.replaceAll("\\s+", "");
        if (normalized.length() % 2 != 0) {
            throw new IllegalArgumentException("Hex string must have an even length");
        }

        int length = normalized.length();
        byte[] data = new byte[length / 2];

        for (int i = 0; i < length; i += 2) {
            int high = Character.digit(normalized.charAt(i), 16);
            int low = Character.digit(normalized.charAt(i + 1), 16);
            if (high == -1 || low == -1) {
                throw new IllegalArgumentException("Non-hex character detected at position " + i);
            }
            data[i / 2] = (byte) ((high << 4) + low);
        }

        return data;
    }

    static String bytesToHex(byte[] bytes, int length) {
        StringBuilder sb = new StringBuilder(length * 2);
        for (int i = 0; i < length; i++) {
            sb.append(String.format("%02X", bytes[i] & 0xFF));
        }
        return sb.toString();
    }

    private void explainIso8583Framing(int payloadLength) {
        int highByte = (payloadLength >> 8) & 0xFF;
        int lowByte = payloadLength & 0xFF;
        System.out.println("ISO 8583 payload length: " + payloadLength + " bytes (0x"
                + String.format("%04X", payloadLength) + ").");
        System.out.println("A 2-byte big-endian length header would appear as: "
                + String.format("%02X %02X", highByte, lowByte) + ".");
        System.out.println(
                "Many hosts either expect the sender to prepend that header or insert it themselves."
                        + " For example, a 258-byte payload is advertised as '01 02'.");
    }

    /**
     * Runtime configuration used by both the CLI entry point and programmatic clients.
     */
    public static final class Config {
        final boolean useTls;
        final boolean useProxy;

        public Config(boolean useTls, boolean useProxy) {
            this.useTls = useTls;
            this.useProxy = useProxy;
        }

        public static Config fromArgs(String[] args) {
            boolean useTls = DEFAULT_USE_TLS;
            boolean useProxy = DEFAULT_USE_PROXY;

            for (String arg : args) {
                if ("--use-tls".equalsIgnoreCase(arg)) {
                    useTls = true;
                } else if ("--no-tls".equalsIgnoreCase(arg) || "--disable-tls".equalsIgnoreCase(arg)) {
                    useTls = false;
                } else if ("--use-proxy".equalsIgnoreCase(arg)) {
                    useProxy = true;
                } else if ("--no-proxy".equalsIgnoreCase(arg) || "--disable-proxy".equalsIgnoreCase(arg)) {
                    useProxy = false;
                } else if ("--help".equalsIgnoreCase(arg) || "-h".equalsIgnoreCase(arg)) {
                    printUsageAndExit();
                } else {
                    System.err.println("Unrecognized argument: " + arg);
                    printUsageAndExit();
                }
            }

            if (!useTls) {
                System.out.println("TLS disabled via command line; operating in plain TCP mode.");
            }

            if (!useProxy) {
                System.out.println("Proxy disabled via command line; connecting directly to host.");
            }

            return new Config(useTls, useProxy);
        }

        private static void printUsageAndExit() {
            System.out.println("Usage: java -jar iso8583-sender.jar [options]\n" +
                    "Options:\n" +
                    "  --use-tls            Force TLS mode (default).\n" +
                    "  --no-tls             Disable TLS and use plain TCP.\n" +
                    "  --use-proxy          Route the connection through the configured proxy (default).\n" +
                    "  --no-proxy           Disable proxy usage and connect directly.\n" +
                    "  --help               Show this help message.");
            System.exit(0);
        }
    }
}
