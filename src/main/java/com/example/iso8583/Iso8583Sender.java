package com.example.iso8583;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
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
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

public class Iso8583Sender {
    private static final String HOST = "hostigor";
    private static final int PORT = 8056;
    // Replace the value below with the ISO 8583 message to send, encoded as hexadecimal characters.
    private static final String HEX_MESSAGE =
            "3030303030303030303030303030303030303030303030303030303030303030";

    /**
     * Toggle between TLS (true) and plain TCP (false) connections. When TLS is disabled the
     * application skips all certificate handling and uses an unencrypted socket.
     */
    private static final boolean DEFAULT_USE_TLS = true;

    /**
     * Toggle whether traffic should be routed through an HTTP CONNECT proxy. When enabled the
     * program tunnels the TCP stream through the proxy before optionally starting the TLS handshake.
     */
    private static final boolean DEFAULT_USE_PROXY = true;

    /** Proxy host used when {@link #USE_PROXY} is enabled. */
    private static final String PROXY_HOST = "12.12.44.3";

    /** Proxy port used when {@link #USE_PROXY} is enabled. */
    private static final int PROXY_PORT = 3128;

    /**
     * PEM-encoded certificates that should be trusted in addition to the default JVM trust store.
     * Leave the array empty to rely solely on the JVM defaults.
     */
    private static final String[] CUSTOM_CA_CERTIFICATES = {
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
                    + "-----END CERTIFICATE-----\n"
    };

    /**
     * Some TLS servers immediately drop the connection when they see an unsupported protocol such as
     * TLS 1.3. Set {@link #ENABLED_PROTOCOLS} to the list of versions that the remote host supports to
     * avoid the "Connection reset" error during the handshake. Leave the array empty to retain the
     * JVM defaults.
     */
    private static final String[] ENABLED_PROTOCOLS = {"TLSv1.2"};

    /**
     * Maximum time to wait for the host to respond after sending the payload, in milliseconds. When
     * the timeout elapses the program logs that no response was received and closes the connection.
     */
    private static final int RESPONSE_TIMEOUT_MILLIS = 10_000;

    private static final AtomicInteger CONNECTION_COUNTER = new AtomicInteger();

    public static void main(String[] args) {
        RuntimeConfig config;
        try {
            config = RuntimeConfig.fromArgs(args);
        } catch (IllegalArgumentException e) {
            System.err.println("Configuration error: " + e.getMessage());
            System.exit(1);
            return;
        }

        try {
            if (config.isForwardingEnabled()) {
                startForwardingServer(config);
                return;
            }

            System.out.println("Step 1: Preparing ISO 8583 payload from configured hex string.");
            byte[] messageBytes = hexToBytes(HEX_MESSAGE);
            System.out.println("Hex payload length: " + messageBytes.length + " bytes.");
            sendMessage(messageBytes, config);
        } catch (IllegalArgumentException e) {
            System.err.println("Invalid hex message: " + e.getMessage());
            System.exit(1);
        } catch (IOException e) {
            System.err.println("I/O error: " + e.getMessage());
            System.exit(1);
        }
    }

    private static void startForwardingServer(RuntimeConfig config) throws IOException {
        Objects.requireNonNull(config.listenPort, "listenPort");

        String label = config.useTls ? "TLS" : "TCP";
        System.out.println("Starting local forwarding server on " + config.listenHost + ":"
                + config.listenPort + " -> " + HOST + ":" + PORT + " using " + label
                + " connection to remote host.");
        if (config.useProxy) {
            System.out.println("Remote connection will be created through proxy " + PROXY_HOST + ":"
                    + PROXY_PORT + ".");
        }

        try (ServerSocket serverSocket = new ServerSocket()) {
            serverSocket.bind(new InetSocketAddress(config.listenHost, config.listenPort));
            System.out.println("Forwarding server is ready. Connect clients to " + config.listenHost + ":"
                    + config.listenPort + " to tunnel traffic to the remote host.");

            while (true) {
                Socket client = serverSocket.accept();
                int connectionId = CONNECTION_COUNTER.incrementAndGet();
                System.out.println("Accepted forwarding connection #" + connectionId + " from "
                        + client.getRemoteSocketAddress() + ".");

                Thread handler = new Thread(() -> handleForwardingConnection(client, config, connectionId),
                        "forward-" + connectionId);
                handler.setDaemon(true);
                handler.start();
            }
        }
    }

    private static void handleForwardingConnection(Socket clientSocket, RuntimeConfig config, int id) {
        try (Socket inbound = clientSocket) {
            Socket outbound = config.useTls ? createSslSocket(config) : createTcpSocket(config);
            try (outbound;
                 InputStream clientIn = inbound.getInputStream();
                 OutputStream clientOut = inbound.getOutputStream();
                 InputStream hostIn = outbound.getInputStream();
                 OutputStream hostOut = outbound.getOutputStream()) {

                Thread upstream = new Thread(() -> forwardStream(clientIn, hostOut,
                        "connection #" + id + " client -> host"));
                Thread downstream = new Thread(() -> forwardStream(hostIn, clientOut,
                        "connection #" + id + " host -> client"));

                upstream.start();
                downstream.start();

                try {
                    upstream.join();
                    downstream.join();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    System.err.println("Forwarding threads interrupted for connection #" + id + ".");
                }
            }
        } catch (IOException e) {
            System.err.println("Forwarding error on connection #" + id + ": " + e.getMessage());
        } finally {
            System.out.println("Forwarding connection #" + id + " closed.");
        }
    }

    private static void forwardStream(InputStream source, OutputStream destination, String directionLabel) {
        byte[] buffer = new byte[4096];
        try {
            int read;
            while ((read = source.read(buffer)) != -1) {
                destination.write(buffer, 0, read);
                destination.flush();
            }
        } catch (IOException e) {
            System.err.println("Stream forwarding error (" + directionLabel + "): " + e.getMessage());
        } finally {
            try {
                destination.flush();
            } catch (IOException ignored) {
                // Ignore flush errors during shutdown.
            }
            try {
                destination.close();
            } catch (IOException ignored) {
                // Destination may already be closed; suppress secondary errors.
            }
        }
    }

    private static void sendMessage(byte[] messageBytes, RuntimeConfig config) throws IOException {
        String connectionLabel = config.useTls ? "TLS" : "TCP";
        if (config.useProxy) {
            System.out.println("Step 2: Establishing " + connectionLabel + " connection to " + HOST + ":"
                    + PORT + " via proxy " + PROXY_HOST + ":" + PROXY_PORT + ".");
        } else {
            System.out.println("Step 2: Establishing " + connectionLabel + " connection to " + HOST + ":"
                    + PORT + ".");
        }

        try (Socket socket = config.useTls ? createSslSocket(config) : createTcpSocket(config);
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
                } else {
                    System.out.println("Step 5: Received " + read + " bytes from host.");
                    System.out.println(bytesToHex(buffer, read));
                }
            } catch (SocketTimeoutException timeout) {
                System.out.println("Step 5: No response received within " + RESPONSE_TIMEOUT_MILLIS
                        + " ms; closing the connection.");
            }
        }
    }

    private static SSLSocket createSslSocket(RuntimeConfig config) throws IOException {
        try {
            SSLSocketFactory factory = createSslSocketFactory();
            Socket baseSocket = createConnectedSocket(config);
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

    private static Socket createTcpSocket(RuntimeConfig config) throws IOException {
        return createConnectedSocket(config);
    }

    private static Socket createConnectedSocket(RuntimeConfig config) throws IOException {
        if (!config.useProxy) {
            return new Socket(HOST, PORT);
        }

        System.out.println("Connecting to proxy " + PROXY_HOST + ":" + PROXY_PORT + "...");
        Socket proxySocket = new Socket(PROXY_HOST, PROXY_PORT);
        establishProxyTunnel(proxySocket);
        return proxySocket;
    }

    private static void establishProxyTunnel(Socket proxySocket) throws IOException {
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

    private static String readProxyResponseLine(InputStream in) throws IOException {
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

    private static void discardProxyHeaders(InputStream in) throws IOException {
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

    private static SSLSocketFactory createSslSocketFactory() throws GeneralSecurityException, IOException {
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

    private static byte[] hexToBytes(String hex) {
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

    private static String bytesToHex(byte[] bytes, int length) {
        StringBuilder sb = new StringBuilder(length * 2);
        for (int i = 0; i < length; i++) {
            sb.append(String.format("%02X", bytes[i] & 0xFF));
        }
        return sb.toString();
    }

    private static void explainIso8583Framing(int payloadLength) {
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

    private static final class RuntimeConfig {
        private final boolean useTls;
        private final boolean useProxy;
        private final String listenHost;
        private final Integer listenPort;

        private RuntimeConfig(boolean useTls, boolean useProxy, String listenHost, Integer listenPort) {
            this.useTls = useTls;
            this.useProxy = useProxy;
            this.listenHost = listenHost;
            this.listenPort = listenPort;
        }

        boolean isForwardingEnabled() {
            return listenPort != null;
        }

        static RuntimeConfig fromArgs(String[] args) {
            boolean useTls = DEFAULT_USE_TLS;
            boolean useProxy = DEFAULT_USE_PROXY;
            String listenHost = "0.0.0.0";
            Integer listenPort = null;

            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                if ("--use-tls".equalsIgnoreCase(arg)) {
                    useTls = true;
                } else if ("--no-tls".equalsIgnoreCase(arg) || "--disable-tls".equalsIgnoreCase(arg)) {
                    useTls = false;
                } else if ("--use-proxy".equalsIgnoreCase(arg)) {
                    useProxy = true;
                } else if ("--no-proxy".equalsIgnoreCase(arg) || "--disable-proxy".equalsIgnoreCase(arg)) {
                    useProxy = false;
                } else if (arg.startsWith("--listen-port=")) {
                    listenPort = parsePort(arg.substring("--listen-port=".length()));
                } else if ("--listen-port".equalsIgnoreCase(arg)) {
                    listenPort = parsePort(nextValue(args, ++i, "--listen-port"));
                } else if (arg.startsWith("--listen-host=")) {
                    listenHost = arg.substring("--listen-host=".length());
                } else if ("--listen-host".equalsIgnoreCase(arg)) {
                    listenHost = nextValue(args, ++i, "--listen-host");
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

            if (listenPort != null) {
                listenHost = listenHost.trim();
                if (listenHost.isEmpty()) {
                    throw new IllegalArgumentException("Listen host must not be empty when port forwarding is enabled");
                }
                System.out.println("Port forwarding mode enabled on " + listenHost + ":" + listenPort + ".");
            }

            return new RuntimeConfig(useTls, useProxy, listenHost, listenPort);
        }

        private static int parsePort(String value) {
            try {
                int port = Integer.parseInt(value);
                if (port <= 0 || port > 65535) {
                    throw new IllegalArgumentException("Port must be between 1 and 65535");
                }
                return port;
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid port value: " + value, e);
            }
        }

        private static String nextValue(String[] args, int index, String optionName) {
            if (index >= args.length) {
                System.err.println(optionName + " requires a value.");
                printUsageAndExit();
            }
            return args[index];
        }

        private static void printUsageAndExit() {
            System.out.println("Usage: java -jar iso8583-sender.jar [options]\n" +
                    "Options:\n" +
                    "  --use-tls               Force TLS mode (default).\n" +
                    "  --no-tls                Disable TLS and use plain TCP.\n" +
                    "  --use-proxy             Route the connection through the configured proxy (default).\n" +
                    "  --no-proxy              Disable proxy usage and connect directly.\n" +
                    "  --listen-port <port>    Start a local forwarding server on the specified port.\n" +
                    "  --listen-host <host>    Host/interface for the forwarding server (default 0.0.0.0).\n" +
                    "  --help                  Show this help message.");
            System.exit(0);
        }
    }
}
