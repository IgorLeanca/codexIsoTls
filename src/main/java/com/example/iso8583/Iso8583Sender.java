package com.example.iso8583;

import java.io.IOException;

public class Iso8583Sender {
    // Replace the value below with the ISO 8583 message to send, encoded as hexadecimal characters.
    private static final String HEX_MESSAGE =
            "3030303030303030303030303030303030303030303030303030303030303030";

    public static void main(String[] args) {
        try {
            Iso8583Client client = createClientFromArgs(args);
            client.sendHexMessage(HEX_MESSAGE);
        } catch (IllegalArgumentException e) {
            System.err.println("Invalid hex message: " + e.getMessage());
            System.exit(1);
        } catch (IOException e) {
            System.err.println("I/O error: " + e.getMessage());
            System.exit(1);
        }
    }

    private static Iso8583Client createClientFromArgs(String[] args) {
        boolean useTls = Iso8583Client.DEFAULT_USE_TLS;
        boolean useProxy = Iso8583Client.DEFAULT_USE_PROXY;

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

        return new Iso8583Client(useTls, useProxy);
    }

    private static void printUsageAndExit() {
        System.out.println("Usage: java -jar iso8583-sender.jar [options]\n"
                + "Options:\n"
                + "  --use-tls            Force TLS mode (default).\n"
                + "  --no-tls             Disable TLS and use plain TCP.\n"
                + "  --use-proxy          Route the connection through the configured proxy (default).\n"
                + "  --no-proxy           Disable proxy usage and connect directly.\n"
                + "  --help               Show this help message.");
        System.exit(0);
    }
}
