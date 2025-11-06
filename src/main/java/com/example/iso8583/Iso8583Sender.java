package com.example.iso8583;

import java.io.IOException;

public class Iso8583Sender {
    // Replace the value below with the ISO 8583 message to send, encoded as hexadecimal characters.
    private static final String HEX_MESSAGE =
            "3030303030303030303030303030303030303030303030303030303030303030";

    public static void main(String[] args) {
        try {
            Iso8583Client.Config config = Iso8583Client.Config.fromArgs(args);
            Iso8583Client client = new Iso8583Client(config);
            client.sendHexMessage(HEX_MESSAGE);
        } catch (IllegalArgumentException e) {
            System.err.println("Invalid hex message: " + e.getMessage());
            System.exit(1);
        } catch (IOException e) {
            System.err.println("I/O error: " + e.getMessage());
            System.exit(1);
        }
    }
}
