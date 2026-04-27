package com.example;

public class HelloWorld {

    public static void main(String[] args) {
        String input = args.length > 0 ? args[0] : "demo";
        try {
            SastTraps.runForAudit(input);
        } catch (Exception e) {
            System.out.println("Hello, World! (SAST demo paths skipped: " + e.getMessage() + ")");
        }
    }
}
