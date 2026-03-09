package com.dpi.filter;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class TrafficFilter {

    private static final Map<String, Integer> blockStats = new ConcurrentHashMap<>();

    private static final Set<String> BLACKLIST = new HashSet<>(Arrays.asList(
            "facebook.com", "instagram.com", "doubleclick.net", "adnxs.net", "trkn.us", "mgid.com", "perplexity.ai" // Testing ke liye perplexity dala hai
    ));

    public boolean isBlocked(String domain) {
        if (domain == null) return false;

        for (String b : BLACKLIST) {
            if (domain.contains(b)) {

                blockStats.put(b, blockStats.getOrDefault(b, 0) + 1);

                logToFile(domain);
                return true;
            }
        }
        return false;
    }

    private synchronized void logToFile(String domain) {

        try (FileWriter fw = new FileWriter("security_logs.txt", true);
             PrintWriter pw = new PrintWriter(fw)) {
            pw.println(LocalDateTime.now() + " - BLOCKED: " + domain);
            pw.flush();
        } catch (Exception e) {
            System.err.println("File logging error: " + e.getMessage());
        }
    }

    public static void printFinalSummary() {
        System.out.println("\n\n--- 📊 FINAL SECURITY SUMMARY ---");
        if (blockStats.isEmpty()) {
            System.out.println("No threats detected in this session.");
        } else {

            blockStats.forEach((site, count) ->
                    System.out.println("Target: " + site + " | Blocked Hits: " + count));
        }
        System.out.println("---------------------------------");
    }
}