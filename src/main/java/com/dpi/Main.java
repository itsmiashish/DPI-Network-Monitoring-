package com.dpi;

import com.dpi.filter.TrafficFilter;
import com.dpi.inspector.DpiInspector;
import org.pcap4j.core.*;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class Main {
    public static void main(String[] args) throws Exception {
        List<PcapNetworkInterface> allDevs = Pcaps.findAllDevs();
        if (allDevs == null || allDevs.isEmpty()) return;

        System.out.println("--- 🛡️ ADVANCED MULTI-THREADED DPI FIREWALL ---");
        for (int i = 0; i < allDevs.size(); i++) {
            System.out.println(i + ": " + allDevs.get(i).getDescription());
        }

        Scanner sc = new Scanner(System.in);
        System.out.print("\nSelect Interface: ");
        int choice = sc.nextInt();
        PcapNetworkInterface nif = allDevs.get(choice);

        PcapHandle handle = nif.openLive(65536, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, 10);

        TrafficFilter filter = new TrafficFilter();
        ExecutorService threadPool = Executors.newFixedThreadPool(10);


        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            TrafficFilter.printFinalSummary();
            threadPool.shutdown();
        }));

        System.out.println("🚀 ENGINE RUNNING... Logs saving to 'security_logs.txt'");

        PacketListener listener = packet -> {
            threadPool.submit(new DpiInspector(packet, filter));
        };

        handle.loop(-1, listener);
        handle.close();
    }
}