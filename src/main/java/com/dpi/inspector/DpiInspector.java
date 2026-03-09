package com.dpi.inspector;

import com.dpi.filter.TrafficFilter;
import com.dpi.model.FiveTuple;
import com.dpi.parser.PacketParser;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;

public class DpiInspector implements Runnable {
    private final Packet packet;
    private final TrafficFilter filter;

    public DpiInspector(Packet packet, TrafficFilter filter) {
        this.packet = packet;
        this.filter = filter;
    }

    @Override
    public void run() {

        FiveTuple tuple = PacketParser.parse(packet);


        if (packet.contains(TcpPacket.class)) {
            TcpPacket tcp = packet.get(TcpPacket.class);
            if (tcp.getPayload() != null) {
                String sni = extractSNI(tcp.getPayload().getRawData());

                if (sni != null) {
                    if (filter.isBlocked(sni)) {

                        System.err.println("❌ [THREAD-" + Thread.currentThread().getId() + "] BLOCK: " + sni + " | Connection: " + tuple);
                    } else {
                        System.out.println("✅ [THREAD-" + Thread.currentThread().getId() + "] ALLOW: " + sni);
                    }
                }
            }
        }
    }

    private String extractSNI(byte[] data) {
        try {
            String raw = new String(data, "ISO-8859-1");
            for (int i = 0; i < data.length - 10; i++) {
                if (data[i] == 0x00 && data[i+1] == 0x00 && data[i+2] > 0x03) {
                    int len = data[i+2];
                    if (i + 3 + len <= data.length) {
                        String domain = raw.substring(i + 3, i + 3 + len);
                        if (domain.matches("^[a-zA-Z0-9.-]+$") && domain.contains(".")) return domain;
                    }
                }
            }
        } catch (Exception e) {}
        return null;
    }
}