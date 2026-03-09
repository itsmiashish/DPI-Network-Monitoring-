package com.dpi.parser;

import com.dpi.model.FiveTuple;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;

public class PacketParser {
    public static FiveTuple parse(Packet packet) {
        if (packet.contains(IpV4Packet.class)) {
            IpV4Packet ipV4 = packet.get(IpV4Packet.class);
            String srcIp = ipV4.getHeader().getSrcAddr().getHostAddress();
            String dstIp = ipV4.getHeader().getDstAddr().getHostAddress();
            String proto = ipV4.getHeader().getProtocol().name();

            int srcPort = 0, dstPort = 0;
            if (packet.contains(TcpPacket.class)) {
                TcpPacket tcp = packet.get(TcpPacket.class);
                srcPort = tcp.getHeader().getSrcPort().valueAsInt();
                dstPort = tcp.getHeader().getDstPort().valueAsInt();
            } else if (packet.contains(UdpPacket.class)) {
                UdpPacket udp = packet.get(UdpPacket.class);
                srcPort = udp.getHeader().getSrcPort().valueAsInt();
                dstPort = udp.getHeader().getDstPort().valueAsInt();
            }
            return new FiveTuple(srcIp, dstIp, srcPort, dstPort, proto);
        }
        return null;
    }
}