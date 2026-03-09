package com.dpi.model;

import java.util.Objects;

public class FiveTuple {
    private final String srcIp;
    private final String dstIp;
    private final int srcPort;
    private final int dstPort;
    private final String protocol;

    public FiveTuple(String srcIp, String dstIp, int srcPort, int dstPort, String protocol) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort;
        this.dstPort = dstPort;
        this.protocol = protocol;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FiveTuple)) return false;
        FiveTuple that = (FiveTuple) o;
        return srcPort == that.srcPort && dstPort == that.dstPort &&
                srcIp.equals(that.srcIp) && dstIp.equals(that.dstIp) &&
                protocol.equals(that.protocol);
    }

    @Override
    public int hashCode() {
        return Objects.hash(srcIp, dstIp, srcPort, dstPort, protocol);
    }

    @Override
    public String toString() {
        return String.format("[%s:%d -> %s:%d | %s]", srcIp, srcPort, dstIp, dstPort, protocol);
    }
}