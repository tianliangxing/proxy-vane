package io.github.shuangxingtian.proxyvane.vpn;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;

import io.github.shuangxingtian.proxyvane.router.TunnelNetwork;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

final class UpstreamDns {
    private static final byte[] CLOUDFLARE = {1, 1, 1, 1};
    private static final byte[] GOOGLE = {8, 8, 8, 8};

    private UpstreamDns() {
    }

    static List<InetAddress> fallbackServers() {
        try {
            return Arrays.asList(InetAddress.getByAddress(CLOUDFLARE), InetAddress.getByAddress(GOOGLE));
        } catch (UnknownHostException e) {
            throw new AssertionError("Invalid static fallback DNS literal", e);
        }
    }

    /** Extracts non-VPN DNS addresses from LinkProperties, filtering null, loopback, and tunnel addresses. */
    static List<InetAddress> fromLinkProperties(LinkProperties properties) {
        List<InetAddress> servers = new ArrayList<>();
        if (properties == null) {
            return servers;
        }
        List<InetAddress> raw = properties.getDnsServers();
        if (raw == null) {
            return servers;
        }
        for (InetAddress addr : raw) {
            if (addr == null || addr.isLoopbackAddress() || addr.isAnyLocalAddress()) {
                continue;
            }
            String text = addr.getHostAddress();
            if (TunnelNetwork.DNS_SERVER.equals(text)
                    || TunnelNetwork.ADDRESS.equals(text)
                    || TunnelNetwork.ADDRESS_V6.equals(text)) {
                continue;
            }
            servers.add(addr);
        }
        return servers;
    }

    /**
     * The DNS servers of the current network. Read before the tunnel is up, while the active network is still the
     * real one. If none can be found, public servers are used.
     */
    static List<InetAddress> servers(Context context) {
        ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        if (connectivity == null) {
            return fallbackServers();
        }
        Network network = connectivity.getActiveNetwork();
        LinkProperties properties = network == null ? null : connectivity.getLinkProperties(network);
        List<InetAddress> servers = fromLinkProperties(properties);
        return servers.isEmpty() ? fallbackServers() : servers;
    }
}
