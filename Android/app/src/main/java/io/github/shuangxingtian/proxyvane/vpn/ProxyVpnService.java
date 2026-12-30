package io.github.shuangxingtian.proxyvane.vpn;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import io.github.shuangxingtian.proxyvane.R;
import io.github.shuangxingtian.proxyvane.data.ConfigStore;
import io.github.shuangxingtian.proxyvane.model.AppConfig;
import io.github.shuangxingtian.proxyvane.model.AppMode;
import io.github.shuangxingtian.proxyvane.router.Router;
import io.github.shuangxingtian.proxyvane.router.TunnelNetwork;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Builds the tunnel and starts the two halves that run in it: the router, which applies the rules, and hev, which turns
 * the device's packets into connections for the router.
 */
public final class ProxyVpnService extends VpnService implements ConfigStore.Listener {
    public static final String ACTION_STOP = "io.github.shuangxingtian.proxyvane.STOP";

    private ParcelFileDescriptor tunnel;
    private volatile Router router;
    private String appSelection;
    private volatile ConnectivityManager.NetworkCallback networkCallback;
    private final Map<Network, List<InetAddress>> underlyingDns = new LinkedHashMap<>();
    private List<InetAddress> lastAppliedDns = Collections.emptyList();
    // Guarded by `underlyingDns`: monotonic generation bound to each tunnel lifecycle so
    // late ConnectivityManager callbacks from a previous tunnel can never mutate DNS or notify a new Router.
    private long tunnelGeneration = 0L;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopTunnel();
            stopSelf();
        } else {
            startTunnel();
        }
        return START_NOT_STICKY;
    }

    @Override
    public void onRevoke() {
        stopTunnel();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        stopTunnel();
        super.onDestroy();
    }

    /** The router takes new rules at once. A change to the chosen apps needs a new tunnel. */
    @Override
    public void onConfigChanged() {
        AppConfig config = ConfigStore.get(this).config();
        if (router == null) {
            return;
        }
        if (Objects.equals(appSelection, selection(config))) {
            router.update(config);
        } else {
            stopTunnel();
            startTunnel();
        }
    }

    private void startTunnel() {
        if (tunnel != null) {
            return;
        }
        TunnelState.set(TunnelState.Status.STARTING, null);
        ConfigStore store = ConfigStore.get(this);
        AppConfig config = store.config();
        try {
            if (!store.isReadable()) throw new IOException(getString(R.string.error_config_read));
            router = new Router(config, UpstreamDns.servers(this));
            int port = router.start();
            tunnel = establish(config);
            if (tunnel == null) {
                throw new IOException(getString(R.string.error_permission));
            }
            if (!HevTunnel.start(writeHevConfig(port), tunnel.getFd())) {
                throw new IOException(getString(R.string.error_hev));
            }
            appSelection = selection(config);
            registerNetworkCallback();
            store.addListener(this);
            TunnelState.set(TunnelState.Status.ON, null);
        } catch (IOException | RuntimeException e) {
            stopTunnel();
            TunnelState.set(TunnelState.Status.OFF, e.getMessage());
            stopSelf();
        }
    }

    private void registerNetworkCallback() {
        unregisterNetworkCallback();
        ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        if (cm == null) {
            return;
        }
        final Router boundRouter = router;
        if (boundRouter == null) {
            return;
        }
        final long boundGeneration;
        synchronized (underlyingDns) {
            boundGeneration = ++tunnelGeneration;
            underlyingDns.clear();
            lastAppliedDns = Collections.emptyList();
        }
        NetworkRequest request = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build();
        ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                if (networkCallback != this) {
                    return;
                }
                LinkProperties props = null;
                try {
                    props = cm.getLinkProperties(network);
                } catch (RuntimeException ignored) {
                    // Keep existing servers if LinkProperties cannot be read transiently.
                }
                if (props != null) {
                    updateNetworkDns(boundGeneration, boundRouter, network, props);
                }
            }

            @Override
            public void onLinkPropertiesChanged(Network network, LinkProperties linkProperties) {
                if (networkCallback != this) {
                    return;
                }
                updateNetworkDns(boundGeneration, boundRouter, network, linkProperties);
            }

            @Override
            public void onLost(Network network) {
                if (networkCallback != this) {
                    return;
                }
                removeNetworkDns(boundGeneration, boundRouter, network);
            }
        };
        try {
            cm.registerNetworkCallback(request, callback);
            synchronized (underlyingDns) {
                if (boundGeneration == tunnelGeneration && router == boundRouter) {
                    networkCallback = callback;
                } else {
                    try {
                        cm.unregisterNetworkCallback(callback);
                    } catch (RuntimeException ignored) {
                        // Already unregistered.
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // Keep initial upstreams if the system refuses callback registration.
        }
    }

    private void unregisterNetworkCallback() {
        ConnectivityManager.NetworkCallback callback;
        synchronized (underlyingDns) {
            tunnelGeneration++;
            callback = networkCallback;
            networkCallback = null;
            underlyingDns.clear();
            lastAppliedDns = Collections.emptyList();
        }
        if (callback == null) {
            return;
        }
        ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        if (cm == null) {
            return;
        }
        try {
            cm.unregisterNetworkCallback(callback);
        } catch (RuntimeException ignored) {
            // Already unregistered by the system.
        }
    }

    private void updateNetworkDns(long boundGeneration, Router boundRouter, Network network, LinkProperties linkProperties) {
        if (network == null) {
            return;
        }
        List<InetAddress> servers = UpstreamDns.fromLinkProperties(linkProperties);
        List<InetAddress> merged = null;
        synchronized (underlyingDns) {
            if (boundGeneration != tunnelGeneration || boundRouter != router) {
                return;
            }
            underlyingDns.remove(network);
            if (!servers.isEmpty()) {
                // Re-insert at tail so reverse iteration prioritizes the most recently updated network.
                underlyingDns.put(network, servers);
            }
            List<InetAddress> candidate = mergeUnderlyingDnsLocked();
            if (!candidate.equals(lastAppliedDns)) {
                lastAppliedDns = candidate;
                merged = candidate;
            }
        }
        if (merged != null) {
            applyUnderlyingDns(boundGeneration, boundRouter, merged);
        }
    }

    private void removeNetworkDns(long boundGeneration, Router boundRouter, Network network) {
        if (network == null) {
            return;
        }
        List<InetAddress> merged = null;
        synchronized (underlyingDns) {
            if (boundGeneration != tunnelGeneration || boundRouter != router) {
                return;
            }
            boolean removed = underlyingDns.remove(network) != null;
            List<InetAddress> candidate = mergeUnderlyingDnsLocked();
            if (removed || !candidate.equals(lastAppliedDns)) {
                lastAppliedDns = candidate;
                merged = candidate;
            }
        }
        if (merged != null) {
            applyUnderlyingDns(boundGeneration, boundRouter, merged);
        }
    }

    private List<InetAddress> mergeUnderlyingDnsLocked() {
        List<List<InetAddress>> ordered = new ArrayList<>(underlyingDns.values());
        Set<InetAddress> unique = new LinkedHashSet<>();
        for (int i = ordered.size() - 1; i >= 0; i--) {
            unique.addAll(ordered.get(i));
        }
        return unique.isEmpty() ? UpstreamDns.fallbackServers() : new ArrayList<>(unique);
    }

    private void applyUnderlyingDns(long boundGeneration, Router boundRouter, List<InetAddress> servers) {
        synchronized (underlyingDns) {
            if (boundGeneration != tunnelGeneration || boundRouter != router || boundRouter == null) {
                return;
            }
        }
        boundRouter.updateDnsUpstreams(servers);
        boundRouter.onNetworkChanged();
    }

    private void stopTunnel() {
        ConfigStore.get(this).removeListener(this);
        unregisterNetworkCallback();
        if (tunnel != null) {
            HevTunnel.stop();
            try {
                tunnel.close();
            } catch (IOException ignored) {
                // the device is closed with the process anyway
            }
            tunnel = null;
        }
        if (router != null) {
            router.close();
            router = null;
        }
        appSelection = null;
        TunnelState.set(TunnelState.Status.OFF, null);
    }

    /** Which apps are in the tunnel, as one string, to tell whether a config change needs a new tunnel. */
    private static String selection(AppConfig config) {
        return config.appMode + ":" + config.packages;
    }

    private ParcelFileDescriptor establish(AppConfig config) throws IOException {
        Builder builder = new Builder()
                .setSession(getString(R.string.app_name))
                .setMtu(TunnelNetwork.MTU)
                .addAddress(TunnelNetwork.ADDRESS, TunnelNetwork.PREFIX_LENGTH)
                .addAddress(TunnelNetwork.ADDRESS_V6, TunnelNetwork.PREFIX_LENGTH_V6)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer(TunnelNetwork.DNS_SERVER);
        addApps(builder, config);
        return builder.establish();
    }

    /**
     * Chooses the apps whose traffic enters the tunnel. This app is always left out, so the router's own connections
     * to the proxies cannot loop back into it.
     */
    private void addApps(Builder builder, AppConfig config) throws IOException {
        try {
            if (config.appMode == AppMode.ONLY_SELECTED) {
                int added = 0;
                for (String name : config.packages) {
                    if (!name.equals(getPackageName()) && allow(builder, name)) {
                        added++;
                    }
                }
                if (added == 0) {
                    throw new IOException(getString(R.string.error_no_apps));
                }
                return;
            }
            builder.addDisallowedApplication(getPackageName());
            if (config.appMode == AppMode.ALL_EXCEPT_SELECTED) {
                for (String name : config.packages) {
                    disallow(builder, name);
                }
            }
        } catch (PackageManager.NameNotFoundException e) {
            throw new IOException(e);
        }
    }

    private static boolean allow(Builder builder, String name) {
        try {
            builder.addAllowedApplication(name);
            return true;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    private static void disallow(Builder builder, String name) {
        try {
            builder.addDisallowedApplication(name);
        } catch (PackageManager.NameNotFoundException ignored) {
            // an app that was removed since it was chosen needs no exception
        }
    }

    private File writeHevConfig(int routerPort) throws IOException {
        String yaml = "tunnel:\n"
                + "  mtu: " + TunnelNetwork.MTU + "\n"
                + "socks5:\n"
                + "  address: 127.0.0.1\n"
                + "  port: " + routerPort + "\n"
                + "  udp: 'udp'\n"
                + "misc:\n"
                + "  task-stack-size: 24576\n"
                + "  tcp-buffer-size: 4096\n"
                + "  max-session-count: 1200\n";
        File file = new File(getCacheDir(), "hev.yml");
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write(yaml.getBytes(StandardCharsets.UTF_8));
        }
        return file;
    }
}
