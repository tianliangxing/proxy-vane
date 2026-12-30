package io.github.shuangxingtian.proxyvane.router;

import io.github.shuangxingtian.proxyvane.model.ProxyConfig;
import io.github.shuangxingtian.proxyvane.model.ProxyKind;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.RejectedExecutionException;

/**
 * Receives the datagrams hev wraps in SOCKS5 UDP framing, applies the rules and sends each one direct or through a
 * proxy. Replies go back to hev in the same framing. DNS is always answered here, so the names can be remembered
 * for domain rules. Everything runs on one thread, so none of the state needs a lock.
 */
final class UdpRelay implements Runnable, Closeable {
    private static final int DNS_PORT = 53;
    private static final long DNS_TIMEOUT_MS = 2_000;
    private static final long DNS_POLL_MS = 250;
    private static final long IDLE_LIMIT_MS = 60_000;
    private static final long SWEEP_MS = 15_000;
    private static final int SETUP_TIMEOUT_MS = 10_000;
    private static final int MAX_QUEUED = 64;
    private static final int MAX_QUEUED_BYTES_PER_SESSION = 64 * 1024;
    private static final int MAX_GLOBAL_QUEUED_BYTES = 512 * 1024;
    private static final int MAX_DATAGRAM = 65_535;
    private static final byte[] LOOPBACK = {127, 0, 0, 1};
    private static final byte[] TUNNEL_DNS = IpAddress.parse(TunnelNetwork.DNS_SERVER);

    private interface Handler {
        void onReadable();
    }

    private final Router router;
    private final Selector selector = Selector.open();
    private final DatagramChannel hev = DatagramChannel.open();
    private final ByteBuffer buffer = ByteBuffer.allocateDirect(MAX_DATAGRAM + 64);
    private final Map<SessionKey, Session> sessions = new HashMap<>();
    private final List<DnsQuery> queries = new ArrayList<>();
    private final Queue<Runnable> tasks = new ConcurrentLinkedQueue<>();
    private final Object taskLock = new Object();
    private int totalQueuedBytes;
    private volatile boolean running = true;
    private long nextSweep = now() + SWEEP_MS;

    UdpRelay(Router router) throws IOException {
        this.router = router;
        hev.bind(new InetSocketAddress(InetAddress.getByAddress(LOOPBACK), 0));
        hev.configureBlocking(false);
        hev.register(selector, SelectionKey.OP_READ, (Handler) this::onHevDatagram);
    }

    int port() {
        try {
            return ((InetSocketAddress) hev.getLocalAddress()).getPort();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void run() {
        try {
            while (running) {
                try {
                    selector.select(nextSelectTimeoutMs(now()));
                } catch (IOException e) {
                    break;
                }
                for (Runnable task = tasks.poll(); task != null; task = tasks.poll()) {
                    try {
                        task.run();
                    } catch (RuntimeException ignored) {
                        // Keep the selector loop alive if a single queued task fails unexpectedly.
                    }
                }
                Iterator<SelectionKey> keys = selector.selectedKeys().iterator();
                while (keys.hasNext()) {
                    SelectionKey key = keys.next();
                    keys.remove();
                    if (key.isValid()) {
                        try {
                            ((Handler) key.attachment()).onReadable();
                        } catch (RuntimeException ignored) {
                            // Isolate per-event runtime failures so other UDP/DNS flows keep running.
                        }
                    }
                }
                long now = now();
                expireQueries(now);
                expireHandshakes(now);
                if (now >= nextSweep) {
                    closeIdle(now);
                    nextSweep = now + SWEEP_MS;
                }
            }
        } finally {
            for (Runnable task = tasks.poll(); task != null; task = tasks.poll()) {
                try {
                    task.run();
                } catch (RuntimeException ignored) {
                    // Best-effort drain on shutdown.
                }
            }
            for (Session session : new ArrayList<>(sessions.values())) {
                session.close();
            }
            for (DnsQuery query : new ArrayList<>(queries)) {
                query.close();
            }
            ProxyConnector.close(hev);
            ProxyConnector.close(selector);
        }
    }

    private long nextSelectTimeoutMs(long now) {
        long wait = queries.isEmpty() ? SWEEP_MS : DNS_POLL_MS;
        long toSweep = nextSweep - now;
        if (toSweep < wait) {
            wait = toSweep;
        }
        for (Session s : sessions.values()) {
            long hs = s.nextHandshakeWaitMs(now);
            if (hs >= 0 && hs < wait) {
                wait = hs;
            }
        }
        return Math.max(1L, wait);
    }

    private void expireHandshakes(long now) {
        for (Session session : new ArrayList<>(sessions.values())) {
            if (session.handshakeExpired(now)) {
                session.close();
            }
        }
    }

    @Override
    public void close() {
        synchronized (taskLock) {
            running = false;
        }
        selector.wakeup();
    }

    private boolean post(Runnable task) {
        synchronized (taskLock) {
            if (!running) {
                return false;
            }
            tasks.add(task);
        }
        selector.wakeup();
        return true;
    }

    // datagrams from hev

    private void onHevDatagram() {
        try {
            while (true) {
                Buffers.clear(buffer);
                SocketAddress source = hev.receive(buffer);
                if (source == null) {
                    return;
                }
                Buffers.flip(buffer);
                Socks5.Datagram datagram = Socks5.parseDatagram(buffer);
                if (datagram != null) {
                    dispatch(source, datagram);
                }
            }
        } catch (IOException e) {
            // a failed receive loses one datagram, UDP callers retry
        }
    }

    private void dispatch(SocketAddress source, Socks5.Datagram datagram) throws IOException {
        if (datagram.port == DNS_PORT) {
            resolve(source, datagram);
            return;
        }
        Route route = router.route(datagram.ip, datagram.port, true);
        if (route.type == Route.Type.BLOCK) {
            return;
        }
        if (route.type == Route.Type.PROXY && route.proxy.kind == ProxyKind.SOCKS5) {
            Session s = session(source, "proxy:" + route.proxy.id, () -> new ProxySession(source, route.proxy));
            if (s != null) {
                s.send(datagram.ip, datagram.port, buffer);
            }
        } else if (route.type == Route.Type.DIRECT) {
            Session s = session(source, "direct:" + IpAddress.format(datagram.ip) + ":" + datagram.port,
                    () -> new DirectSession(source, datagram.ip, datagram.port));
            if (s != null) {
                s.send(datagram.ip, datagram.port, buffer);
            }
        }
    }

    private interface SessionFactory {
        Session create() throws IOException;
    }

    private Session session(SocketAddress source, String target, SessionFactory factory) throws IOException {
        SessionKey key = new SessionKey(source, target);
        Session session = sessions.get(key);
        if (session == null) {
            try {
                session = factory.create();
            } catch (RejectedExecutionException e) {
                return null;
            }
            session.key = key;
            sessions.put(key, session);
        }
        session.lastUsed = now();
        return session;
    }

    private void closeIdle(long now) {
        for (Session session : new ArrayList<>(sessions.values())) {
            if (session.handshakeExpired(now) || now - session.lastUsed > IDLE_LIMIT_MS) {
                session.close();
            }
        }
    }

    /** Sends the datagram in the buffer, which already starts with a SOCKS5 UDP header, back to hev. */
    private void replyToHev(SocketAddress source) {
        try {
            Buffers.flip(buffer);
            hev.send(buffer, source);
        } catch (IOException e) {
            // the reply is lost, the caller retries
        }
    }

    private static long now() {
        return System.nanoTime() / 1_000_000;
    }

    private static final class SessionKey {
        private final SocketAddress source;
        private final String target;

        SessionKey(SocketAddress source, String target) {
            this.source = source;
            this.target = target;
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof SessionKey && ((SessionKey) other).source.equals(source)
                    && ((SessionKey) other).target.equals(target);
        }

        @Override
        public int hashCode() {
            return Objects.hash(source, target);
        }
    }

    private abstract class Session {
        SessionKey key;
        long lastUsed = now();

        /** Sends the payload remaining in the buffer to the destination. */
        abstract void send(byte[] ip, int port, ByteBuffer payload) throws IOException;

        abstract void closeChannels();

        void close() {
            sessions.remove(key);
            closeChannels();
        }

        boolean handshakeExpired(long now) {
            return false;
        }

        long nextHandshakeWaitMs(long now) {
            return -1;
        }
    }

    /** A UDP flow that leaves directly, from one local socket per destination. */
    private final class DirectSession extends Session implements Handler {
        private final DatagramChannel channel = DatagramChannel.open();
        private final SocketAddress source;
        private final byte[] ip;
        private final int port;

        DirectSession(SocketAddress source, byte[] ip, int port) throws IOException {
            this.source = source;
            this.ip = ip;
            this.port = port;
            try {
                channel.configureBlocking(false);
                channel.connect(new InetSocketAddress(InetAddress.getByAddress(ip), port));
                channel.register(selector, SelectionKey.OP_READ, this);
            } catch (IOException e) {
                closeChannels();
                throw e;
            }
        }

        @Override
        void send(byte[] ip, int port, ByteBuffer payload) throws IOException {
            channel.write(payload);
        }

        @Override
        public void onReadable() {
            try {
                while (true) {
                    Buffers.clear(buffer);
                    Socks5.writeHeader(buffer, ip, port);
                    if (channel.read(buffer) <= 0) {
                        return;
                    }
                    lastUsed = now();
                    replyToHev(source);
                }
            } catch (IOException e) {
                close();
            }
        }

        @Override
        void closeChannels() {
            ProxyConnector.close(channel);
        }
    }

    /** A UDP flow through a SOCKS5 proxy, which relays datagrams for any destination once it has set one up. */
    private final class ProxySession extends Session {
        private final SocketAddress source;
        private final ProxyConfig proxy;
        private final List<byte[]> queued = new ArrayList<>();
        private int queuedBytes;
        private final long handshakeDeadline = now() + SETUP_TIMEOUT_MS;
        private SocketChannel control;
        private DatagramChannel relay;
        private boolean closed;

        ProxySession(SocketAddress source, ProxyConfig proxy) {
            this.source = source;
            this.proxy = proxy.copy();
            router.executor().execute(this::connect);
        }

        @Override
        boolean handshakeExpired(long now) {
            return relay == null && !closed && now >= handshakeDeadline;
        }

        @Override
        long nextHandshakeWaitMs(long now) {
            if (relay != null || closed) {
                return -1;
            }
            return Math.max(1L, handshakeDeadline - now);
        }

        private void clearQueued() {
            if (queuedBytes > 0) {
                totalQueuedBytes = Math.max(0, totalQueuedBytes - queuedBytes);
                queuedBytes = 0;
            }
            queued.clear();
        }

        /** Runs on a worker thread: the TCP part of the setup blocks. */
        private void connect() {
            try {
                ProxyConnector.Association association = ProxyConnector.associate(proxy, SETUP_TIMEOUT_MS);
                if (!running) {
                    ProxyConnector.close(association.control);
                    return;
                }
                if (!post(() -> ready(association))) {
                    ProxyConnector.close(association.control);
                }
            } catch (IOException | RuntimeException e) {
                if (running) {
                    post(this::close);
                }
            }
        }

        private void ready(ProxyConnector.Association association) {
            control = association.control;
            if (closed) {
                closeChannels();
                return;
            }
            try {
                relay = DatagramChannel.open();
                relay.configureBlocking(false);
                relay.connect(association.relay);
                relay.register(selector, SelectionKey.OP_READ, (Handler) this::onRelayReadable);
                control.configureBlocking(false);
                control.register(selector, SelectionKey.OP_READ, (Handler) this::onControlReadable);
                List<byte[]> toFlush = new ArrayList<>(queued);
                clearQueued();
                for (byte[] packet : toFlush) {
                    relay.write(ByteBuffer.wrap(packet));
                }
            } catch (IOException e) {
                close();
            }
        }

        @Override
        void send(byte[] ip, int port, ByteBuffer payload) throws IOException {
            if (closed) {
                return;
            }
            int packetSize = Socks5.headerLength(ip) + payload.remaining();
            if (relay != null) {
                ByteBuffer packet = ByteBuffer.allocate(packetSize);
                Socks5.writeHeader(packet, ip, port);
                packet.put(payload);
                Buffers.flip(packet);
                relay.write(packet);
            } else if (queued.size() < MAX_QUEUED
                    && queuedBytes + packetSize <= MAX_QUEUED_BYTES_PER_SESSION
                    && totalQueuedBytes + packetSize <= MAX_GLOBAL_QUEUED_BYTES) {
                ByteBuffer packet = ByteBuffer.allocate(packetSize);
                Socks5.writeHeader(packet, ip, port);
                packet.put(payload);
                queued.add(packet.array());
                queuedBytes += packetSize;
                totalQueuedBytes += packetSize;
            }
            // Overflow: explicitly drop datagram instead of silently falling back to direct.
        }

        /** The proxy frames its replies the way hev expects, so a valid one is passed on as it is. */
        private void onRelayReadable() {
            try {
                while (true) {
                    Buffers.clear(buffer);
                    if (relay.read(buffer) <= 0) {
                        return;
                    }
                    lastUsed = now();
                    ByteBuffer check = buffer.duplicate();
                    Buffers.flip(check);
                    if (Socks5.parseDatagram(check) != null) {
                        replyToHev(source);
                    }
                }
            } catch (IOException e) {
                close();
            }
        }

        /** The association ends when the control connection closes. */
        private void onControlReadable() {
            try {
                Buffers.clear(buffer);
                if (control.read(buffer) < 0) {
                    close();
                }
            } catch (IOException e) {
                close();
            }
        }

        @Override
        void closeChannels() {
            closed = true;
            clearQueued();
            if (control != null) {
                ProxyConnector.close(control);
            }
            if (relay != null) {
                ProxyConnector.close(relay);
            }
        }
    }

    // DNS

    private void resolve(SocketAddress source, Socks5.Datagram datagram) throws IOException {
        List<InetAddress> servers = Arrays.equals(datagram.ip, TUNNEL_DNS)
                ? router.dnsUpstreams()
                : Collections.singletonList(InetAddress.getByAddress(datagram.ip));
        byte[] query = new byte[buffer.remaining()];
        buffer.get(query);
        DnsQuery dns = new DnsQuery(source, datagram, query, servers);
        queries.add(dns);
        dns.start();
    }

    private void expireQueries(long now) {
        for (DnsQuery query : new ArrayList<>(queries)) {
            if (now >= query.deadline) {
                query.tryNext();
            }
        }
    }

    /** Asks the servers one after the other until one answers, and remembers the names in the answer. */
    private final class DnsQuery implements Handler {
        private final SocketAddress source;
        private final Socks5.Datagram datagram;
        private final byte[] query;
        private final DnsParser.Query sentQuery;
        private final List<InetAddress> servers;
        private final long startEpoch;
        private DatagramChannel channel;
        private int next;
        long deadline;

        DnsQuery(SocketAddress source, Socks5.Datagram datagram, byte[] query, List<InetAddress> servers) {
            this.source = source;
            this.datagram = datagram;
            this.query = query;
            this.sentQuery = DnsParser.parseQuery(query, query.length);
            this.servers = servers;
            this.startEpoch = router.dnsEpoch();
        }

        void start() {
            tryNext();
        }

        void tryNext() {
            closeChannel();
            if (router.dnsEpoch() != startEpoch) {
                queries.remove(this);
                return;
            }
            while (next < servers.size()) {
                InetAddress server = servers.get(next++);
                try {
                    channel = DatagramChannel.open();
                    channel.configureBlocking(false);
                    channel.connect(new InetSocketAddress(server, DNS_PORT));
                    channel.register(selector, SelectionKey.OP_READ, this);
                    channel.write(ByteBuffer.wrap(query));
                    deadline = now() + DNS_TIMEOUT_MS;
                    return;
                } catch (IOException e) {
                    closeChannel();
                }
            }
            queries.remove(this);
        }

        @Override
        public void onReadable() {
            try {
                Buffers.clear(buffer);
                Socks5.writeHeader(buffer, datagram.ip, datagram.port);
                int start = buffer.position();
                if (channel.read(buffer) <= 0) {
                    return;
                }
                byte[] answer = new byte[buffer.position() - start];
                ByteBuffer copy = buffer.duplicate();
                Buffers.position(copy, start);
                copy.get(answer);
                DnsParser.Answer parsed = DnsParser.parse(answer, answer.length);
                if (router.dnsEpoch() == startEpoch
                        && parsed != null && sentQuery != null
                        && parsed.txid == sentQuery.txid
                        && parsed.domain.equals(sentQuery.domain)
                        && parsed.qtype == sentQuery.qtype) {
                    for (DnsParser.Record rec : parsed.records) {
                        router.dnsMap().record(parsed.domain, Collections.singletonList(rec.address), rec.ttlSeconds);
                    }
                }
                // Always forward the raw response (including NXDOMAIN/NODATA/TTL=0) to the app.
                replyToHev(source);
                close();
            } catch (IOException e) {
                tryNext();
            }
        }

        void close() {
            closeChannel();
            queries.remove(this);
        }

        private void closeChannel() {
            if (channel != null) {
                ProxyConnector.close(channel);
                channel = null;
            }
        }
    }
}
