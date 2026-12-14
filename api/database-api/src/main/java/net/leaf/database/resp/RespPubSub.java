package net.leaf.database.resp;

import java.io.Closeable;
import java.io.IOException;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Handles Redis pub/sub channel subscriptions over a dedicated connection.
 *
 * @governedBy ADR-113 (Java 17 Bytecode Baseline)
 * @governedBy ADR-115 (Package DAG Disentanglement and Finite Decision-Preservation Hypergraph)
 * @trace S-004
 * @trace S-005
 */
public abstract class RespPubSub implements Closeable {

    private static final Logger LOG = Logger.getLogger(RespPubSub.class.getName());

    private final AtomicBoolean subscribed = new AtomicBoolean(false);
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private volatile RespConnection clientConnection;
    private volatile Thread proceedThread;
    private volatile boolean cleanUnsubscribe;

    public abstract void onMessage(String channel, String message);

    public void onSubscribe(String channel, int subscribedChannels) {}

    public void onUnsubscribe(String channel, int subscribedChannels) {}

    /**
     * Subscribes to the given channels on this dedicated connection.
     * Blocks until connection is closed or unsubscribe is called.
     */
    @SuppressWarnings("unchecked")
    public void proceed(RespConnection connection, String... channels) throws IOException {
        this.proceedThread = Thread.currentThread();
        this.clientConnection = connection;
        this.cleanUnsubscribe = false;
        this.subscribed.set(true);
        if (closed.get()) {
            this.subscribed.set(false);
            this.proceedThread = null;
            return;
        }

        int previousTimeout = connection.getTimeoutMs();
        boolean subscribedOnWire = false;
        try {
            if (!sendSubscribe(connection, channels)) {
                return;
            }
            subscribedOnWire = true;

            if (!subscribed.get() || closed.get() || connection.isBroken()) {
                return;
            }

            // Disable SO_TIMEOUT for the idle pub/sub read loop so quiet channels
            // do not disconnect with SocketTimeoutException.
            connection.setSoTimeout(0);

            while (subscribed.get() && !closed.get() && !connection.isBroken()) {
                Object reply;
                try {
                    reply = connection.executeCommand();
                } catch (IOException e) {
                    if (!subscribed.get() || closed.get()) {
                        break;
                    }
                    throw e;
                }
                if (dispatchReply(reply)) {
                    break;
                }
            }
        } finally {
            this.subscribed.set(false);
            this.proceedThread = null;
            cleanupConnection(connection, previousTimeout, subscribedOnWire);
        }
    }

    private boolean sendSubscribe(RespConnection connection, String... channels) throws IOException {
        String[] cmd = new String[channels.length + 1];
        cmd[0] = "SUBSCRIBE";
        System.arraycopy(channels, 0, cmd, 1, channels.length);
        try {
            connection.executeCommand(cmd);
            return true;
        } catch (IOException e) {
            if (!subscribed.get() || closed.get()) {
                return false;
            }
            throw e;
        }
    }

    /** Dispatches one pub/sub frame; returns {@code true} when subscription count reaches zero. */
    private boolean dispatchReply(Object reply) {
        if (!(reply instanceof List<?> list) || list.size() < 3) {
            return false;
        }
        String type = RespProtocol.toUtf8((byte[]) list.get(0));
        String channel = RespProtocol.toUtf8((byte[]) list.get(1));

        if ("message".equalsIgnoreCase(type)) {
            String msg = RespProtocol.toUtf8((byte[]) list.get(2));
            try {
                onMessage(channel, msg);
            } catch (Throwable t) {
                LOG.log(Level.WARNING, "RespPubSub onMessage listener threw for channel " + channel, t);
            }
            return false;
        }
        if ("subscribe".equalsIgnoreCase(type)) {
            int count = (list.get(2) instanceof Long l) ? l.intValue() : 1;
            onSubscribe(channel, count);
            return false;
        }
        if ("unsubscribe".equalsIgnoreCase(type)) {
            int count = (list.get(2) instanceof Long l) ? l.intValue() : 0;
            onUnsubscribe(channel, count);
            if (count == 0) {
                this.cleanUnsubscribe = true;
                return true;
            }
        }
        return false;
    }

    private void cleanupConnection(RespConnection connection, int previousTimeout, boolean subscribedOnWire) {
        if (connection.isBroken()) {
            return;
        }
        if (!subscribedOnWire || cleanUnsubscribe) {
            try {
                connection.setSoTimeout(previousTimeout);
            } catch (IOException e) {
                LOG.log(Level.WARNING, "Failed to restore SO_TIMEOUT on RespPubSub exit; aborting connection", e);
                connection.abort();
            }
        } else {
            // Exiting while still in Redis pub/sub mode (or with unread acks):
            // abort so a pooled connection cannot be returned in pub/sub state.
            connection.abort();
        }
    }

    public void unsubscribe(String... channels) {
        subscribed.set(false);
        RespConnection conn = this.clientConnection;
        if (conn == null) {
            return;
        }
        if (Thread.currentThread() == this.proceedThread) {
            try {
                int restoreTimeout = conn.getTimeoutMs();
                if (restoreTimeout > 0) {
                    conn.setSoTimeout(restoreTimeout);
                }
                Object reply;
                if (channels == null || channels.length == 0) {
                    reply = conn.executeCommand("UNSUBSCRIBE");
                } else {
                    String[] cmd = new String[channels.length + 1];
                    cmd[0] = "UNSUBSCRIBE";
                    System.arraycopy(channels, 0, cmd, 1, channels.length);
                    reply = conn.executeCommand(cmd);
                }
                if (isZeroUnsubscribeReply(reply)) {
                    this.cleanUnsubscribe = true;
                }
            } catch (Exception e) {
                LOG.log(Level.WARNING, "Failed to send UNSUBSCRIBE cleanly; aborting subscriber connection", e);
                conn.abort();
            }
        } else {
            // Another thread cannot acquire conn's synchronized command monitor while
            // proceed() is blocked in readReply; abort the socket to unblock immediately.
            conn.abort();
        }
    }

    private static boolean isZeroUnsubscribeReply(Object reply) {
        if (reply instanceof List<?> list && list.size() >= 3 && list.get(0) instanceof byte[] typeBytes) {
            String type = RespProtocol.toUtf8(typeBytes);
            return "unsubscribe".equalsIgnoreCase(type)
                    && list.get(2) instanceof Long l
                    && l == 0L;
        }
        return false;
    }

    public boolean isSubscribed() {
        return subscribed.get();
    }

    @Override
    public void close() {
        closed.set(true);
        subscribed.set(false);
        RespConnection conn = this.clientConnection;
        if (conn != null) {
            conn.abort();
        }
    }
}
