package net.leaf.database.resp;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class RespPoolTest {

    private ServerSocket serverSocket;
    private int port;
    private ExecutorService serverExecutor;
    private final AtomicBoolean running = new AtomicBoolean(true);
    private final List<OutputStream> delayedSubscribers = new CopyOnWriteArrayList<>();
    private final AtomicReference<CountDownLatch> subscribedLatch = new AtomicReference<>();

    @BeforeEach
    void setupMockServer() throws IOException {
        serverSocket = new ServerSocket(0);
        port = serverSocket.getLocalPort();
        serverExecutor = Executors.newCachedThreadPool();

        serverExecutor.submit(() -> {
            while (running.get() && !serverSocket.isClosed()) {
                try {
                    Socket client = serverSocket.accept();
                    serverExecutor.submit(() -> handleClient(client));
                } catch (IOException ignored) {}
            }
        });
    }

    private void handleClient(Socket client) {
        try (InputStream in = client.getInputStream(); OutputStream out = client.getOutputStream()) {
            while (running.get() && !client.isClosed()) {
                Object cmd = RespProtocol.readReply(in);
                if (cmd instanceof java.util.List<?> list && !list.isEmpty()) {
                    String op = RespProtocol.toUtf8((byte[]) list.get(0)).toUpperCase();
                    if ("PING".equals(op)) {
                        out.write("+PONG\r\n".getBytes(StandardCharsets.UTF_8));
                        out.flush();
                    } else if ("GET".equals(op)) {
                        String key = RespProtocol.toUtf8((byte[]) list.get(1));
                        if ("foo".equals(key)) {
                            out.write("$3\r\nbar\r\n".getBytes(StandardCharsets.UTF_8));
                        } else if ("stall".equals(key)) {
                            Thread.sleep(450);
                            out.write("$4\r\nslow\r\n".getBytes(StandardCharsets.UTF_8));
                        } else {
                            out.write("$-1\r\n".getBytes(StandardCharsets.UTF_8));
                        }
                        out.flush();
                    } else if ("DEL".equals(op) || "EVAL".equals(op) || "EVALSHA".equals(op)) {
                        out.write(":1\r\n".getBytes(StandardCharsets.UTF_8));
                        out.flush();
                    } else if ("TTL".equals(op) || "PTTL".equals(op) || "EXPIRE".equals(op) || "LLEN".equals(op) || "PUBLISH".equals(op)) {
                        out.write(":10\r\n".getBytes(StandardCharsets.UTF_8));
                        out.flush();
                    } else if ("HGET".equals(op)) {
                        out.write("$3\r\nval\r\n".getBytes(StandardCharsets.UTF_8));
                        out.flush();
                    } else if ("HGETALL".equals(op)) {
                        out.write("*2\r\n$1\r\nk\r\n$1\r\nv\r\n".getBytes(StandardCharsets.UTF_8));
                        out.flush();
                    } else if ("SCAN".equals(op)) {
                        out.write("*2\r\n$1\r\n0\r\n*1\r\n$4\r\nkey1\r\n".getBytes(StandardCharsets.UTF_8));
                        out.flush();
                    } else if ("SCRIPT".equals(op)) {
                        out.write("$4\r\nsha1\r\n".getBytes(StandardCharsets.UTF_8));
                        out.flush();
                    } else if ("SUBSCRIBE".equals(op)) {
                        String ch = list.size() >= 2 ? RespProtocol.toUtf8((byte[]) list.get(1)) : "chan";
                        byte[] chBytes = ch.getBytes(StandardCharsets.UTF_8);
                        synchronized (out) {
                            out.write(("*3\r\n$9\r\nsubscribe\r\n$" + chBytes.length + "\r\n")
                                    .getBytes(StandardCharsets.UTF_8));
                            out.write(chBytes);
                            out.write("\r\n:1\r\n".getBytes(StandardCharsets.UTF_8));
                            if ("chan".equals(ch)) {
                                out.write("*3\r\n$7\r\nmessage\r\n$4\r\nchan\r\n$5\r\nhello\r\n".getBytes(StandardCharsets.UTF_8));
                            }
                            out.flush();
                        }
                        if (!"chan".equals(ch)) {
                            delayedSubscribers.add(out);
                            CountDownLatch latch = subscribedLatch.get();
                            if (latch != null) {
                                latch.countDown();
                            }
                        }
                    } else if ("UNSUBSCRIBE".equals(op)) {
                        synchronized (out) {
                            out.write("*3\r\n$11\r\nunsubscribe\r\n$4\r\nchan\r\n:0\r\n".getBytes(StandardCharsets.UTF_8));
                            out.flush();
                        }
                    } else {
                        out.write("+OK\r\n".getBytes(StandardCharsets.UTF_8));
                        out.flush();
                    }
                }
            }
        } catch (Exception ignored) {}
    }

    @AfterEach
    void tearDown() throws IOException {
        running.set(false);
        if (serverSocket != null) serverSocket.close();
        if (serverExecutor != null) serverExecutor.shutdownNow();
    }

    @Test
    @DisplayName("RespPool borrows, executes, and returns connection to pool")
    void testPoolBorrowAndReturn() throws IOException {
        try (RespPool pool = new RespPool("127.0.0.1", port, 1000, null, 2)) {
            try (RespConnection conn = pool.getResource()) {
                assertEquals("PONG", conn.ping());
                assertEquals("bar", conn.get("foo"));
                conn.set("key", "val");
            }

            // Borrow again to ensure connection was returned and reused
            try (RespConnection conn2 = pool.getResource()) {
                assertEquals("PONG", conn2.ping());
                assertEquals("OK", conn2.set("k", "v", "NX", "PX", 1000));
                conn2.setex("k", 10, "v");
                assertEquals(1L, conn2.del("k"));
                assertEquals(10L, conn2.ttl("k"));
                assertEquals(10L, conn2.pttl("k"));
                assertEquals(10L, conn2.expire("k", 10));
                assertEquals(10L, conn2.publish("c", "m"));
                assertEquals("val", conn2.hget("k", "f"));
                conn2.hset("k", "f", "v");
                conn2.hset("k", java.util.Map.of("f1", "v1"));
                assertEquals(1, conn2.hgetAll("k").size());
                assertEquals(10L, conn2.llen("k"));
                assertEquals("sha1", conn2.scriptLoad("return 1"));
                assertEquals(1L, conn2.eval("return 1", java.util.List.of(), java.util.List.of()));
                assertEquals(1L, conn2.evalsha("sha1", java.util.List.of(), java.util.List.of()));
                RespConnection.ScanResult sr = conn2.scan("0", "k*", 10);
                assertEquals("0", sr.getCursor());
                assertEquals(1, sr.getResult().size());
            }

            assertFalse(pool.isClosed());
        }
    }

    @Test
    @DisplayName("Pooled connection delegates binary-safe executeCommandBytes to the live socket")
    void testPooledExecuteCommandBytesDelegates() throws IOException {
        try (RespPool pool = new RespPool("127.0.0.1", port, 1000, null, 1)) {
            try (RespConnection conn = pool.getResource()) {
                Object reply = conn.executeCommandBytes(
                        java.util.List.of("PING".getBytes(StandardCharsets.UTF_8)));
                String text = reply instanceof byte[] b ? RespProtocol.toUtf8(b) : String.valueOf(reply);
                assertEquals("PONG", text);
                assertFalse(conn.isBroken());
            }
            // Returned to the pool intact (a wrapper-socket failure would have broken it).
            try (RespConnection again = pool.getResource()) {
                assertEquals("PONG", again.ping());
            }
        }
    }

    @Test
    @DisplayName("RespPubSub subscription processes messages and unsubscribes")
    void testPubSub() throws Exception {
        try (RespConnection conn = new RespConnection("127.0.0.1", port, 2000, null)) {
            java.util.concurrent.atomic.AtomicReference<String> received = new java.util.concurrent.atomic.AtomicReference<>();
            RespPubSub pubSub = new RespPubSub() {
                @Override
                public void onMessage(String channel, String message) {
                    received.set(message);
                    unsubscribe();
                }
            };
            pubSub.proceed(conn, "chan");
            assertEquals("hello", received.get());
            assertFalse(pubSub.isSubscribed());
        }
    }

    @Test
    @DisplayName("RespPool throws IllegalStateException on borrow timeout when pool is exhausted")
    void testPoolExhaustionTimeout() throws IOException {
        try (RespPool pool = new RespPool("127.0.0.1", port, 50, null, 1);
                RespConnection held = pool.getResource()) {
            assertNotNull(held);
            assertThrows(IllegalStateException.class, pool::getResource);
        }
    }

    @Test
    @DisplayName("Idle RespPubSub over pooled connection stays connected beyond timeoutMs and restores SO_TIMEOUT")
    void testPubSubStaysConnectedPastTimeoutAndRestoresSoTimeout() throws Exception {
        int shortTimeoutMs = 150;
        CountDownLatch subReady = new CountDownLatch(1);
        subscribedLatch.set(subReady);
        AtomicReference<String> received = new AtomicReference<>();

        try (RespPool pool = new RespPool("127.0.0.1", port, shortTimeoutMs, null, 1)) {
            RespPubSub pubSub = new RespPubSub() {
                @Override
                public void onMessage(String channel, String message) {
                    received.set(message);
                    unsubscribe();
                }
            };

            Future<?> subFuture = serverExecutor.submit(() -> {
                try (RespConnection conn = pool.getResource()) {
                    pubSub.proceed(conn, "delayed-chan");
                } catch (IOException e) {
                    throw new RuntimeException(e);
                }
            });

            assertTrue(subReady.await(3, TimeUnit.SECONDS), "subscriber should subscribe");
            // Stay completely idle for > 3x timeoutMs.
            Thread.sleep(shortTimeoutMs * 3L + 50L);
            assertFalse(subFuture.isDone(), "idle subscriber must not fail with Read timed out");

            // Push a delayed message to the idle subscriber.
            for (OutputStream subOut : delayedSubscribers) {
                synchronized (subOut) {
                    subOut.write("*3\r\n$7\r\nmessage\r\n$12\r\ndelayed-chan\r\n$5\r\nlater\r\n"
                            .getBytes(StandardCharsets.UTF_8));
                    subOut.flush();
                }
            }

            subFuture.get(3, TimeUnit.SECONDS);
            assertEquals("later", received.get());
            assertFalse(pubSub.isSubscribed());

            // Connection returned to pool must have SO_TIMEOUT restored (not left at 0).
            try (RespConnection reused = pool.getResource()) {
                assertThrows(SocketTimeoutException.class, () -> reused.get("stall"));
            }
        }
    }

    @Test
    @DisplayName("Cross-thread RespPubSub close and unsubscribe unblock idle subscriber without deadlock or pool leak")
    void testCrossThreadCloseAndUnsubscribeDoNotDeadlockOrLeakPool() throws Exception {
        int shortTimeoutMs = 150;
        try (RespPool pool = new RespPool("127.0.0.1", port, shortTimeoutMs, null, 1)) {
            // 1) Cross-thread close()
            CountDownLatch subReady1 = new CountDownLatch(1);
            subscribedLatch.set(subReady1);
            RespPubSub pubSub1 = new RespPubSub() {
                @Override
                public void onMessage(String channel, String message) {}
            };
            Future<?> f1 = serverExecutor.submit(() -> {
                try (RespConnection conn = pool.getResource()) {
                    pubSub1.proceed(conn, "idle-close");
                } catch (IOException e) {
                    throw new RuntimeException(e);
                }
            });
            assertTrue(subReady1.await(3, TimeUnit.SECONDS));
            Thread.sleep(shortTimeoutMs * 2L);
            pubSub1.close();
            f1.get(3, TimeUnit.SECONDS);

            // Pool slot must be freed and clean (maxTotal=1).
            try (RespConnection check1 = pool.getResource()) {
                assertEquals("PONG", check1.ping());
            }

            // Calling proceed() on an already-closed RespPubSub must return immediately.
            try (RespConnection checkClosed = pool.getResource()) {
                pubSub1.proceed(checkClosed, "idle-close");
                assertEquals("PONG", checkClosed.ping());
            }

            // 2) Cross-thread unsubscribe()
            CountDownLatch subReady2 = new CountDownLatch(1);
            subscribedLatch.set(subReady2);
            RespPubSub pubSub2 = new RespPubSub() {
                @Override
                public void onMessage(String channel, String message) {}
            };
            Future<?> f2 = serverExecutor.submit(() -> {
                try (RespConnection conn = pool.getResource()) {
                    pubSub2.proceed(conn, "idle-unsub");
                } catch (IOException e) {
                    throw new RuntimeException(e);
                }
            });
            assertTrue(subReady2.await(3, TimeUnit.SECONDS));
            Thread.sleep(shortTimeoutMs * 2L);
            pubSub2.unsubscribe();
            f2.get(3, TimeUnit.SECONDS);

            // Pool slot must still be freed and clean.
            try (RespConnection check2 = pool.getResource()) {
                assertEquals("PONG", check2.ping());
            }
        }
    }
}
