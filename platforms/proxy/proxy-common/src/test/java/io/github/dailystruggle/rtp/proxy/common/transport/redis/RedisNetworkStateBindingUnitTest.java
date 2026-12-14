package io.github.dailystruggle.rtp.proxy.common.transport.redis;

import io.github.dailystruggle.rtp.proxy.common.security.HmacVerifier;
import io.github.dailystruggle.rtp.proxy.common.spi.BackendHeartbeat;
import io.github.dailystruggle.rtp.proxy.common.spi.NetworkSnapshot;
import io.github.dailystruggle.rtp.proxy.common.spi.ProxyHeartbeat;
import io.github.dailystruggle.rtp.proxy.common.spi.RedeemOutcome;
import io.github.dailystruggle.rtp.proxy.common.spi.ReleaseReason;
import io.github.dailystruggle.rtp.proxy.common.spi.ReservationToken;
import io.github.dailystruggle.rtp.proxy.common.spi.Subscription;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import net.leaf.database.resp.RespConnection;
import net.leaf.database.resp.RespPool;

import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ExecutionException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RedisNetworkStateBindingUnitTest {

    private RespPool pool;
    private RespConnection jedis;
    private RespConnection subJedis;
    private RedisNetworkStateBinding binding;

    @BeforeEach
    void setUp() throws Exception {
        pool = mock(RespPool.class);
        jedis = mock(RespConnection.class);
        subJedis = mock(RespConnection.class);
        when(pool.getResource()).thenAnswer(invocation -> {
            if (Thread.currentThread().getName().startsWith("rtp-redis-sub-")) {
                return subJedis;
            }
            return jedis;
        });
        when(jedis.scriptLoad(anyString())).thenAnswer(inv -> {
            String script = inv.getArgument(0);
            for (String name : List.of("claim", "release", "reap", "redeem")) {
                RedisLuaScripts s = RedisLuaScripts.load(name);
                if (s.body().equals(script)) {
                    return s.sha1();
                }
            }
            return RedisLuaScripts.load("claim").sha1();
        });
        binding = new RedisNetworkStateBinding(pool, 1000L, null, 1);
    }

    @AfterEach
    void tearDown() {
        if (binding != null) {
            binding.close();
        }
    }

    @Test
    void ctor_invalidHeartbeatInterval_throws() {
        assertThrows(IllegalArgumentException.class, () -> new RedisNetworkStateBinding(pool, 0L, null, 1));
        assertThrows(IllegalArgumentException.class, () -> new RedisNetworkStateBinding(pool, -10L, null, 1));
    }

    @Test
    void publishProxyHeartbeat_writesHsetAndExpire() throws Exception {
        ProxyHeartbeat row = new ProxyHeartbeat("proxy-1", 1, System.currentTimeMillis(), 10, 2);
        binding.publishProxyHeartbeat(row).get();

        verify(jedis).hset(eq("rtp:net:proxy:proxy-1"), any(Map.class));
        verify(jedis).expire(eq("rtp:net:proxy:proxy-1"), eq(3L));
    }

    @Test
    void publishBackendHeartbeat_writesHsetExpireAndPublishes() throws Exception {
        BackendHeartbeat row = new BackendHeartbeat(
                "srv-1", 1, BackendHeartbeat.PluginState.READY, true, System.currentTimeMillis(),
                5, 0, 20, 0, 0, 0, List.of("w1"), List.of("r1"));
        binding.publishBackendHeartbeat(row).get();

        verify(jedis).hset(eq("rtp:net:backend:srv-1"), any(Map.class));
        verify(jedis).expire(eq("rtp:net:backend:srv-1"), eq(3L));
        verify(jedis).publish(eq("rtp:net:backend"), anyString());
    }

    @Test
    void readSnapshot_scansAndDecodesRows() throws Exception {
        RespConnection.ScanResult scanResult = new RespConnection.ScanResult("0", List.of("rtp:net:backend:srv-1"));
        when(jedis.scan(eq("0"), anyString(), anyInt())).thenReturn(scanResult);

        Map<String, String> hash = new java.util.HashMap<>();
        hash.put("serverId", "srv-1");
        hash.put("schemaVersion", "1");
        hash.put("pluginState", "READY");
        hash.put("online", "true");
        hash.put("lastHeartbeatEpochMs", String.valueOf(System.currentTimeMillis()));
        hash.put("totalRegions", "1");
        hash.put("unreservedCachedLocations", "5");
        hash.put("tps", "20.0");
        hash.put("activeReservations", "0");
        hash.put("totalReservationsServed", "0");
        hash.put("loadScore", "0");
        hash.put("availableWorlds", "w1");
        hash.put("availableRegions", "r1");
        when(jedis.hgetAll("rtp:net:backend:srv-1")).thenReturn(hash);

        NetworkSnapshot snapshot = binding.readSnapshot().get();
        assertNotNull(snapshot);
        assertTrue(snapshot.backend("srv-1").isPresent());
        assertEquals("srv-1", snapshot.backend("srv-1").get().serverId());
    }

    @Test
    void subscribeBackendHeartbeats_returnsCancellableSubscription() {
        Subscription sub = binding.subscribeBackendHeartbeats(hb -> {});
        assertNotNull(sub);
        assertFalse(sub.isClosed());
        sub.close();
        assertTrue(sub.isClosed());
    }

    @Test
    void claim_evalsScriptAndReturnsToken() throws Exception {
        UUID pid = UUID.randomUUID();
        when(jedis.evalsha(anyString(), any(List.class), any(List.class))).thenReturn(1L);

        ReservationToken token = binding.claim("srv-1", pid, Duration.ofSeconds(60), Optional.of("reg-1")).get();
        assertNotNull(token);
        assertEquals(pid, token.playerId());
        assertEquals("srv-1", token.serverId());
        assertEquals(Optional.of("reg-1"), token.regionKey());
    }

    @Test
    void claim_evalsScriptRejected_throwsExecutionException() throws Exception {
        UUID pid = UUID.randomUUID();
        when(jedis.evalsha(anyString(), any(List.class), any(List.class))).thenReturn(0L);

        assertThrows(ExecutionException.class, () -> binding.claim("srv-1", pid, Duration.ofSeconds(60), Optional.empty()).get());
    }

    @Test
    void release_callsReleaseScript() throws Exception {
        binding.release("tok-1", ReleaseReason.TTL_EXPIRED).get();
        verify(jedis).evalsha(anyString(), any(List.class), any(List.class));
    }

    @Test
    void redeem_callsRedeemScript() throws Exception {
        UUID pid = UUID.randomUUID();
        when(jedis.evalsha(anyString(), any(List.class), any(List.class))).thenReturn("REDEEMED");
        RedeemOutcome outcome = binding.redeem("tok-1", pid, "srv-1").get();
        assertEquals(RedeemOutcome.REDEEMED, outcome);

        when(jedis.evalsha(anyString(), any(List.class), any(List.class))).thenReturn("ALREADY_CONSUMED");
        outcome = binding.redeem("tok-1", pid, "srv-1").get();
        assertEquals(RedeemOutcome.ALREADY_CONSUMED, outcome);

        when(jedis.evalsha(anyString(), any(List.class), any(List.class))).thenReturn("WRONG_SERVER");
        outcome = binding.redeem("tok-1", pid, "srv-1").get();
        assertEquals(RedeemOutcome.WRONG_SERVER, outcome);

        when(jedis.evalsha(anyString(), any(List.class), any(List.class))).thenReturn("NOT_FOUND");
        outcome = binding.redeem("tok-1", pid, "srv-1").get();
        assertEquals(RedeemOutcome.NOT_FOUND, outcome);

        when(jedis.evalsha(anyString(), any(List.class), any(List.class))).thenReturn("UNKNOWN_LUA_RETURN");
        outcome = binding.redeem("tok-1", pid, "srv-1").get();
        assertEquals(RedeemOutcome.BAD_STATE, outcome);
    }

    @Test
    void findReservation_resolvesFromActiveIndex() throws Exception {
        UUID pid = UUID.randomUUID();
        when(jedis.get("rtp:net:tokactive:" + pid)).thenReturn("tok-1");
        Map<String, String> tokHash = Map.of(
                "tokenId", "tok-1",
                "serverId", "srv-1",
                "playerId", pid.toString(),
                "expiresAtMs", String.valueOf(System.currentTimeMillis() + 60000L),
                "state", "CLAIMED",
                "regionKey", "r1"
        );
        when(jedis.hgetAll("rtp:net:tok:tok-1")).thenReturn(tokHash);

        Optional<ReservationToken> res = binding.findReservation(pid).get();
        assertTrue(res.isPresent());
        assertEquals("tok-1", res.get().tokenId());
    }

    @Test
    void listActiveForServer_scansAndFilters() throws Exception {
        RespConnection.ScanResult scanResult = new RespConnection.ScanResult("0", List.of("rtp:net:tok:tok-1"));
        when(jedis.scan(eq("0"), anyString(), anyInt())).thenReturn(scanResult);

        UUID pid = UUID.randomUUID();
        Map<String, String> tokHash = Map.of(
                "tokenId", "tok-1",
                "serverId", "srv-1",
                "playerId", pid.toString(),
                "expiresAtMs", String.valueOf(System.currentTimeMillis() + 60000L),
                "state", "CLAIMED"
        );
        when(jedis.hgetAll("rtp:net:tok:tok-1")).thenReturn(tokHash);

        List<ReservationToken> tokens = binding.listActiveForServer("srv-1").get();
        assertEquals(1, tokens.size());
        assertEquals("tok-1", tokens.get(0).tokenId());
    }

    @Test
    void reapExpired_callsReapScript() throws Exception {
        when(jedis.evalsha(anyString(), any(List.class), any(List.class))).thenReturn(List.of("tok-1"));
        List<String> reaped = binding.reapExpired(java.time.Instant.now()).get();
        assertEquals(1, reaped.size());
        assertEquals("tok-1", reaped.get(0));
    }

    @Test
    void lastTeleportTime_setAndGet() throws Exception {
        UUID pid = UUID.randomUUID();
        // Key shared with rtp-core RedisManager so backend and proxy read the same cooldown row.
        when(jedis.get("rtp:lastTp:" + pid)).thenReturn("1234567890");

        binding.setLastTeleportTime(pid, 1234567890L).get();
        verify(jedis).set("rtp:lastTp:" + pid, "1234567890");

        long val = binding.getLastTeleportTime(pid).get();
        assertEquals(1234567890L, val);

        when(jedis.get("rtp:lastTp:" + pid)).thenReturn(null);
        assertEquals(0L, binding.getLastTeleportTime(pid).get());

        when(jedis.get("rtp:lastTp:" + pid)).thenReturn("invalid-number");
        assertEquals(0L, binding.getLastTeleportTime(pid).get());
    }

    @Test
    void closedBinding_rejectsOperations() {
        binding.close();
        binding.close(); // idempotent close
        assertThrows(IllegalStateException.class, () -> binding.publishProxyHeartbeat(new ProxyHeartbeat("p", 1, 0, 0, 0)));
        assertThrows(IllegalStateException.class, () -> binding.publishBackendHeartbeat(new BackendHeartbeat("s", 1, BackendHeartbeat.PluginState.READY, true, 0, 0, 0, 0, 0, 0, 0, List.of(), List.of())));
        assertThrows(IllegalStateException.class, () -> binding.readSnapshot());
        assertThrows(IllegalStateException.class, () -> binding.claim("s", UUID.randomUUID(), Duration.ofSeconds(60), Optional.empty()));
        assertThrows(IllegalStateException.class, () -> binding.release("t", ReleaseReason.TTL_EXPIRED));
        assertThrows(IllegalStateException.class, () -> binding.redeem("t", UUID.randomUUID(), "s"));
        assertThrows(IllegalStateException.class, () -> binding.findReservation(UUID.randomUUID()));
        assertThrows(IllegalStateException.class, () -> binding.listActiveForServer("s"));
        assertThrows(IllegalStateException.class, () -> binding.reapExpired(java.time.Instant.now()));
        assertThrows(IllegalStateException.class, () -> binding.setLastTeleportTime(UUID.randomUUID(), 100L));
        assertThrows(IllegalStateException.class, () -> binding.getLastTeleportTime(UUID.randomUUID()));
    }

    @Test
    void publishOperations_handleExceptionsGracefully() throws Exception {
        doThrow(new RuntimeException("redis-down")).when(jedis).hset(anyString(), any(Map.class));
        ProxyHeartbeat ph = new ProxyHeartbeat("p", 1, 0, 0, 0);
        org.junit.jupiter.api.Assertions.assertDoesNotThrow(() -> binding.publishProxyHeartbeat(ph).get());

        BackendHeartbeat bh = new BackendHeartbeat("s", 1, BackendHeartbeat.PluginState.READY, true, 0, 0, 0, 0, 0, 0, 0, List.of(), List.of());
        org.junit.jupiter.api.Assertions.assertDoesNotThrow(() -> binding.publishBackendHeartbeat(bh).get());
    }

    @Test
    void readSnapshot_handlesExceptionsAndCorruptedKeys() throws Exception {
        when(jedis.scan(anyString(), anyString(), anyInt())).thenThrow(new RuntimeException("scan-failed"));
        NetworkSnapshot snap = binding.readSnapshot().get();
        assertNotNull(snap);
        assertTrue(snap.all().isEmpty());
    }

    @Test
    void redeem_handlesExceptions() throws Exception {
        when(jedis.evalsha(anyString(), any(List.class), any(List.class))).thenThrow(new RuntimeException("evalsha-failed"));
        RedeemOutcome outcome = binding.redeem("tok-1", UUID.randomUUID(), "srv-1").get();
        assertEquals(RedeemOutcome.TRANSPORT_ERROR, outcome);
    }

    @Test
    void findReservation_handlesVariousTokenStates() throws Exception {
        UUID pid = UUID.randomUUID();
        when(jedis.get("rtp:net:tokactive:" + pid)).thenReturn("tok-1");

        // Null/empty hash -> empty
        when(jedis.hgetAll("rtp:net:tok:tok-1")).thenReturn(Collections.emptyMap());
        assertTrue(binding.findReservation(pid).get().isEmpty());

        // Corrupted expiresAtMs -> empty
        when(jedis.hgetAll("rtp:net:tok:tok-1")).thenReturn(Map.of("tokenId", "tok-1", "expiresAtMs", "bad"));
        assertTrue(binding.findReservation(pid).get().isEmpty());

        // Expired -> empty
        when(jedis.hgetAll("rtp:net:tok:tok-1")).thenReturn(Map.of("tokenId", "tok-1", "expiresAtMs", "10", "state", "CLAIMED"));
        assertTrue(binding.findReservation(pid).get().isEmpty());

        // Terminal state (RELEASED) -> empty
        when(jedis.hgetAll("rtp:net:tok:tok-1")).thenReturn(Map.of(
                "tokenId", "tok-1",
                "serverId", "s",
                "playerId", pid.toString(),
                "expiresAtMs", String.valueOf(System.currentTimeMillis() + 60000L),
                "state", "RELEASED"));
        assertTrue(binding.findReservation(pid).get().isEmpty());

        // Valid state PENDING -> present
        when(jedis.hgetAll("rtp:net:tok:tok-1")).thenReturn(Map.of(
                "tokenId", "tok-1",
                "serverId", "s",
                "playerId", pid.toString(),
                "expiresAtMs", String.valueOf(System.currentTimeMillis() + 60000L),
                "state", "PENDING"));
        assertTrue(binding.findReservation(pid).get().isPresent());

        // Transport error -> failed future (S-004; parity with SqlNetworkStateBinding).
        // Corrupt rows degrade to empty above; a store outage must not masquerade as "no reservation".
        when(jedis.hgetAll("rtp:net:tok:tok-1")).thenThrow(new RuntimeException("hgetall-failed"));
        ExecutionException ex = assertThrows(ExecutionException.class, () -> binding.findReservation(pid).get());
        assertTrue(ex.getCause().getMessage().contains("hgetall-failed"));
    }

    @Test
    void listActiveForServer_handlesCorruptAndExceptions() throws Exception {
        RespConnection.ScanResult scanResult = new RespConnection.ScanResult("0", List.of("rtp:net:tok:tok-1"));
        when(jedis.scan(eq("0"), anyString(), anyInt())).thenReturn(scanResult);

        // Missing/corrupted fields in token hash
        when(jedis.hgetAll("rtp:net:tok:tok-1")).thenReturn(Map.of("tokenId", "tok-1", "serverId", "srv-1")); // missing playerId
        List<ReservationToken> res = binding.listActiveForServer("srv-1").get();
        assertTrue(res.isEmpty());

        // Scan throws exception
        when(jedis.scan(eq("0"), anyString(), anyInt())).thenThrow(new RuntimeException("scan-err"));
        res = binding.listActiveForServer("srv-1").get();
        assertTrue(res.isEmpty());
    }

    @Test
    void reapExpired_handlesNullAndException() throws Exception {
        when(jedis.evalsha(anyString(), any(List.class), any(List.class))).thenReturn(null);
        List<String> res = binding.reapExpired(java.time.Instant.now()).get();
        assertTrue(res.isEmpty());

        // Transport error -> failed future; ReservationTokenReaper logs and retries next interval.
        when(jedis.evalsha(anyString(), any(List.class), any(List.class))).thenThrow(new RuntimeException("reap-err"));
        ExecutionException ex = assertThrows(ExecutionException.class,
                () -> binding.reapExpired(java.time.Instant.now()).get());
        assertTrue(ex.getCause().getMessage().contains("reap-err"));
    }

    @Test
    void redeemSync_badLuaReturn() throws Exception {
        when(jedis.evalsha(anyString(), any(List.class), any(List.class))).thenReturn("UNRECOGNIZED_ENUM_VALUE");
        RedeemOutcome outcome = binding.redeem("tok-1", UUID.randomUUID(), "srv-1").get();
        assertEquals(RedeemOutcome.BAD_STATE, outcome);
    }

    @Test
    void listActiveForServer_variousEdgeCases() throws Exception {
        RespConnection.ScanResult scanResult = new RespConnection.ScanResult("0", List.of(
                "non-token-prefix-key",
                "rtp:net:tok:", // empty tokenId
                "rtp:net:tok:tok-1", // valid
                "rtp:net:tok:tok-server-mismatch", // wrong server
                "rtp:net:tok:tok-no-state", // no state
                "rtp:net:tok:tok-bad-state", // invalid state string
                "rtp:net:tok:tok-bad-expires", // bad expires
                "rtp:net:tok:tok-expired", // already expired
                "rtp:net:tok:tok-bad-player" // bad player uuid
        ));
        when(jedis.scan(eq("0"), anyString(), anyInt())).thenReturn(scanResult);

        UUID pid = UUID.randomUUID();
        when(jedis.hgetAll("rtp:net:tok:tok-1")).thenReturn(Map.of(
                "tokenId", "tok-1",
                "serverId", "srv-target",
                "state", "CLAIMED",
                "expiresAtMs", String.valueOf(System.currentTimeMillis() + 60000L),
                "playerId", pid.toString(),
                "regionKey", "reg-1"
        ));
        when(jedis.hgetAll("rtp:net:tok:tok-server-mismatch")).thenReturn(Map.of("serverId", "other-srv"));
        when(jedis.hgetAll("rtp:net:tok:tok-no-state")).thenReturn(Map.of("serverId", "srv-target"));
        when(jedis.hgetAll("rtp:net:tok:tok-bad-state")).thenReturn(Map.of("serverId", "srv-target", "state", "NOT_A_STATE"));
        when(jedis.hgetAll("rtp:net:tok:tok-bad-expires")).thenReturn(Map.of("serverId", "srv-target", "state", "CLAIMED", "expiresAtMs", "abc"));
        when(jedis.hgetAll("rtp:net:tok:tok-expired")).thenReturn(Map.of("serverId", "srv-target", "state", "CLAIMED", "expiresAtMs", "100"));
        when(jedis.hgetAll("rtp:net:tok:tok-bad-player")).thenReturn(Map.of("serverId", "srv-target", "state", "CLAIMED", "expiresAtMs", String.valueOf(System.currentTimeMillis() + 60000L), "playerId", "not-a-uuid"));

        List<ReservationToken> res = binding.listActiveForServer("srv-target").get();
        assertEquals(1, res.size());
        assertEquals("tok-1", res.get(0).tokenId());
        assertEquals("reg-1", res.get(0).regionKey().orElse(""));
    }

    @Test
    void subscriberStaysConnectedWhenIdleBeyondPoolTimeoutAndClosesCleanly() throws Exception {
        java.util.concurrent.atomic.AtomicBoolean serverRunning = new java.util.concurrent.atomic.AtomicBoolean(true);
        java.util.concurrent.atomic.AtomicInteger subscribeCount = new java.util.concurrent.atomic.AtomicInteger(0);
        java.util.concurrent.CountDownLatch firstSubscribed = new java.util.concurrent.CountDownLatch(1);
        java.util.List<java.io.OutputStream> subStreams = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.concurrent.ExecutorService serverExec = java.util.concurrent.Executors.newCachedThreadPool();

        try (java.net.ServerSocket ss = new java.net.ServerSocket(0)) {
            int mockPort = ss.getLocalPort();
            serverExec.submit(() -> {
                while (serverRunning.get() && !ss.isClosed()) {
                    try {
                        java.net.Socket client = ss.accept();
                        serverExec.submit(() -> handleMockRedisClient(
                                client, serverRunning, subscribeCount, firstSubscribed, subStreams));
                    } catch (java.io.IOException ignored) {
                        // Socket closed on teardown
                    }
                }
            });

            int shortTimeoutMs = 150;
            try (RespPool realPool = new RespPool("127.0.0.1", mockPort, shortTimeoutMs, null, 4)) {
                RedisNetworkStateBinding liveBinding = new RedisNetworkStateBinding(realPool, 1000L, null, 1);
                try {
                    assertTrue(firstSubscribed.await(3, java.util.concurrent.TimeUnit.SECONDS),
                            "subscriber should connect and issue SUBSCRIBE");

                    // Idle for > 3x pool SO_TIMEOUT; subscriber must remain connected without reconnecting.
                    Thread.sleep(shortTimeoutMs * 3L + 50L);
                    assertEquals(1, subscribeCount.get(),
                            "idle subscriber must not disconnect/reconnect due to pool SO_TIMEOUT");

                    java.util.concurrent.CountDownLatch received = new java.util.concurrent.CountDownLatch(1);
                    java.util.concurrent.atomic.AtomicReference<BackendHeartbeat> got = new java.util.concurrent.atomic.AtomicReference<>();
                    Subscription sub = liveBinding.subscribeBackendHeartbeats(hb -> {
                        got.set(hb);
                        received.countDown();
                    });
                    try {
                        BackendHeartbeat row = new BackendHeartbeat(
                                "srv-idle", 1, BackendHeartbeat.PluginState.READY, true, System.currentTimeMillis(),
                                3, 0, 20, 0, 0, 0, List.of("world"), List.of("default"));
                        liveBinding.publishBackendHeartbeat(row).get(3, java.util.concurrent.TimeUnit.SECONDS);

                        assertTrue(received.await(3, java.util.concurrent.TimeUnit.SECONDS),
                                "delayed heartbeat published after idle gap must be delivered");
                        assertNotNull(got.get());
                        assertEquals("srv-idle", got.get().serverId());
                        assertEquals(1, subscribeCount.get(),
                                "subscriber should still be on the original SUBSCRIBE session");
                    } finally {
                        sub.close();
                    }
                } finally {
                    java.util.concurrent.Future<?> closeFuture = serverExec.submit(liveBinding::close);
                    closeFuture.get(3, java.util.concurrent.TimeUnit.SECONDS);
                }
            }
        } finally {
            serverRunning.set(false);
            serverExec.shutdownNow();
        }
    }

    private static void handleMockRedisClient(
            java.net.Socket client,
            java.util.concurrent.atomic.AtomicBoolean serverRunning,
            java.util.concurrent.atomic.AtomicInteger subscribeCount,
            java.util.concurrent.CountDownLatch firstSubscribed,
            java.util.List<java.io.OutputStream> subStreams) {
        try (client;
             java.io.InputStream in = client.getInputStream();
             java.io.OutputStream out = client.getOutputStream()) {
            while (serverRunning.get() && !client.isClosed()) {
                Object cmd = net.leaf.database.resp.RespProtocol.readReply(in);
                if (!(cmd instanceof List<?> list) || list.isEmpty()) {
                    continue;
                }
                String op = net.leaf.database.resp.RespProtocol.toUtf8((byte[]) list.get(0)).toUpperCase();
                if ("PING".equals(op)) {
                    out.write("+PONG\r\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    out.flush();
                } else if ("SCRIPT".equals(op) && list.size() >= 3) {
                    String body = net.leaf.database.resp.RespProtocol.toUtf8((byte[]) list.get(2));
                    String sha = RedisLuaScripts.load("claim").sha1();
                    for (String name : List.of("claim", "release", "reap", "redeem")) {
                        RedisLuaScripts s = RedisLuaScripts.load(name);
                        if (s.body().equals(body)) {
                            sha = s.sha1();
                            break;
                        }
                    }
                    out.write(("$" + sha.length() + "\r\n" + sha + "\r\n")
                            .getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    out.flush();
                } else if ("SUBSCRIBE".equals(op) && list.size() >= 2) {
                    String ch = net.leaf.database.resp.RespProtocol.toUtf8((byte[]) list.get(1));
                    byte[] chBytes = ch.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    synchronized (out) {
                        out.write(("*3\r\n$9\r\nsubscribe\r\n$" + chBytes.length + "\r\n")
                                .getBytes(java.nio.charset.StandardCharsets.UTF_8));
                        out.write(chBytes);
                        out.write("\r\n:1\r\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
                        out.flush();
                    }
                    subStreams.add(out);
                    subscribeCount.incrementAndGet();
                    firstSubscribed.countDown();
                } else if ("PUBLISH".equals(op) && list.size() >= 3) {
                    byte[] chBytes = (byte[]) list.get(1);
                    byte[] msgBytes = (byte[]) list.get(2);
                    for (java.io.OutputStream subOut : subStreams) {
                        try {
                            synchronized (subOut) {
                                subOut.write(("*3\r\n$7\r\nmessage\r\n$" + chBytes.length + "\r\n")
                                        .getBytes(java.nio.charset.StandardCharsets.UTF_8));
                                subOut.write(chBytes);
                                subOut.write(("\r\n$" + msgBytes.length + "\r\n")
                                        .getBytes(java.nio.charset.StandardCharsets.UTF_8));
                                subOut.write(msgBytes);
                                subOut.write("\r\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
                                subOut.flush();
                            }
                        } catch (java.io.IOException ignored) {
                            subStreams.remove(subOut);
                        }
                    }
                    out.write(":1\r\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    out.flush();
                } else if ("UNSUBSCRIBE".equals(op)) {
                    out.write("*3\r\n$11\r\nunsubscribe\r\n$15\r\nrtp:net:backend\r\n:0\r\n"
                            .getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    out.flush();
                } else if ("EXPIRE".equals(op)) {
                    out.write(":1\r\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    out.flush();
                } else {
                    out.write("+OK\r\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    out.flush();
                }
            }
        } catch (Exception ignored) {
            // Client closed or test finished
        }
    }
}
