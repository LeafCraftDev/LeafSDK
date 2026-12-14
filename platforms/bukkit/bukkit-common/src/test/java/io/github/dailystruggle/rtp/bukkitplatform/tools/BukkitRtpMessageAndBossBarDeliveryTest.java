package io.github.dailystruggle.rtp.bukkitplatform.tools;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import be.seeseemelk.mockbukkit.MockBukkit;
import be.seeseemelk.mockbukkit.ServerMock;
import be.seeseemelk.mockbukkit.entity.PlayerMock;
import io.github.dailystruggle.rtp.bukkitplatform.entity.BukkitRTPPlayer;
import io.github.dailystruggle.rtp.bukkitplatform.entity.PersonalBossBars;
import java.lang.reflect.Field;
import java.util.Map;
import java.util.UUID;
import net.md_5.bungee.api.ChatMessageType;
import net.md_5.bungee.api.chat.BaseComponent;
import net.md_5.bungee.api.chat.TextComponent;
import org.bukkit.Location;
import org.bukkit.World;
import org.bukkit.boss.BossBar;
import org.bukkit.entity.Player;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/**
 * Automated delivery assertions for RTP-coupled Bukkit titles, subtitles, actionbars,
 * and {@link BukkitRTPPlayer} personal bossbars (ADR-116, effects-api-ADR-008).
 */
class BukkitRtpMessageAndBossBarDeliveryTest {

  @BeforeEach
  void setUp() {
    MockBukkit.mock();
  }

  @AfterEach
  void tearDown() {
    if (MockBukkit.isMocked()) {
      MockBukkit.unmock();
    }
  }

  private static Player validOnlinePlayer(World world) {
    Player player = mock(Player.class);
    when(player.getUniqueId()).thenReturn(UUID.randomUUID());
    when(player.getName()).thenReturn("PacketBot");
    when(player.isOnline()).thenReturn(true);
    when(player.isValid()).thenReturn(true);
    when(player.isDead()).thenReturn(false);
    when(player.getWorld()).thenReturn(world);
    when(player.getLocation()).thenAnswer(inv -> new Location(world, 100.0, 64.0, -50.0));
    return player;
  }

  @Test
  @DisplayName("SendMessage.title delivers formatted title, subtitle, and timings, and skips empty pairs")
  void sendMessageTitleDeliversFormattedTextAndTimings() {
    World world = mock(World.class);
    Player player = validOnlinePlayer(world);

    SendMessage.title(player, "&aArrived!", "&eHave fun!", 10, 40, 15);
    ArgumentCaptor<String> titleCap = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<String> subCap = ArgumentCaptor.forClass(String.class);
    verify(player).sendTitle(titleCap.capture(), subCap.capture(), eq(10), eq(40), eq(15));
    assertTrue(titleCap.getValue().contains("Arrived!"), "Title text must survive formatting");
    assertTrue(titleCap.getValue().contains("\u00a7a"), "Legacy color code must be translated");
    assertTrue(subCap.getValue().contains("Have fun!"), "Subtitle text must survive formatting");
    assertTrue(subCap.getValue().contains("\u00a7e"), "Subtitle color code must be translated");

    // Empty pair must not emit a title packet.
    Player quiet = validOnlinePlayer(world);
    SendMessage.title(quiet, "", "", 10, 20, 10);
    verify(quiet, never()).sendTitle(any(), any(), anyInt(), anyInt(), anyInt());

    // Subtitle-only still delegates to Player#sendTitle("", subtitle, ...)
    Player subOnly = validOnlinePlayer(world);
    SendMessage.title(subOnly, "", "&bOnlySub", 5, 25, 5);
    verify(subOnly).sendTitle(eq(""), subCap.capture(), eq(5), eq(25), eq(5));
    assertTrue(subCap.getValue().contains("OnlySub"));
  }

  @Test
  @DisplayName("SendMessage.actionbar sends ChatMessageType.ACTION_BAR components and guards empty input")
  void sendMessageActionbarDeliversOverlayComponents() {
    World world = mock(World.class);
    Player player = validOnlinePlayer(world);
    Player.Spigot spigot = mock(Player.Spigot.class);
    when(player.spigot()).thenReturn(spigot);

    SendMessage.actionbar(player, "&bTeleport complete");
    ArgumentCaptor<BaseComponent[]> compCap = ArgumentCaptor.forClass(BaseComponent[].class);
    verify(spigot).sendMessage(eq(ChatMessageType.ACTION_BAR), compCap.capture());
    String plain = TextComponent.toPlainText(compCap.getValue());
    assertTrue(plain.contains("Teleport complete"), "Actionbar text must reach Spigot ACTION_BAR sink");

    SendMessage.actionbar(player, "");
    verify(spigot).sendMessage(eq(ChatMessageType.ACTION_BAR), any(BaseComponent[].class));
  }

  @Test
  @DisplayName("BukkitRTPPlayer showProgressBar and clearProgressBar manage personal BossBar delivery")
  @SuppressWarnings("unchecked")
  void bukkitRtpPlayerBossBarDeliveryLifecycle() throws Exception {
    ServerMock server = MockBukkit.getMock();
    PlayerMock player = server.addPlayer("BossBarBot");
    BukkitRTPPlayer rtpPlayer = new BukkitRTPPlayer(player);

    Field barsField = PersonalBossBars.class.getDeclaredField("BARS");
    barsField.setAccessible(true);
    Map<String, BossBar> bars = (Map<String, BossBar>) barsField.get(null);
    String key = player.getUniqueId() + ":countdown";

    rtpPlayer.showProgressBar("countdown", "&eTeleporting in 2s", 0.5);
    BossBar created = bars.get(key);
    assertNotNull(created, "PersonalBossBars must create BossBar for player");
    assertTrue(created.getPlayers().contains(player), "BossBar must include player as viewer");
    assertTrue(created.getTitle().contains("Teleporting in 2s"));
    assertEquals(0.5, created.getProgress(), 1e-6);

    rtpPlayer.showProgressBar("countdown", "&aTeleporting in 1s", 1.5);
    assertEquals(created, bars.get(key), "Updating BossBar must reuse existing instance");
    assertTrue(created.getTitle().contains("Teleporting in 1s"));
    assertEquals(1.0, created.getProgress(), 1e-6, "Progress must clamp to [0, 1]");

    rtpPlayer.clearProgressBar("countdown");
    assertFalse(bars.containsKey(key), "Clearing BossBar must remove tracked bar");
    assertTrue(created.getPlayers().isEmpty(), "Clearing BossBar must detach viewers");
  }
}
