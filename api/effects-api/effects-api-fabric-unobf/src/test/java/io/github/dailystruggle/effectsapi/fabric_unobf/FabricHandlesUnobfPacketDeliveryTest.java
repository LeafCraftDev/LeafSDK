package io.github.dailystruggle.effectsapi.fabric_unobf;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyDouble;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

import io.github.dailystruggle.effectsapi.common.spi.PlayerHandle;
import org.mockito.MockMakers;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import net.minecraft.ChatFormatting;
import net.minecraft.SharedConstants;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.minecraft.core.particles.ParticleTypes;
import net.minecraft.network.protocol.Packet;
import net.minecraft.network.protocol.game.ClientboundSetSubtitleTextPacket;
import net.minecraft.network.protocol.game.ClientboundSetTitleTextPacket;
import net.minecraft.network.protocol.game.ClientboundSetTitlesAnimationPacket;
import net.minecraft.network.protocol.game.ClientboundSoundPacket;
import net.minecraft.server.Bootstrap;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.network.ServerGamePacketListenerImpl;
import net.minecraft.sounds.SoundEvents;
import net.minecraft.util.RandomSource;
import net.minecraft.world.effect.MobEffectInstance;
import net.minecraft.world.effect.MobEffects;
import net.minecraft.world.entity.ExperienceOrb;
import net.minecraft.world.entity.player.Inventory;
import net.minecraft.world.phys.Vec3;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/**
 * Automated wire-packet delivery assertions for the Fabric 26.x unobfuscated
 * {@link FabricHandlesUnobf} effect provider (effects-api-ADR-006/008, ADR-116).
 */
@DisplayName("FabricHandlesUnobf 26.x packet delivery assertions")
class FabricHandlesUnobfPacketDeliveryTest {

  @BeforeAll
  static void bootstrap() {
    SharedConstants.tryDetectVersion();
    Bootstrap.bootStrap();
  }

  @AfterEach
  void tearDown() {
    FabricHandlesUnobf.setServer(null);
    FabricEffectRuntimeUnobf.unbindServer();
  }

  private static <T> T subMock(Class<T> type) {
    return mock(type, withSettings().mockMaker(MockMakers.SUBCLASS));
  }

  private static ServerPlayer mockPlayerWithSink(List<Packet<?>> sentPackets, ServerLevel level) {
    ServerPlayer player = subMock(ServerPlayer.class);
    ServerGamePacketListenerImpl connection = subMock(ServerGamePacketListenerImpl.class);
    doAnswer(inv -> {
      sentPackets.add(inv.getArgument(0, Packet.class));
      return null;
    }).when(connection).send(any(Packet.class));
    player.connection = connection;
    when(player.getUUID()).thenReturn(UUID.randomUUID());
    when(player.level()).thenReturn(level);
    when(player.getRandom()).thenReturn(RandomSource.create(1234L));
    Vec3 pos = new Vec3(10.0, 65.0, -20.0);
    setEntityPosition(player, pos);
    when(player.position()).thenReturn(pos);
    return player;
  }

  private static void setEntityPosition(ServerPlayer player, Vec3 pos) {
    try {
      java.lang.reflect.Field f = net.minecraft.world.entity.Entity.class.getDeclaredField("position");
      f.setAccessible(true);
      f.set(player, pos);
    } catch (ReflectiveOperationException e) {
      throw new AssertionError(e);
    }
  }

  private static void setLevelRandom(ServerLevel level, RandomSource rng) {
    try {
      java.lang.reflect.Field f = net.minecraft.world.level.Level.class.getDeclaredField("random");
      f.setAccessible(true);
      f.set(level, rng);
    } catch (ReflectiveOperationException e) {
      throw new AssertionError(e);
    }
  }

  @Test
  @DisplayName("FabricHandlesUnobf#sendTitle parses legacy/hex colors, orders Animation -> Subtitle -> Title, and supports subtitle-only")
  void sendTitleParsesColorsAndOrdersPackets() {
    List<Packet<?>> sent = new ArrayList<>();
    ServerPlayer player = mockPlayerWithSink(sent, null);
    PlayerHandle handle = FabricHandlesUnobf.wrap(player);

    handle.sendTitle("&aSweep26", "#5FB3B3Sub26", 10, 40, 15);
    assertEquals(3, sent.size());

    ClientboundSetTitlesAnimationPacket anim =
        assertInstanceOf(ClientboundSetTitlesAnimationPacket.class, sent.get(0));
    assertEquals(10, anim.getFadeIn());
    assertEquals(40, anim.getStay());
    assertEquals(15, anim.getFadeOut());

    ClientboundSetSubtitleTextPacket sub =
        assertInstanceOf(ClientboundSetSubtitleTextPacket.class, sent.get(1));
    assertEquals("Sub26", sub.text().getString());
    assertTrue(
        sub.text().getSiblings().stream()
            .anyMatch(c -> c.getStyle().getColor() != null
                && c.getStyle().getColor().getValue() == 0x5FB3B3),
        "Hex color #5FB3B3 must be parsed");

    ClientboundSetTitleTextPacket title =
        assertInstanceOf(ClientboundSetTitleTextPacket.class, sent.get(2));
    assertEquals("Sweep26", title.text().getString());
    assertTrue(
        title.text().getSiblings().stream()
            .anyMatch(c -> c.getStyle().getColor() != null
                && c.getStyle().getColor().getValue() == ChatFormatting.GREEN.getColor()),
        "Legacy color &a must be parsed");

    // Subtitle-only sends empty Title packet so vanilla clients render the subtitle.
    sent.clear();
    handle.sendTitle("", "&eSubOnly", 5, 20, 5);
    assertEquals(3, sent.size());
    assertInstanceOf(ClientboundSetTitlesAnimationPacket.class, sent.get(0));
    assertEquals("SubOnly",
        assertInstanceOf(ClientboundSetSubtitleTextPacket.class, sent.get(1)).text().getString());
    assertEquals("",
        assertInstanceOf(ClientboundSetTitleTextPacket.class, sent.get(2)).text().getString());

    // Empty pair sends nothing.
    sent.clear();
    handle.sendTitle("", "", 1, 2, 3);
    assertTrue(sent.isEmpty());
  }

  @Test
  @DisplayName("FabricHandlesUnobf delivers SOUND, NOTE, PARTICLE, POTION, GLIDE, DROP_INVENTORY, DROP_EXP, DEATH, COMMAND")
  void deliversAllUnobfEffects() {
    List<Packet<?>> sent = new ArrayList<>();
    ServerLevel level = subMock(ServerLevel.class);
    RandomSource rng = RandomSource.create(42L);
    when(level.getRandom()).thenReturn(rng);
    setLevelRandom(level, rng);
    when(level.addFreshEntity(any())).thenReturn(true);
    MinecraftServer server = subMock(MinecraftServer.class);
    doAnswer(inv -> {
      inv.getArgument(0, Runnable.class).run();
      return null;
    }).when(server).execute(any(Runnable.class));
    Commands commands = subMock(Commands.class);
    when(server.getCommands()).thenReturn(commands);
    when(level.getServer()).thenReturn(server);

    ServerPlayer player = mockPlayerWithSink(sent, level);
    CommandSourceStack src = subMock(CommandSourceStack.class);
    when(player.createCommandSourceStack()).thenReturn(src);
    Inventory inv = subMock(Inventory.class);
    when(player.getInventory()).thenReturn(inv);

    PlayerHandle handle = FabricHandlesUnobf.wrap(player);

    // SOUND
    handle.playSound(SoundEvents.ENDERMAN_TELEPORT, 1.0f, 1.0f, 0.0, 0.0, 0.0);
    assertEquals(1, sent.size());
    ClientboundSoundPacket soundPkt = assertInstanceOf(ClientboundSoundPacket.class, sent.get(0));
    assertEquals(SoundEvents.ENDERMAN_TELEPORT, soundPkt.getSound().value());

    // NOTE
    sent.clear();
    handle.playNote("PIANO", 12);
    assertEquals(1, sent.size());
    ClientboundSoundPacket notePkt = assertInstanceOf(ClientboundSoundPacket.class, sent.get(0));
    assertNotNull(notePkt.getSound().value());
    assertEquals(3.0f, notePkt.getVolume(), 1e-5f);
    assertEquals(1.0f, notePkt.getPitch(), 1e-5f);

    // PARTICLE
    handle.spawnParticle(ParticleTypes.PORTAL, 16, 0.0, 1.0, 0.0, 0.0);
    verify(level).sendParticles(
        eq(player), eq(ParticleTypes.PORTAL), anyBoolean(), anyBoolean(),
        eq(10.0), eq(66.0), eq(-20.0), eq(16),
        anyDouble(), anyDouble(), anyDouble(), eq(0.0));

    // POTION
    handle.applyPotionEffect(MobEffects.SLOW_FALLING.value(), 80, 1, false, false, false);
    ArgumentCaptor<MobEffectInstance> fxCap = ArgumentCaptor.forClass(MobEffectInstance.class);
    verify(player).addEffect(fxCap.capture(), isNull());
    assertEquals(80, fxCap.getValue().getDuration());

    // GLIDE
    handle.setGliding(true);
    handle.setGliding(false);
    verify(player).startFallFlying();
    verify(player).stopFallFlying();

    // DROP_INVENTORY
    handle.dropInventory(null);
    verify(inv).dropAll();

    // DROP_EXP (spawns ExperienceOrb and clears XP fields)
    player.experienceLevel = 4;
    player.experienceProgress = 0.25f;
    player.totalExperience = 40;
    handle.dropExperience(null);
    verify(level, atLeastOnce()).addFreshEntity(any(ExperienceOrb.class));
    assertEquals(0, player.experienceLevel);
    assertEquals(0.0f, player.experienceProgress, 1e-6f);
    assertEquals(0, player.totalExperience);

    // DEATH
    handle.kill(false, null);
    verify(player).kill(level);

    // COMMAND
    handle.performCommand("me sweep-player");
    verify(commands).performPrefixedCommand(eq(src), eq("me sweep-player"));
  }
}
