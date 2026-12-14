package io.github.dailystruggle.effectsapi.bukkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyDouble;
import static org.mockito.ArgumentMatchers.anyFloat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import be.seeseemelk.mockbukkit.MockBukkit;
import io.github.dailystruggle.effectsapi.EffectsAPI;
import io.github.dailystruggle.effectsapi.common.spi.PlayerHandle;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.bukkit.Instrument;
import org.bukkit.Location;
import org.bukkit.Material;
import org.bukkit.Note;
import org.bukkit.Particle;
import org.bukkit.Sound;
import org.bukkit.World;
import org.bukkit.entity.ExperienceOrb;
import org.bukkit.entity.Player;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.PlayerInventory;
import org.bukkit.plugin.Plugin;
import org.bukkit.potion.PotionEffect;
import org.bukkit.potion.PotionEffectType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/**
 * Automated packet/delivery assertions for standalone Bukkit-family {@link BukkitHandles} effects
 * (ADR-116, effects-api-ADR-008).
 */
class BukkitEffectPacketDeliveryTest {

  private BukkitPotionDispatch.EntityDispatcher savedEntityDispatcher;
  private BukkitHandles.RegionDispatcher savedRegionDispatcher;
  private final Map<Plugin, Object> savedStates = new HashMap<>();

  @BeforeEach
  void setUp() {
    MockBukkit.mock();
    BukkitHandles.register();
    savedEntityDispatcher = BukkitPotionDispatch.entityDispatcher;
    savedRegionDispatcher = BukkitHandles.regionDispatcher;
    savedStates.clear();
    savedStates.putAll(readStates());
    seedSingleState(mock(Plugin.class));

    // Inline dispatchers so handle methods execute deterministically on the test thread.
    BukkitPotionDispatch.entityDispatcher = (plugin, player, task) -> {
      task.run();
      return true;
    };
    BukkitHandles.regionDispatcher = (plugin, location, task) -> {
      task.run();
      return true;
    };
  }

  @AfterEach
  void tearDown() {
    BukkitPotionDispatch.entityDispatcher = savedEntityDispatcher;
    BukkitHandles.regionDispatcher = savedRegionDispatcher;
    restoreStates(savedStates);
    if (MockBukkit.isMocked()) {
      MockBukkit.unmock();
    }
  }

  @SuppressWarnings("unchecked")
  private static Map<Plugin, Object> statesMap() {
    try {
      Field f = EffectsAPI.class.getDeclaredField("STATES");
      f.setAccessible(true);
      return (Map<Plugin, Object>) f.get(null);
    } catch (ReflectiveOperationException e) {
      throw new AssertionError(e);
    }
  }

  private static Map<Plugin, Object> readStates() {
    return new HashMap<>(statesMap());
  }

  private static void seedSingleState(Plugin plugin) {
    try {
      Map<Plugin, Object> states = statesMap();
      states.clear();
      Class<?> stateClass =
          Class.forName("io.github.dailystruggle.effectsapi.EffectsAPI$PluginState");
      Constructor<?> ctor = stateClass.getDeclaredConstructors()[0];
      ctor.setAccessible(true);
      states.put(plugin, ctor.newInstance(null, null));
    } catch (ReflectiveOperationException e) {
      throw new AssertionError(e);
    }
  }

  private static void restoreStates(Map<Plugin, Object> saved) {
    Map<Plugin, Object> states = statesMap();
    states.clear();
    states.putAll(saved);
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
  @DisplayName("BukkitHandles delivers SOUND, PARTICLE, POTION, TITLE, NOTE, GLIDE, and COMMAND")
  void bukkitHandlesDeliversCoreVisualAndAudioEffects() {
    World world = mock(World.class);
    Player player = validOnlinePlayer(world);
    PlayerHandle handle = BukkitHandles.wrap(player);

    // SOUND
    handle.playSound(Sound.ENTITY_ENDERMAN_TELEPORT, 1.0f, 1.2f, 1.0, 2.0, -1.0);
    ArgumentCaptor<Location> soundLoc = ArgumentCaptor.forClass(Location.class);
    verify(player).playSound(soundLoc.capture(), eq(Sound.ENTITY_ENDERMAN_TELEPORT), eq(1.0f), eq(1.2f));
    assertEquals(101.0, soundLoc.getValue().getX(), 1e-6);
    assertEquals(66.0, soundLoc.getValue().getY(), 1e-6);
    assertEquals(-51.0, soundLoc.getValue().getZ(), 1e-6);

    // PARTICLE (including >256 clamp guard)
    handle.spawnParticle(Particle.PORTAL, 500, 0.0, 1.0, 0.0, 0.5);
    verify(player).spawnParticle(
        eq(Particle.PORTAL), any(Location.class), eq(256), eq(0.0), eq(0.0), eq(0.0), eq(0.5));

    // POTION
    handle.applyPotionEffect(PotionEffectType.SLOW_FALLING, 60, 1, false, true, true);
    ArgumentCaptor<PotionEffect> potionCap = ArgumentCaptor.forClass(PotionEffect.class);
    verify(player).addPotionEffect(potionCap.capture());
    assertEquals(PotionEffectType.SLOW_FALLING, potionCap.getValue().getType());
    assertEquals(60, potionCap.getValue().getDuration());
    assertEquals(1, potionCap.getValue().getAmplifier());

    // TITLE
    handle.sendTitle("TitleText", "SubText", 10, 70, 20);
    verify(player).sendTitle("TitleText", "SubText", 10, 70, 20);

    // NOTE
    handle.playNote(Instrument.PIANO, 12);
    verify(player).playNote(any(Location.class), eq(Instrument.PIANO), eq(new Note(12)));

    // GLIDE
    handle.setGliding(true);
    handle.setGliding(false);
    verify(player).setGliding(true);
    verify(player).setGliding(false);

    // COMMAND
    handle.performCommand("me sweep-player");
    verify(player).performCommand("me sweep-player");
  }

  @Test
  @DisplayName("BukkitHandles delivers DROP_INVENTORY, DROP_EXP (vanilla cap 100), and DEATH")
  void bukkitHandlesDeliversDropsAndDeath() {
    World world = mock(World.class);
    Player player = validOnlinePlayer(world);
    PlayerInventory inv = mock(PlayerInventory.class);
    ItemStack stone = mock(ItemStack.class);
    when(stone.getType()).thenReturn(Material.STONE);
    ItemStack air = mock(ItemStack.class);
    when(air.getType()).thenReturn(Material.AIR);
    when(inv.getContents()).thenReturn(new ItemStack[] {stone, null, air});
    when(player.getInventory()).thenReturn(inv);
    when(player.getLevel()).thenReturn(20);

    ExperienceOrb orb = mock(ExperienceOrb.class);
    when(world.spawn(any(Location.class), eq(ExperienceOrb.class))).thenReturn(orb);

    PlayerHandle handle = BukkitHandles.wrap(player);

    // DROP_INVENTORY
    handle.dropInventory(null);
    verify(world).dropItemNaturally(any(Location.class), eq(stone));
    verify(world, never()).dropItemNaturally(any(Location.class), eq(air));
    verify(inv).clear();

    // DROP_EXP (level 20 * 7 = 140 -> capped at 100)
    handle.dropExperience(null);
    verify(world).spawn(any(Location.class), eq(ExperienceOrb.class));
    verify(orb).setExperience(100);
    verify(player).setTotalExperience(0);
    verify(player).setLevel(0);
    verify(player).setExp(0);

    // DEATH
    handle.kill(false, null);
    verify(player).setHealth(0);
  }

  @Test
  @DisplayName("BukkitHandles skips delivery when player is offline or dead")
  void bukkitHandlesGuardsOfflineAndDeadPlayers() {
    World world = mock(World.class);
    Player offline = mock(Player.class);
    when(offline.isOnline()).thenReturn(false);
    when(offline.isValid()).thenReturn(false);
    when(offline.isDead()).thenReturn(true);
    when(offline.getLocation()).thenReturn(new Location(world, 0, 64, 0));

    PlayerHandle handle = BukkitHandles.wrap(offline);
    assertNotNull(handle);
    handle.sendTitle("T", "S", 1, 2, 3);
    handle.playSound(Sound.ENTITY_ENDERMAN_TELEPORT, 1f, 1f, 0, 0, 0);
    handle.spawnParticle(Particle.PORTAL, 8, 0, 0, 0, 0);
    handle.setGliding(true);

    verify(offline, never()).sendTitle(any(), any(), anyInt(), anyInt(), anyInt());
    verify(offline, never()).playSound(any(Location.class), any(Sound.class), anyFloat(), anyFloat());
    verify(offline, never()).spawnParticle(
        any(Particle.class), any(Location.class), anyInt(), anyDouble(), anyDouble(), anyDouble(), anyDouble());
    verify(offline, never()).setGliding(true);
    assertFalse(offline.isOnline());
  }
}
