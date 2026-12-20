package io.github.dailystruggle.anvil.recovery;

import io.github.dailystruggle.anvil.LcaRegionReader;
import io.github.dailystruggle.anvil.audit.LcauArchiveEngine;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditConfig;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.AuditEvent;
import io.github.dailystruggle.anvil.audit.LcauArchiveFormat.LcauFault;
import io.github.dailystruggle.anvil.audit.LcauZoneMap.ZoneEntry;
import io.github.dailystruggle.anvil.pitr.LcpArchiveEngine;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.LcpFault;
import io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.PitrConfig;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap;
import io.github.dailystruggle.anvil.pitr.LcpEpochMap.EpochSnapshot;
import io.github.dailystruggle.anvil.substrate.CrossPlaneHealCliSpi;
import io.github.dailystruggle.anvil.substrate.LeafVoxelGeometry;
import io.github.dailystruggle.anvil.substrate.RecoveryProvenance;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * {@link CrossPlaneHealCliSpi} service provider bridging {@code LcaHistoryCli heal --cross-plane}
 * to {@link CrossPlaneRecoveryEngine} without introducing a package cycle ({@code ADR-115}).
 *
 * <p>Operates strictly non-mutating into a fresh {@code outputDir}, emits per-fault
 * {@link RecoveryProvenance} diagnostics, and exits nonzero when any unrecoverable or (unless
 * {@code --allow-degraded}) degraded fault remains ({@code S-004}).</p>
 *
 * @governedBy anvil-api-ADR-009
 * @governedBy goldleaf-ADR-058
 * @governedBy ADR-115
 * @trace S-002
 * @trace S-004
 */
public final class CrossPlaneRecoveryCliProvider implements CrossPlaneHealCliSpi {

  @Override
  public int runCrossPlaneHeal(
      Path lcaDir,
      Path pitrDir,
      Path auditDir,
      Path outputDir,
      String worldId,
      boolean allowDegraded,
      PrintStream out,
      PrintStream err)
      throws IOException {
    if (outputDir == null) {
      err.println("heal --cross-plane requires --output <dir>");
      return 2;
    }
    Path normOut = outputDir.toAbsolutePath().normalize();
    if (isSamePath(normOut, lcaDir)
        || isSamePath(normOut, pitrDir)
        || isSamePath(normOut, auditDir)) {
      err.println("heal --cross-plane --output must not equal any source directory");
      return 2;
    }
    boolean hasPitr = pitrDir != null && Files.isDirectory(pitrDir);
    boolean hasAudit = auditDir != null && Files.isDirectory(auditDir);
    boolean hasLca = lcaDir != null && Files.isDirectory(lcaDir);
    if (!hasPitr && !hasAudit && !hasLca) {
      err.println(
          "heal --cross-plane requires at least one existing source directory (--lca-dir, --pitr-dir, or --audit-dir)");
      return 2;
    }

    Files.createDirectories(outputDir);
    CrossPlaneRecoveryEngine engine = new CrossPlaneRecoveryEngine();
    List<String> reportLines = new ArrayList<>();
    int exactRecoveries = 0;
    int degradedRecoveries = 0;
    int unrecoverableFaults = 0;

    try (LcpArchiveEngine pitr =
            hasPitr ? LcpArchiveEngine.openReadOnly(pitrDir, PitrConfig.defaults()) : null;
        LcauArchiveEngine audit =
            hasAudit ? LcauArchiveEngine.openReadOnly(auditDir, AuditConfig.defaults(), pitr) : null) {

      // 1. PITR Tier 1-4 heal + Tier 5 octant cross-plane recovery into outputDir/snapshots.
      if (pitr != null) {
        Path outPitrDir = outputDir.resolve("snapshots");
        LcpArchiveEngine.HealReport pitrHeal = pitr.heal(outPitrDir);
        reportLines.add(
            "plane=LCP epochsRecovered="
                + pitrHeal.epochsRecovered()
                + " slabsRecovered="
                + pitrHeal.slabsRecovered()
                + " secDedRepairs="
                + pitrHeal.secDedRepairs()
                + " mirrorFailovers="
                + pitrHeal.mirrorFailovers());

        // Inspect resiliently for per-octant faults and attempt Tier 5 recovery.
        Map<String, int[][]> healedChunksByEpoch = new LinkedHashMap<>();
        List<Long> epochIds = pitr.listEpochIds();
        for (long epochId : epochIds) {
          EpochSnapshot snap;
          try {
            snap = pitr.loadEpoch(epochId);
          } catch (IOException ex) {
            unrecoverableFaults++;
            reportLines.add(
                "fault plane=LCP epochId="
                    + epochId
                    + " provenance="
                    + RecoveryProvenance.UNRECOVERABLE
                    + " detail="
                    + ex.getMessage());
            continue;
          }
          for (LcpEpochMap.MapEntry me : snap.entries().values()) {
            if (me.key().layerId() != 0 || me.anchorBlockId() <= 0L) {
              continue;
            }
            int cx = (me.key().rx() << 5) | (me.key().localIdx() & 31);
            int cz = (me.key().rz() << 5) | ((me.key().localIdx() >>> 5) & 31);
            long[] secRefs;
            try {
              secRefs = pitr.merklePool().decodeChunkRoot(me.anchorBlockId());
            } catch (IOException ex) {
              unrecoverableFaults++;
              reportLines.add(
                  "fault plane=LCP epochId="
                      + epochId
                      + " chunk=("
                      + cx
                      + ","
                      + cz
                      + ") provenance="
                      + RecoveryProvenance.UNRECOVERABLE
                      + " detail="
                      + ex.getMessage());
              continue;
            }
            for (int s = 0; s < secRefs.length; s++) {
              List<LcpFault> secFaults = new ArrayList<>();
              int secY = LcpArchiveEngine.DEFAULT_MIN_SECTION_Y + s;
              int[] resilientVoxels;
              try {
                resilientVoxels =
                    pitr.merklePool()
                        .decodeSectionResilient(
                            secRefs[s],
                            me.key().worldId(),
                            me.key().rx(),
                            me.key().rz(),
                            me.key().localIdx(),
                            secY,
                            epochId,
                            secFaults);
              } catch (IOException ex) {
                unrecoverableFaults++;
                reportLines.add(
                    "fault plane=LCP epochId="
                        + epochId
                        + " chunk=("
                        + cx
                        + ","
                        + cz
                        + ") secY="
                        + secY
                        + " provenance="
                        + RecoveryProvenance.UNRECOVERABLE
                        + " detail="
                        + ex.getMessage());
                continue;
              }
              if (secFaults.isEmpty()) {
                continue;
              }
              boolean sectionRepaired = false;
              for (LcpFault f : secFaults) {
                if (f.octantIdx() < 0) {
                  unrecoverableFaults++;
                  reportLines.add(
                      "fault plane=LCP epochId="
                          + epochId
                          + " chunk=("
                          + cx
                          + ","
                          + cz
                          + ") secY="
                          + secY
                          + " provenance="
                          + RecoveryProvenance.UNRECOVERABLE
                          + " detail="
                          + f.detail());
                  continue;
                }
                CrossPlaneRecoveryEngine.OctantRecoveryResult octRes =
                    engine.recoverCorruptLcpOctant(
                        me.key().worldId(),
                        cx,
                        cz,
                        secY,
                        f.octantIdx(),
                        epochId,
                        pitr,
                        audit,
                        null);
                reportLines.add(
                    "fault plane=LCP epochId="
                        + epochId
                        + " chunk=("
                        + cx
                        + ","
                        + cz
                        + ") secY="
                        + secY
                        + " octant="
                        + f.octantIdx()
                        + " direction="
                        + octRes.direction()
                        + " provenance="
                        + octRes.provenance());
                if (octRes.provenance().isExact() && octRes.mortonOctant64() != null) {
                  LeafVoxelGeometry.writeMortonOctantIntoYzx(
                      resilientVoxels, f.octantIdx(), octRes.mortonOctant64());
                  exactRecoveries++;
                  sectionRepaired = true;
                } else if (octRes.provenance() == RecoveryProvenance.UNRECOVERABLE) {
                  unrecoverableFaults++;
                } else {
                  degradedRecoveries++;
                }
              }
              if (sectionRepaired) {
                String chunkKey = epochId + "|" + me.key().worldId() + "|" + cx + "|" + cz;
                int[][] chunkSections = healedChunksByEpoch.get(chunkKey);
                if (chunkSections == null) {
                  chunkSections = new int[secRefs.length][];
                  for (int j = 0; j < secRefs.length; j++) {
                    chunkSections[j] =
                        j == s
                            ? resilientVoxels
                            : pitr.merklePool()
                                .decodeSectionResilient(
                                    secRefs[j],
                                    me.key().worldId(),
                                    me.key().rx(),
                                    me.key().rz(),
                                    me.key().localIdx(),
                                    LcpArchiveEngine.DEFAULT_MIN_SECTION_Y + j,
                                    epochId,
                                    new ArrayList<>());
                  }
                  healedChunksByEpoch.put(chunkKey, chunkSections);
                } else {
                  chunkSections[s] = resilientVoxels;
                }
              }
            }
          }
        }
        if (!healedChunksByEpoch.isEmpty()) {
          // Persist Tier 5 repaired sections as a new healed epoch inside outPitrDir (source untouched).
          try (LcpArchiveEngine outPitr =
              LcpArchiveEngine.openWritable(outPitrDir, PitrConfig.defaults())) {
            LcpArchiveEngine.EpochBuilder builder =
                outPitr.beginEpoch(System.currentTimeMillis(), io.github.dailystruggle.anvil.pitr.LcpArchiveFormat.EpochTier.HOT);
            for (Map.Entry<String, int[][]> entry : healedChunksByEpoch.entrySet()) {
              String[] parts = entry.getKey().split("\\|");
              builder.putChunkVoxels(
                  parts[1],
                  Integer.parseInt(parts[2]),
                  Integer.parseInt(parts[3]),
                  entry.getValue());
            }
            builder.commit();
          }
        }
      }

      // 2. Audit verification + Tier 5 SYNTHETIC_NET_DIFF bridge into outputDir/actions.
      if (audit != null) {
        LcauArchiveEngine.VerifyReport auditReport;
        try {
          auditReport = audit.verify();
        } catch (IOException ex) {
          auditReport =
              new LcauArchiveEngine.VerifyReport(
                  false,
                  audit.zoneEntries().size(),
                  0,
                  0,
                  0,
                  0,
                  List.of(new LcauFault(worldId, 0, 0, -1, 0L, ex.getMessage())));
        }
        Path outAuditDir = outputDir.resolve("actions");
        try (LcauArchiveEngine outAudit =
            LcauArchiveEngine.openWritable(outAuditDir, AuditConfig.defaults(), null)) {
          Map<Long, ZoneEntry> zoneByEpoch = new LinkedHashMap<>();
          for (ZoneEntry ze : audit.zoneEntries()) {
            zoneByEpoch.put(ze.epochId(), ze);
          }
          List<LcauFault> dataFaults = new ArrayList<>();
          for (LcauFault f : auditReport.faults()) {
            if (!f.detail().startsWith("Sidecar corruption:")) {
              dataFaults.add(f);
            }
          }
          java.util.Set<Long> epochsWithChunkFaults = new java.util.HashSet<>();
          for (LcauFault f : dataFaults) {
            if (f.chunkLocalIdx() >= 0) {
              epochsWithChunkFaults.add(f.epochId());
            }
          }
          if (dataFaults.isEmpty()) {
            for (ZoneEntry ze : audit.zoneEntries()) {
              List<AuditEvent> segEvents = new ArrayList<>();
              for (int localIdx = 0; localIdx < 1024; localIdx++) {
                if (ze.hasChunk(localIdx)) {
                  segEvents.addAll(
                      audit.decodeChunkEventsInSegment(
                          ze, localIdx, Integer.MIN_VALUE, Integer.MAX_VALUE));
                }
              }
              if (!segEvents.isEmpty()) {
                outAudit.appendRegionEpoch(ze.worldId(), ze.rx(), ze.rz(), segEvents, 0L, 0L);
              }
            }
            reportLines.add(
                "plane=LCAU healthy=true segments=" + auditReport.segmentsChecked());
          } else {
            for (LcauFault f : dataFaults) {
              if (f.chunkLocalIdx() < 0
                  && "Segment CRC-32C mismatch".equals(f.detail())
                  && epochsWithChunkFaults.contains(f.epochId())) {
                continue;
              }
              ZoneEntry ze = zoneByEpoch.get(f.epochId());
              if (ze != null
                  && pitr != null
                  && ze.pitrStartEpochId() > 0L
                  && ze.pitrEndEpochId() > 0L
                  && f.chunkLocalIdx() >= 0) {
                int cx = (ze.rx() << 5) | (f.chunkLocalIdx() & 31);
                int cz = (ze.rz() << 5) | ((f.chunkLocalIdx() >>> 5) & 31);
                CrossPlaneRecoveryEngine.AuditEpochRecoveryResult syn =
                    engine.recoverCorruptLcauChunkEpoch(
                        ze.worldId(),
                        cx,
                        cz,
                        ze.pitrStartEpochId(),
                        ze.pitrEndEpochId(),
                        ze.maxTick(),
                        pitr);
                reportLines.add(
                    "fault plane=LCAU epochId="
                        + ze.epochId()
                        + " chunk=("
                        + cx
                        + ","
                        + cz
                        + ") provenance="
                        + syn.provenance()
                        + " syntheticEvents="
                        + syn.syntheticEvents().size());
                if (syn.provenance() == RecoveryProvenance.SYNTHETIC_NET_DIFF) {
                  degradedRecoveries++;
                  if (!syn.syntheticEvents().isEmpty()) {
                    outAudit.appendRegionEpoch(
                        ze.worldId(), ze.rx(), ze.rz(), syn.syntheticEvents(), 0L, 0L);
                  }
                } else {
                  unrecoverableFaults++;
                }
              } else {
                unrecoverableFaults++;
                reportLines.add(
                    "fault plane=LCAU epochId="
                        + f.epochId()
                        + " provenance="
                        + RecoveryProvenance.UNRECOVERABLE
                        + " detail="
                        + f.detail());
              }
            }
          }
        }
      }

      // 3. Live .lca Tier 1-2 heal + Tier 5 section report into outputDir/region.
      if (hasLca) {
        Path outLcaDir = outputDir.resolve("region");
        Files.createDirectories(outLcaDir);
        List<Path> lcaFiles = new ArrayList<>();
        try (Stream<Path> s = Files.list(lcaDir)) {
          s.filter(p -> p.getFileName().toString().endsWith(".lca")).forEach(lcaFiles::add);
        }
        lcaFiles.sort(Comparator.comparing(p -> p.getFileName().toString()));
        for (Path srcRegion : lcaFiles) {
          Path dstRegion = outLcaDir.resolve(srcRegion.getFileName());
          byte[] regionBytes = Files.readAllBytes(srcRegion);
          int regionFaults = 0;
          try {
            LcaRegionReader.RecoveryReport lcaHeal =
                LcaRegionReader.healRegionBitRot(regionBytes);
            Files.write(dstRegion, regionBytes);
            reportLines.add(
                "plane=LCA file="
                    + srcRegion.getFileName()
                    + " pointersHealed="
                    + lcaHeal.secDedHealedPointers()
                    + " slabsRecovered="
                    + lcaHeal.slabScanReconstructedPointers());
          } catch (IOException ex) {
            regionFaults = 1;
            reportLines.add(
                "plane=LCA file="
                    + srcRegion.getFileName()
                    + " tier12Error="
                    + ex.getMessage());
          }
          if (regionFaults > 0) {
            int[] rxRz = parseRegionCoords(srcRegion.getFileName().toString());
            if (rxRz != null && pitr != null) {
              CrossPlaneRecoveryEngine.SectionRecoveryResult secRes =
                  engine.recoverCorruptLcaSection(
                      worldId,
                      rxRz[0] << 5,
                      rxRz[1] << 5,
                      0,
                      pitr,
                      audit,
                      List.of(),
                      true);
              reportLines.add(
                  "fault plane=LCA file="
                      + srcRegion.getFileName()
                      + " provenance="
                      + secRes.provenance()
                      + " anchorEpoch="
                      + secRes.anchorEpochId()
                      + " replayedEvents="
                      + secRes.replayedEvents());
              if (secRes.provenance().isExact()) {
                exactRecoveries++;
              } else if (secRes.provenance() == RecoveryProvenance.UNRECOVERABLE) {
                unrecoverableFaults++;
              } else {
                degradedRecoveries++;
              }
            } else {
              unrecoverableFaults += regionFaults;
            }
          }
        }
      }

      String summary =
          "crossPlaneHeal exactRecoveries="
              + exactRecoveries
              + " degradedRecoveries="
              + degradedRecoveries
              + " unrecoverableFaults="
              + unrecoverableFaults;
      reportLines.add(summary);
      Files.write(
          outputDir.resolve("cross-plane-heal-report.txt"),
          reportLines,
          StandardCharsets.UTF_8);
      for (String line : reportLines) {
        out.println(line);
      }

      if (unrecoverableFaults > 0) {
        return 1;
      }
      if (degradedRecoveries > 0 && !allowDegraded) {
        return 1;
      }
      return 0;
    }
  }

  private static boolean isSamePath(Path normOut, Path candidate) {
    return candidate != null && normOut.equals(candidate.toAbsolutePath().normalize());
  }

  private static int[] parseRegionCoords(String fileName) {
    if (!fileName.startsWith("r.") || !fileName.endsWith(".lca")) {
      return null;
    }
    String[] parts = fileName.split("\\.");
    if (parts.length != 4) {
      return null;
    }
    try {
      return new int[] {Integer.parseInt(parts[1]), Integer.parseInt(parts[2])};
    } catch (NumberFormatException ex) {
      return null;
    }
  }
}
