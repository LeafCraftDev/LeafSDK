package io.github.dailystruggle.anvil.substrate;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;

/**
 * Leaf Tier 0 service provider interface allowing {@code LcaHistoryCli} (in {@code anvil.audit}) to
 * invoke Tier 5 cross-plane recovery (in {@code anvil.recovery}) via {@link java.util.ServiceLoader}
 * without introducing a package cycle ({@code ADR-115}).
 *
 * @governedBy anvil-api-ADR-009
 * @governedBy ADR-115
 * @trace S-004
 */
public interface CrossPlaneHealCliSpi {

  /**
   * Executes non-mutating Tier 5 combinatorial cross-plane healing into {@code outputDir}.
   *
   * @return CLI exit code ({@code 0} = clean/exact recovery, {@code 1} = degraded/unrecoverable
   *     fault, {@code 2} = invalid arguments)
   */
  int runCrossPlaneHeal(
      Path lcaDir,
      Path pitrDir,
      Path auditDir,
      Path outputDir,
      String worldId,
      boolean allowDegraded,
      PrintStream out,
      PrintStream err)
      throws IOException;
}
