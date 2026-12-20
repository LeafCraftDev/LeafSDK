package io.github.dailystruggle.bytecode.ownership;

import io.github.dailystruggle.bytecode.ownership.ServerOwnershipGraphEngine.ScanMetrics;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipGraphEngine.ScanResult;
import io.github.dailystruggle.bytecode.ownership.SsaReferenceOwnershipAnalyzer.AnalysisBudget;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Zero-dependency CLI entrypoint for incremental 4-D server thread-ownership scanning.
 *
 * <p>Invoked by {@code GoldLeaf}'s Gradle {@code generateServerOwnershipSnapshot} task and by
 * {@code corpus-atlas ownership-scan}. Fails closed with non-zero exit codes on invalid arguments,
 * missing inputs, or corrupt snapshot I/O ({@code S-004}).
 *
 * <p>Usage:
 * <pre>
 *   ServerOwnershipCli --classes &lt;dir-or-jar&gt; [--classes &lt;dir-or-jar&gt; ...]
 *       [--cache &lt;full-cache.bin&gt;]
 *       [--out-contracts &lt;compact-contracts.bin&gt;]
 *       [--out-json &lt;report.json&gt;]
 *       [--git-rev &lt;rev&gt;]
 *       [--quiet]
 * </pre>
 *
 * @governedBy ADR-113
 * @governedBy ADR-115
 * @governedBy ADR-125
 * @governedBy ADR-126
 * @trace REQ-OWN-004
 * @trace REQ-OWN-006
 */
public final class ServerOwnershipCli {

    private ServerOwnershipCli() {
    }

    public static void main(String[] args) {
        int rc = run(args);
        if (rc != 0) {
            System.exit(rc);
        }
    }

    /**
     * Executes the CLI in-process and returns {@code 0} on success or a non-zero exit code on error.
     */
    public static int run(String[] args) {
        List<Path> classInputs = new ArrayList<>();
        Path cachePath = null;
        Path outContractsPath = null;
        Path outJsonPath = null;
        String gitRev = "";
        boolean quiet = false;

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "--classes" -> {
                    if (i + 1 >= args.length) {
                        System.err.println("ERROR: --classes requires a path argument");
                        return 2;
                    }
                    classInputs.add(Path.of(args[++i]));
                }
                case "--cache" -> {
                    if (i + 1 >= args.length) {
                        System.err.println("ERROR: --cache requires a path argument");
                        return 2;
                    }
                    cachePath = Path.of(args[++i]);
                }
                case "--out-contracts" -> {
                    if (i + 1 >= args.length) {
                        System.err.println("ERROR: --out-contracts requires a path argument");
                        return 2;
                    }
                    outContractsPath = Path.of(args[++i]);
                }
                case "--out-json" -> {
                    if (i + 1 >= args.length) {
                        System.err.println("ERROR: --out-json requires a path argument");
                        return 2;
                    }
                    outJsonPath = Path.of(args[++i]);
                }
                case "--git-rev" -> {
                    if (i + 1 >= args.length) {
                        System.err.println("ERROR: --git-rev requires a value");
                        return 2;
                    }
                    gitRev = args[++i];
                }
                case "--quiet" -> quiet = true;
                default -> {
                    System.err.println("ERROR: Unknown argument: " + arg);
                    return 2;
                }
            }
        }

        if (classInputs.isEmpty()) {
            System.err.println("ERROR: At least one --classes <dir-or-jar> input is required");
            return 2;
        }

        ServerOwnershipSnapshot previous = null;
        if (cachePath != null && Files.exists(cachePath)) {
            try {
                previous = ServerOwnershipSnapshotCodec.readBinary(cachePath);
            } catch (IOException e) {
                // Fail-loud warning on corrupt cache, then rebuild cleanly from scratch (S-004).
                System.err.println("WARN: Existing ownership cache failed integrity check ("
                        + e.getMessage() + "); performing clean cold rebuild.");
                previous = null;
            }
        }

        try {
            ScanResult result = ServerOwnershipGraphEngine.scan(
                    classInputs, previous, AnalysisBudget.DEFAULT, gitRev);
            ServerOwnershipSnapshot fullSnapshot = result.snapshot();
            ScanMetrics metrics = result.metrics();

            if (cachePath != null) {
                ServerOwnershipSnapshotCodec.writeBinary(cachePath, fullSnapshot);
            }
            if (outContractsPath != null) {
                ServerOwnershipSnapshot compact = fullSnapshot.toCompactContracts();
                ServerOwnershipSnapshotCodec.writeBinary(outContractsPath, compact);
            }
            if (outJsonPath != null) {
                ServerOwnershipSnapshotCodec.writeJson(outJsonPath, fullSnapshot);
            }

            if (!quiet) {
                long highCount = fullSnapshot.findings().stream()
                        .filter(f -> ServerOwnershipGraphEngine.TIER_HIGH.equals(f.severityTier()))
                        .count();
                long hygieneCount = fullSnapshot.findings().stream()
                        .filter(f -> ServerOwnershipGraphEngine.TIER_HYGIENE.equals(f.severityTier()))
                        .count();
                long budgetCount = fullSnapshot.findings().stream()
                        .filter(f -> ServerOwnershipGraphEngine.TIER_BUDGET_EXCEEDED.equals(f.severityTier()))
                        .count();
                System.out.printf(
                        "ServerOwnershipCli: classes=%d (reanalyzed=%d, unchanged=%d, deleted=%d) "
                                + "methods=%d fixpointSteps=%d zeroHop=%s findings=[HIGH=%d, HYGIENE=%d, BUDGET=%d] "
                                + "elapsed=%dms%n",
                        metrics.totalClasses(),
                        metrics.reanalyzedClasses(),
                        metrics.unchangedClasses(),
                        metrics.deletedClasses(),
                        fullSnapshot.methodsByKey().size(),
                        metrics.fixpointIterations(),
                        metrics.zeroHopShortCircuit(),
                        highCount,
                        hygieneCount,
                        budgetCount,
                        metrics.elapsedMs());
            }
            return 0;
        } catch (IOException e) {
            System.err.println("ERROR: Ownership scan failed: " + e.getMessage());
            return 1;
        }
    }
}
