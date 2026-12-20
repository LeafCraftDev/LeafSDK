package io.github.dailystruggle.anvil.substrate;

/**
 * Explicit algebraic provenance classification returned by Tier 5 cross-plane fault recovery
 * operations ({@code SUBSTRATE-ICD-1.0} section 6.1, {@code S-004}).
 *
 * <p>Automated persistence back to authoritative storage files is permitted strictly for exact
 * outcomes ({@link #EXACT_HASH_VERIFIED} and {@link #EXACT_REPLAY}). Degraded outcomes
 * ({@link #BOUNDED_STALE_ANCHOR}, {@link #SYNTHETIC_NET_DIFF}) and {@link #UNRECOVERABLE} fail
 * closed on automated disk overwrite.</p>
 *
 * @governedBy anvil-api-ADR-009
 * @governedBy goldleaf-ADR-058
 * @governedBy ADR-115
 * @trace S-004
 */
public enum RecoveryProvenance {
  /** Reconstructed payload matches an intact 128-bit SHA-256 or Merkle hash digest. */
  EXACT_HASH_VERIFIED,

  /**
   * Reconstructed state passed strict event-by-event state continuity verification
   * ({@code curState == event.oldState()}) across an unbroken epoch span.
   */
  EXACT_REPLAY,

  /**
   * Intact prior snapshot anchor returned; post-anchor audit stream was absent, coalesced,
   * gap-damaged, or failed state continuity. Never permitted for automatic disk overwrite.
   */
  BOUNDED_STALE_ANCHOR,

  /**
   * Net voxel state delta reconstructed via Merkle diff across intact boundary snapshots;
   * per-actor attribution and intermediate intra-epoch transitions were lost.
   */
  SYNTHETIC_NET_DIFF,

  /** No intact sibling plane covers the corrupted target, or candidate verification failed. */
  UNRECOVERABLE;

  /** Returns {@code true} if the reconstructed bytes are algebraically exact. */
  public boolean isExact() {
    return this == EXACT_HASH_VERIFIED || this == EXACT_REPLAY;
  }

  /**
   * Returns {@code true} if callers may atomically persist the reconstructed payload back to the
   * authoritative on-disk container ({@code SUB-04}, {@code S-004}).
   */
  public boolean allowsAutomaticDiskPersistence() {
    return isExact();
  }
}
