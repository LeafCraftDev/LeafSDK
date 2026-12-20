package io.github.dailystruggle.bytecode.ownership;

import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.BridgeStatus;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.ObjectOwnership;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.SafetyDischargeKind;
import io.github.dailystruggle.bytecode.ownership.OwnershipLattice.ThreadDomain;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.CachedCallEdge;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.CachedFieldAccess;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.CachedFieldDecl;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.CachedMethodFacts;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.ClassCachedRawFacts;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.ClassOwnershipEntry;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.MethodOwnershipSummary;
import io.github.dailystruggle.bytecode.ownership.ServerOwnershipSnapshot.OwnershipFinding;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/**
 * Fail-closed binary and JSON persistence codec for {@link ServerOwnershipSnapshot}.
 *
 * <p>Binary wire header:
 * <ul>
 *   <li>4-byte magic: {@code "GLOW"}</li>
 *   <li>2-byte schema version ({@link ServerOwnershipSnapshot#SCHEMA_VERSION})</li>
 *   <li>2-byte flags ({@code 1 = FULL_CACHE}, {@code 2 = COMPACT_CONTRACTS})</li>
 *   <li>32-byte SHA-256 digest of the compressed payload bytes</li>
 *   <li>4-byte signed payload length followed by GZIP-compressed interned-string-pool payload</li>
 * </ul>
 *
 * <p>Writes atomically via temporary sibling file + POSIX {@link StandardCopyOption#ATOMIC_MOVE}
 * and rejects bad magic, unsupported schema versions, truncated inputs, or checksum mismatches
 * with explicit {@link IOException} ({@code S-004}).
 *
 * @governedBy ADR-113
 * @governedBy ADR-115
 * @governedBy ADR-125
 * @governedBy ADR-126
 * @trace REQ-OWN-004
 * @trace REQ-OWN-006
 */
public final class ServerOwnershipSnapshotCodec {

    public static final byte[] MAGIC = new byte[]{'G', 'L', 'O', 'W'};
    public static final short FLAG_FULL_CACHE = 1;
    public static final short FLAG_COMPACT_CONTRACTS = 2;

    private static final int MAX_PAYLOAD_BYTES = 256 * 1024 * 1024; // 256 MiB safety cap

    private ServerOwnershipSnapshotCodec() {
    }

    /**
     * Serializes {@code snapshot} to {@code targetPath} atomically using a temporary file and
     * {@link StandardCopyOption#ATOMIC_MOVE}.
     */
    public static void writeBinary(Path targetPath, ServerOwnershipSnapshot snapshot) throws IOException {
        Objects.requireNonNull(targetPath, "targetPath");
        Objects.requireNonNull(snapshot, "snapshot");
        byte[] encoded = encodeBinaryBytes(snapshot);
        writeAtomic(targetPath, encoded);
    }

    /**
     * Encodes {@code snapshot} into its verified binary wire representation.
     */
    public static byte[] encodeBinaryBytes(ServerOwnershipSnapshot snapshot) throws IOException {
        Objects.requireNonNull(snapshot, "snapshot");
        byte[] compressedPayload = encodeCompressedPayload(snapshot);
        byte[] sha256 = sha256(compressedPayload);

        ByteArrayOutputStream outBytes = new ByteArrayOutputStream(44 + compressedPayload.length);
        try (DataOutputStream out = new DataOutputStream(outBytes)) {
            out.write(MAGIC);
            out.writeShort(snapshot.schemaVersion());
            out.writeShort(snapshot.isCompact() ? FLAG_COMPACT_CONTRACTS : FLAG_FULL_CACHE);
            out.write(sha256);
            out.writeInt(compressedPayload.length);
            out.write(compressedPayload);
        }
        return outBytes.toByteArray();
    }

    /**
     * Reads and validates a binary {@link ServerOwnershipSnapshot} from {@code sourcePath}.
     * Fails closed with {@link IOException} on magic, version, truncation, or SHA-256 mismatch.
     */
    public static ServerOwnershipSnapshot readBinary(Path sourcePath) throws IOException {
        Objects.requireNonNull(sourcePath, "sourcePath");
        try (InputStream raw = new BufferedInputStream(Files.newInputStream(sourcePath))) {
            return readBinary(raw);
        }
    }

    /**
     * Reads and validates a binary {@link ServerOwnershipSnapshot} from an {@link InputStream}.
     * Fails closed with {@link IOException} on magic, version, truncation, or SHA-256 mismatch.
     */
    public static ServerOwnershipSnapshot readBinary(InputStream input) throws IOException {
        Objects.requireNonNull(input, "input");
        DataInputStream in = new DataInputStream(input);
        byte[] magic = new byte[4];
        in.readFully(magic);
        if (!Arrays.equals(MAGIC, magic)) {
            throw new IOException("Invalid ownership snapshot magic header (expected GLOW)");
        }
        int schemaVersion = in.readUnsignedShort();
        if (schemaVersion != ServerOwnershipSnapshot.SCHEMA_VERSION) {
            throw new IOException("Unsupported ownership snapshot schema version: " + schemaVersion);
        }
        short flags = in.readShort();
        if (flags != FLAG_FULL_CACHE && flags != FLAG_COMPACT_CONTRACTS) {
            throw new IOException("Invalid ownership snapshot flags: " + flags);
        }
        boolean compact = (flags == FLAG_COMPACT_CONTRACTS);

        byte[] expectedSha = new byte[32];
        in.readFully(expectedSha);

        int payloadLen = in.readInt();
        if (payloadLen <= 0 || payloadLen > MAX_PAYLOAD_BYTES) {
            throw new IOException("Invalid ownership snapshot payload length: " + payloadLen);
        }
        byte[] payload = new byte[payloadLen];
        in.readFully(payload);

        byte[] actualSha = sha256(payload);
        if (!Arrays.equals(expectedSha, actualSha)) {
            throw new IOException("Ownership snapshot SHA-256 integrity check failed");
        }

        return decodeCompressedPayload(schemaVersion, compact, payload);
    }

    /**
     * Exports {@code snapshot} to a structured UTF-8 JSON report atomically for {@code corpus-atlas}
     * SQLite WAL mirror ingestion.
     */
    public static void writeJson(Path targetPath, ServerOwnershipSnapshot snapshot) throws IOException {
        Objects.requireNonNull(targetPath, "targetPath");
        Objects.requireNonNull(snapshot, "snapshot");
        StringBuilder sb = new StringBuilder(65536);
        sb.append("{\n");
        sb.append("  \"schema_version\": ").append(snapshot.schemaVersion()).append(",\n");
        sb.append("  \"compact\": ").append(snapshot.isCompact()).append(",\n");
        sb.append("  \"build_timestamp_epoch_ms\": ").append(snapshot.buildTimestampEpochMs()).append(",\n");
        sb.append("  \"git_rev\": ").append(jsonString(snapshot.gitRev())).append(",\n");

        sb.append("  \"classes\": [\n");
        int classIdx = 0;
        int classTotal = snapshot.classes().size();
        for (ClassOwnershipEntry cls : snapshot.classes().values()) {
            sb.append("    {\"class_name\": ").append(jsonString(cls.className()))
                    .append(", \"class_sha256\": ").append(jsonString(cls.classSha256()))
                    .append(", \"super_class\": ").append(jsonString(cls.superClass()))
                    .append(", \"interfaces\": ").append(jsonStringList(cls.interfaces()))
                    .append('}');
            if (++classIdx < classTotal) {
                sb.append(',');
            }
            sb.append('\n');
        }
        sb.append("  ],\n");

        sb.append("  \"methods\": [\n");
        int methodIdx = 0;
        int methodTotal = snapshot.methodsByKey().size();
        for (MethodOwnershipSummary ms : snapshot.methodsByKey().values()) {
            sb.append("    {\"method_key\": ").append(jsonString(ms.methodKey()))
                    .append(", \"class_name\": ").append(jsonString(ms.ownerClass()))
                    .append(", \"method_name\": ").append(jsonString(ms.methodName()))
                    .append(", \"descriptor\": ").append(jsonString(ms.descriptor()))
                    .append(", \"required_thread_domain\": ").append(jsonString(ms.requiredThreadDomain().name()))
                    .append(", \"param_ownership\": [");
            for (int i = 0; i < ms.paramOwnershipReqs().size(); i++) {
                if (i > 0) {
                    sb.append(", ");
                }
                sb.append(jsonString(ms.paramOwnershipReqs().get(i).name()));
            }
            sb.append("], \"return_ownership\": ").append(jsonString(ms.returnOwnership().name()))
                    .append(", \"bridge_status\": ").append(jsonString(ms.bridgeStatus().name()))
                    .append(", \"discharges\": [");
            int dIdx = 0;
            for (SafetyDischargeKind d : ms.discharges()) {
                if (dIdx++ > 0) {
                    sb.append(", ");
                }
                sb.append(jsonString(d.name()));
            }
            sb.append("], \"mutates_shared_state\": ").append(ms.mutatesSharedState())
                    .append(", \"invokes_region_assertion\": ").append(ms.invokesRegionAssertion())
                    .append(", \"summary_fingerprint\": ").append(jsonString(ms.summaryFingerprint()))
                    .append('}');
            if (++methodIdx < methodTotal) {
                sb.append(',');
            }
            sb.append('\n');
        }
        sb.append("  ],\n");

        sb.append("  \"findings\": [\n");
        int fIdx = 0;
        int fTotal = snapshot.findings().size();
        for (OwnershipFinding f : snapshot.findings()) {
            sb.append("    {\"fingerprint\": ").append(jsonString(f.fingerprint()))
                    .append(", \"severity_tier\": ").append(jsonString(f.severityTier()))
                    .append(", \"rule_id\": ").append(jsonString(f.ruleId()))
                    .append(", \"entrypoint_method\": ").append(jsonString(f.entrypointMethod()))
                    .append(", \"call_chain\": ").append(jsonStringList(f.callChain()))
                    .append(", \"offending_origin\": ").append(jsonString(f.offendingOrigin()))
                    .append(", \"violated_sink\": ").append(jsonString(f.violatedSink()))
                    .append(", \"class_name\": ").append(jsonString(f.className()))
                    .append(", \"source_line\": ").append(f.sourceLine())
                    .append('}');
            if (++fIdx < fTotal) {
                sb.append(',');
            }
            sb.append('\n');
        }
        sb.append("  ]\n");
        sb.append("}\n");

        writeAtomic(targetPath, sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    // -------------------------------------------------------------------------
    // Interned Binary Payload Encoder / Decoder
    // -------------------------------------------------------------------------

    private static byte[] encodeCompressedPayload(ServerOwnershipSnapshot snapshot) throws IOException {
        StringPoolWriter pool = new StringPoolWriter();
        ByteArrayOutputStream bodyBytes = new ByteArrayOutputStream(65536);
        try (DataOutputStream body = new DataOutputStream(bodyBytes)) {
            body.writeLong(snapshot.buildTimestampEpochMs());
            body.writeInt(pool.intern(snapshot.gitRev()));

            body.writeInt(snapshot.classes().size());
            for (ClassOwnershipEntry cls : snapshot.classes().values()) {
                body.writeInt(pool.intern(cls.className()));
                body.writeInt(pool.intern(cls.classSha256()));
                body.writeInt(pool.internNullable(cls.superClass()));
                body.writeInt(cls.interfaces().size());
                for (String iface : cls.interfaces()) {
                    body.writeInt(pool.intern(iface));
                }
                body.writeInt(cls.methods().size());
                for (MethodOwnershipSummary ms : cls.methods()) {
                    body.writeInt(pool.intern(ms.methodName()));
                    body.writeInt(pool.intern(ms.descriptor()));
                    body.writeByte(ms.requiredThreadDomain().ordinal());
                    body.writeShort(ms.paramOwnershipReqs().size());
                    for (ObjectOwnership oo : ms.paramOwnershipReqs()) {
                        body.writeByte(oo.ordinal());
                    }
                    body.writeByte(ms.returnOwnership().ordinal());
                    body.writeByte(ms.bridgeStatus().ordinal());
                    body.writeShort(encodeDischargeMask(ms.discharges()));
                    byte mFlags = 0;
                    if (ms.mutatesSharedState()) {
                        mFlags |= 1;
                    }
                    if (ms.invokesRegionAssertion()) {
                        mFlags |= 2;
                    }
                    body.writeByte(mFlags);
                    body.writeInt(pool.intern(ms.summaryFingerprint()));
                }
            }

            body.writeInt(snapshot.findings().size());
            for (OwnershipFinding f : snapshot.findings()) {
                body.writeInt(pool.intern(f.fingerprint()));
                body.writeInt(pool.intern(f.severityTier()));
                body.writeInt(pool.intern(f.ruleId()));
                body.writeInt(pool.intern(f.entrypointMethod()));
                body.writeInt(f.callChain().size());
                for (String step : f.callChain()) {
                    body.writeInt(pool.intern(step));
                }
                body.writeInt(pool.intern(f.offendingOrigin()));
                body.writeInt(pool.intern(f.violatedSink()));
                body.writeInt(pool.intern(f.className()));
                body.writeInt(f.sourceLine());
            }

            if (!snapshot.isCompact()) {
                body.writeInt(snapshot.rawFactsByClass().size());
                for (ClassCachedRawFacts rf : snapshot.rawFactsByClass().values()) {
                    body.writeInt(pool.intern(rf.className()));
                    body.writeInt(pool.intern(rf.classSha256()));
                    body.writeInt(rf.accessFlags());
                    body.writeInt(pool.internNullable(rf.superClass()));
                    body.writeInt(rf.interfaces().size());
                    for (String iface : rf.interfaces()) {
                        body.writeInt(pool.intern(iface));
                    }
                    body.writeInt(rf.declaredFields().size());
                    for (CachedFieldDecl fd : rf.declaredFields()) {
                        body.writeInt(pool.intern(fd.name()));
                        body.writeInt(pool.intern(fd.descriptor()));
                        body.writeInt(fd.accessFlags());
                    }
                    body.writeInt(rf.methods().size());
                    for (CachedMethodFacts mf : rf.methods()) {
                        body.writeInt(pool.intern(mf.methodName()));
                        body.writeInt(pool.intern(mf.descriptor()));
                        body.writeInt(mf.accessFlags());
                        body.writeInt(mf.firstSourceLine());
                        byte bFlags = 0;
                        if (mf.budgetExceeded()) {
                            bFlags |= 1;
                        }
                        if (mf.invokesRegionAssertion()) {
                            bFlags |= 2;
                        }
                        if (mf.acquiresAnyLock()) {
                            bFlags |= 4;
                        }
                        body.writeByte(bFlags);
                        body.writeInt(pool.internNullable(mf.budgetReason()));
                        body.writeByte(mf.localReturnOwnership().ordinal());

                        body.writeInt(mf.fieldAccesses().size());
                        for (CachedFieldAccess fa : mf.fieldAccesses()) {
                            body.writeInt(fa.sourceLine());
                            byte faFlags = 0;
                            if (fa.write()) faFlags |= 1;
                            if (fa.staticAccess()) faFlags |= 2;
                            if (fa.receiverGuarded()) faFlags |= 4;
                            if (fa.receiverIsThis()) faFlags |= 8;
                            if (fa.receiverIsFresh()) faFlags |= 16;
                            if (fa.initializedSynchronizedWrapper()) faFlags |= 32;
                            body.writeByte(faFlags);
                            body.writeInt(pool.intern(fa.fieldOwner()));
                            body.writeInt(pool.intern(fa.fieldName()));
                            body.writeInt(pool.intern(fa.fieldDescriptor()));
                            body.writeInt(pool.internNullable(fa.receiverProvenance()));
                            body.writeInt(pool.internNullable(fa.receiverTypeDesc()));
                            body.writeShort(fa.activeLocks().size());
                            for (String lk : fa.activeLocks()) {
                                body.writeInt(pool.intern(lk));
                            }
                        }

                        body.writeInt(mf.callEdges().size());
                        for (CachedCallEdge ce : mf.callEdges()) {
                            body.writeInt(ce.sourceLine());
                            body.writeShort(ce.opcode());
                            body.writeInt(pool.intern(ce.targetOwner()));
                            body.writeInt(pool.intern(ce.targetName()));
                            body.writeInt(pool.intern(ce.targetDescriptor()));
                            byte ceFlags = 0;
                            if (ce.lambdaEdge()) ceFlags |= 1;
                            if (ce.receiverGuarded()) ceFlags |= 2;
                            body.writeByte(ceFlags);
                            body.writeInt(pool.internNullable(ce.receiverProvenance()));
                            body.writeInt(pool.internNullable(ce.receiverOriginKind()));
                            body.writeInt(pool.internNullable(ce.receiverOriginMethod()));
                            int argCount = ce.argOriginKinds().size();
                            body.writeShort(argCount);
                            for (int a = 0; a < argCount; a++) {
                                body.writeInt(pool.internNullable(ce.argOriginKinds().get(a)));
                                body.writeInt(pool.internNullable(
                                        a < ce.argOriginMethods().size() ? ce.argOriginMethods().get(a) : null));
                                body.writeBoolean(a < ce.argGuarded().size() && ce.argGuarded().get(a));
                            }
                            body.writeShort(ce.activeLocks().size());
                            for (String lk : ce.activeLocks()) {
                                body.writeInt(pool.intern(lk));
                            }
                        }
                    }
                }
            }
        }

        ByteArrayOutputStream gzOutBytes = new ByteArrayOutputStream(32768);
        try (DataOutputStream gzOut = new DataOutputStream(
                new BufferedOutputStream(new GZIPOutputStream(gzOutBytes)))) {
            List<String> strings = pool.strings();
            gzOut.writeInt(strings.size());
            for (String s : strings) {
                byte[] utf8 = s.getBytes(StandardCharsets.UTF_8);
                gzOut.writeInt(utf8.length);
                gzOut.write(utf8);
            }
            byte[] rawBody = bodyBytes.toByteArray();
            gzOut.write(rawBody);
        }
        return gzOutBytes.toByteArray();
    }

    private static ServerOwnershipSnapshot decodeCompressedPayload(
            int schemaVersion,
            boolean compact,
            byte[] compressedPayload) throws IOException {
        ThreadDomain[] domains = ThreadDomain.values();
        ObjectOwnership[] ownerships = ObjectOwnership.values();
        BridgeStatus[] bridges = BridgeStatus.values();

        try (DataInputStream in = new DataInputStream(
                new BufferedInputStream(new GZIPInputStream(new ByteArrayInputStream(compressedPayload))))) {
            int strCount = in.readInt();
            if (strCount < 0 || strCount > 10_000_000) {
                throw new IOException("Invalid string pool count: " + strCount);
            }
            String[] pool = new String[strCount];
            for (int i = 0; i < strCount; i++) {
                int len = in.readInt();
                if (len < 0 || len > 16 * 1024 * 1024) {
                    throw new IOException("Invalid string pool entry length: " + len);
                }
                byte[] utf8 = new byte[len];
                in.readFully(utf8);
                pool[i] = new String(utf8, StandardCharsets.UTF_8);
            }

            long buildTs = in.readLong();
            String gitRev = readPoolStr(pool, in.readInt());

            int classCount = in.readInt();
            Map<String, ClassOwnershipEntry> classes = new LinkedHashMap<>(classCount * 2);
            for (int c = 0; c < classCount; c++) {
                String clsName = readPoolStr(pool, in.readInt());
                String clsSha = readPoolStr(pool, in.readInt());
                String superCls = readPoolNullable(pool, in.readInt());
                int ifaceCount = in.readInt();
                List<String> ifaces = new ArrayList<>(ifaceCount);
                for (int i = 0; i < ifaceCount; i++) {
                    ifaces.add(readPoolStr(pool, in.readInt()));
                }
                int methodCount = in.readInt();
                List<MethodOwnershipSummary> methods = new ArrayList<>(methodCount);
                for (int m = 0; m < methodCount; m++) {
                    String mName = readPoolStr(pool, in.readInt());
                    String mDesc = readPoolStr(pool, in.readInt());
                    ThreadDomain domain = enumAt(domains, in.readUnsignedByte(), "ThreadDomain");
                    int pCount = in.readUnsignedShort();
                    List<ObjectOwnership> paramReqs = new ArrayList<>(pCount);
                    for (int p = 0; p < pCount; p++) {
                        paramReqs.add(enumAt(ownerships, in.readUnsignedByte(), "ObjectOwnership"));
                    }
                    ObjectOwnership retOwn = enumAt(ownerships, in.readUnsignedByte(), "ObjectOwnership");
                    BridgeStatus bridge = enumAt(bridges, in.readUnsignedByte(), "BridgeStatus");
                    Set<SafetyDischargeKind> discharges = decodeDischargeMask(in.readUnsignedShort());
                    int mFlags = in.readUnsignedByte();
                    boolean mutatesShared = (mFlags & 1) != 0;
                    boolean invokesAssert = (mFlags & 2) != 0;
                    String fp = readPoolStr(pool, in.readInt());
                    methods.add(new MethodOwnershipSummary(
                            clsName, mName, mDesc, domain, paramReqs, retOwn, bridge,
                            discharges, mutatesShared, invokesAssert, fp));
                }
                classes.put(clsName, new ClassOwnershipEntry(clsName, clsSha, superCls, ifaces, methods));
            }

            int findingCount = in.readInt();
            List<OwnershipFinding> findings = new ArrayList<>(findingCount);
            for (int f = 0; f < findingCount; f++) {
                String fp = readPoolStr(pool, in.readInt());
                String tier = readPoolStr(pool, in.readInt());
                String ruleId = readPoolStr(pool, in.readInt());
                String entry = readPoolStr(pool, in.readInt());
                int chainLen = in.readInt();
                List<String> chain = new ArrayList<>(chainLen);
                for (int k = 0; k < chainLen; k++) {
                    chain.add(readPoolStr(pool, in.readInt()));
                }
                String origin = readPoolStr(pool, in.readInt());
                String sink = readPoolStr(pool, in.readInt());
                String clsName = readPoolStr(pool, in.readInt());
                int line = in.readInt();
                findings.add(new OwnershipFinding(fp, tier, ruleId, entry, chain, origin, sink, clsName, line));
            }

            Map<String, ClassCachedRawFacts> rawFacts = new LinkedHashMap<>();
            if (!compact) {
                int rawCount = in.readInt();
                for (int r = 0; r < rawCount; r++) {
                    String clsName = readPoolStr(pool, in.readInt());
                    String clsSha = readPoolStr(pool, in.readInt());
                    int accFlags = in.readInt();
                    String superCls = readPoolNullable(pool, in.readInt());
                    int ifaceCount = in.readInt();
                    List<String> ifaces = new ArrayList<>(ifaceCount);
                    for (int i = 0; i < ifaceCount; i++) {
                        ifaces.add(readPoolStr(pool, in.readInt()));
                    }
                    int fCount = in.readInt();
                    List<CachedFieldDecl> fields = new ArrayList<>(fCount);
                    for (int i = 0; i < fCount; i++) {
                        fields.add(new CachedFieldDecl(
                                readPoolStr(pool, in.readInt()),
                                readPoolStr(pool, in.readInt()),
                                in.readInt()));
                    }
                    int mCount = in.readInt();
                    List<CachedMethodFacts> methods = new ArrayList<>(mCount);
                    for (int m = 0; m < mCount; m++) {
                        String mName = readPoolStr(pool, in.readInt());
                        String mDesc = readPoolStr(pool, in.readInt());
                        int mAcc = in.readInt();
                        int firstLine = in.readInt();
                        int bFlags = in.readUnsignedByte();
                        boolean budgetExceeded = (bFlags & 1) != 0;
                        boolean invokesAssert = (bFlags & 2) != 0;
                        boolean acquiresLock = (bFlags & 4) != 0;
                        String budgetReason = readPoolNullable(pool, in.readInt());
                        ObjectOwnership localRet = enumAt(ownerships, in.readUnsignedByte(), "ObjectOwnership");

                        int faCount = in.readInt();
                        List<CachedFieldAccess> faList = new ArrayList<>(faCount);
                        for (int fa = 0; fa < faCount; fa++) {
                            int line = in.readInt();
                            int faFlags = in.readUnsignedByte();
                            String fOwner = readPoolStr(pool, in.readInt());
                            String fName = readPoolStr(pool, in.readInt());
                            String fDesc = readPoolStr(pool, in.readInt());
                            String recvProv = readPoolNullable(pool, in.readInt());
                            String recvType = readPoolNullable(pool, in.readInt());
                            int lkCount = in.readUnsignedShort();
                            List<String> locks = new ArrayList<>(lkCount);
                            for (int l = 0; l < lkCount; l++) {
                                locks.add(readPoolStr(pool, in.readInt()));
                            }
                            faList.add(new CachedFieldAccess(
                                    line,
                                    (faFlags & 1) != 0,
                                    (faFlags & 2) != 0,
                                    fOwner,
                                    fName,
                                    fDesc,
                                    recvProv,
                                    recvType,
                                    (faFlags & 4) != 0,
                                    (faFlags & 8) != 0,
                                    (faFlags & 16) != 0,
                                    locks,
                                    (faFlags & 32) != 0));
                        }

                        int ceCount = in.readInt();
                        List<CachedCallEdge> ceList = new ArrayList<>(ceCount);
                        for (int ce = 0; ce < ceCount; ce++) {
                            int line = in.readInt();
                            int opcode = in.readUnsignedShort();
                            String tOwner = readPoolStr(pool, in.readInt());
                            String tName = readPoolStr(pool, in.readInt());
                            String tDesc = readPoolStr(pool, in.readInt());
                            int ceFlags = in.readUnsignedByte();
                            String recvProv = readPoolNullable(pool, in.readInt());
                            String recvOrigKind = readPoolNullable(pool, in.readInt());
                            String recvOrigMethod = readPoolNullable(pool, in.readInt());
                            int argCount = in.readUnsignedShort();
                            List<String> argKinds = new ArrayList<>(argCount);
                            List<String> argMethods = new ArrayList<>(argCount);
                            List<Boolean> argGuarded = new ArrayList<>(argCount);
                            for (int a = 0; a < argCount; a++) {
                                argKinds.add(readPoolNullable(pool, in.readInt()));
                                argMethods.add(readPoolNullable(pool, in.readInt()));
                                argGuarded.add(in.readBoolean());
                            }
                            int lkCount = in.readUnsignedShort();
                            List<String> locks = new ArrayList<>(lkCount);
                            for (int l = 0; l < lkCount; l++) {
                                locks.add(readPoolStr(pool, in.readInt()));
                            }
                            ceList.add(new CachedCallEdge(
                                    line,
                                    opcode,
                                    tOwner,
                                    tName,
                                    tDesc,
                                    (ceFlags & 1) != 0,
                                    recvProv,
                                    recvOrigKind,
                                    recvOrigMethod,
                                    (ceFlags & 2) != 0,
                                    argKinds,
                                    argMethods,
                                    argGuarded,
                                    locks));
                        }

                        methods.add(new CachedMethodFacts(
                                mName, mDesc, mAcc, firstLine, budgetExceeded, budgetReason,
                                invokesAssert, acquiresLock, localRet, faList, ceList));
                    }
                    rawFacts.put(clsName, new ClassCachedRawFacts(
                            clsName, clsSha, accFlags, superCls, ifaces, fields, methods));
                }
            }

            return new ServerOwnershipSnapshot(
                    schemaVersion, compact, buildTs, gitRev, classes, findings, rawFacts);
        }
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static final class StringPoolWriter {
        private final Map<String, Integer> index = new LinkedHashMap<>();
        private final List<String> list = new ArrayList<>();

        int intern(String s) {
            String nonNull = s == null ? "" : s;
            Integer existing = this.index.get(nonNull);
            if (existing != null) {
                return existing;
            }
            int idx = this.list.size();
            this.list.add(nonNull);
            this.index.put(nonNull, idx);
            return idx;
        }

        int internNullable(String s) {
            return s == null ? -1 : intern(s);
        }

        List<String> strings() {
            return this.list;
        }
    }

    private static String readPoolStr(String[] pool, int idx) throws IOException {
        if (idx < 0 || idx >= pool.length) {
            throw new IOException("Corrupt string pool index: " + idx);
        }
        return pool[idx];
    }

    private static String readPoolNullable(String[] pool, int idx) throws IOException {
        if (idx == -1) {
            return null;
        }
        return readPoolStr(pool, idx);
    }

    private static <E extends Enum<E>> E enumAt(E[] values, int ordinal, String name) throws IOException {
        if (ordinal < 0 || ordinal >= values.length) {
            throw new IOException("Corrupt " + name + " enum ordinal: " + ordinal);
        }
        return values[ordinal];
    }

    private static int encodeDischargeMask(Set<SafetyDischargeKind> discharges) {
        int mask = 0;
        for (SafetyDischargeKind d : discharges) {
            mask |= (1 << d.ordinal());
        }
        return mask;
    }

    private static Set<SafetyDischargeKind> decodeDischargeMask(int mask) {
        EnumSet<SafetyDischargeKind> set = EnumSet.noneOf(SafetyDischargeKind.class);
        SafetyDischargeKind[] values = SafetyDischargeKind.values();
        for (int i = 0; i < values.length; i++) {
            if ((mask & (1 << i)) != 0) {
                set.add(values[i]);
            }
        }
        return set;
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static void writeAtomic(Path targetPath, byte[] content) throws IOException {
        Path parent = targetPath.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = Files.createTempFile(parent, ".glow-snapshot-", ".tmp");
        try {
            Files.write(tmp, content);
            try {
                Files.move(tmp, targetPath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, targetPath, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException | RuntimeException e) {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException suppressed) {
                e.addSuppressed(suppressed);
            }
            throw e;
        }
    }

    private static String jsonString(String value) {
        if (value == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(value.length() + 2);
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static String jsonStringList(List<String> values) {
        StringBuilder sb = new StringBuilder();
        sb.append('[');
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(jsonString(values.get(i)));
        }
        sb.append(']');
        return sb.toString();
    }
}
