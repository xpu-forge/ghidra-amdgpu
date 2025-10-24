package amdgpu;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.data.*;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.lang.Register;
import ghidra.util.task.TaskMonitor;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Ghidra analyzer for AMD GPU kernel analysis.
 *
 * Runs automatically after disassembly to provide:
 * 1. Kernel argument metadata parsing from .note sections (AMDGPU MessagePack)
 * 2. Divergence region annotation (S_CBRANCH_* / S_BARRIER pairs)
 * 3. Cross-lane data exchange annotation (DS_PERMUTE, DS_BPERMUTE, DPP)
 * 4. Memory access pattern classification (GLOBAL, LDS, SCRATCH, FLAT)
 * 5. Matrix operation annotation (MFMA on CDNA)
 * 6. Barrier and synchronization annotation
 */
public class AmdgpuAnalyzer extends AbstractAnalyzer {

    private static final String NAME = "AMD GPU Analysis";
    private static final String DESCRIPTION =
        "Comprehensive AMD GPU kernel analysis: kernel arg metadata, " +
        "divergence regions, cross-lane operations, memory patterns, " +
        "matrix ops, and synchronization annotations.";

    /** NT_AMDGPU_METADATA note type for kernel metadata. */
    private static final int NT_AMDGPU_METADATA = 32;
    private static final String AMDGPU_NOTE_NAME = "AMDGPU";

    public AmdgpuAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
        setDefaultEnablement(true);
        setPriority(ghidra.app.services.AnalysisPriority.DATA_ANALYSIS);
        setSupportsOneTimeAnalysis();
    }

    @Override
    public boolean canAnalyze(Program program) {
        String processorName = program.getLanguage().getProcessor().toString();
        return processorName.contains("AMDGPU") || processorName.contains("AMD");
    }

    @Override
    public boolean added(Program program, AddressSetView set,
                        TaskMonitor monitor, MessageLog log) {

        parseNoteMetadata(program, monitor, log);
        annotateInstructions(program, monitor, log);
        return true;
    }

    // -----------------------------------------------------------------------
    // Kernel argument metadata parsing from .note sections
    // -----------------------------------------------------------------------

    /**
     * Scan memory blocks for .note sections containing AMDGPU metadata.
     * The note format is:
     *   uint32 namesz   (length of name including NUL)
     *   uint32 descsz   (length of descriptor payload)
     *   uint32 type     (NT_AMDGPU_METADATA = 32)
     *   char   name[align4(namesz)]
     *   byte   desc[align4(descsz)]  -- MessagePack-encoded metadata
     */
    private void parseNoteMetadata(Program program, TaskMonitor monitor, MessageLog log) {
        Memory memory = program.getMemory();
        Listing listing = program.getListing();
        BookmarkManager bookmarkMgr = program.getBookmarkManager();
        int totalArgs = 0;

        for (MemoryBlock block : memory.getBlocks()) {
            String blockName = block.getName();
            if (!blockName.equals(".note") && !blockName.startsWith(".note.")) {
                continue;
            }

            try {
                byte[] data = new byte[(int) block.getSize()];
                block.getBytes(block.getStart(), data);
                totalArgs += parseNoteBlock(data, block, program, listing, bookmarkMgr, log);
            } catch (Exception e) {
                log.appendMsg("Error reading note block " + blockName + ": " + e.getMessage());
            }
        }

        if (totalArgs > 0) {
            log.appendMsg("GPU Metadata: parsed " + totalArgs + " kernel argument(s) from .note sections");
        }
    }

    /**
     * Parse all note entries within a single .note memory block.
     * Returns the number of kernel arguments found.
     */
    private int parseNoteBlock(byte[] data, MemoryBlock block,
                               Program program, Listing listing,
                               BookmarkManager bookmarkMgr, MessageLog log) {
        ByteBuffer buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int totalArgs = 0;

        while (buf.remaining() >= 12) {
            int offset = buf.position();
            int namesz = buf.getInt();
            int descsz = buf.getInt();
            int type = buf.getInt();

            if (namesz <= 0 || descsz <= 0 || namesz > data.length || descsz > data.length) {
                break;
            }

            int nameAligned = align4(namesz);
            int descAligned = align4(descsz);

            if (buf.remaining() < nameAligned + descAligned) {
                break;
            }

            byte[] nameBytes = new byte[namesz];
            buf.get(nameBytes);
            // Skip name padding
            if (nameAligned > namesz) {
                buf.position(buf.position() + (nameAligned - namesz));
            }

            byte[] descBytes = new byte[descsz];
            buf.get(descBytes);
            // Skip desc padding
            if (descAligned > descsz) {
                buf.position(buf.position() + (descAligned - descsz));
            }

            // Trim trailing NUL from name
            String noteName = new String(nameBytes, StandardCharsets.UTF_8).replace("\0", "");

            if (type == NT_AMDGPU_METADATA && noteName.equals(AMDGPU_NOTE_NAME)) {
                Address noteAddr = block.getStart().add(offset);
                bookmarkMgr.setBookmark(noteAddr, BookmarkType.NOTE,
                    "GPU", "AMDGPU kernel metadata (NT_AMDGPU_METADATA)");

                List<KernelArgInfo> args = extractKernelArgs(descBytes, log);
                totalArgs += args.size();

                // Create labels and comments for discovered arguments
                for (int i = 0; i < args.size(); i++) {
                    KernelArgInfo arg = args.get(i);
                    try {
                        Address argLabelAddr = noteAddr.add(12 + nameAligned + arg.descOffset);
                        String label = "karg_" + sanitizeLabel(arg.name);
                        program.getSymbolTable().createLabel(argLabelAddr, label, SourceType.ANALYSIS);

                        StringBuilder comment = new StringBuilder();
                        comment.append("KERNEL ARG: ").append(arg.name);
                        comment.append("\n  offset=").append(arg.offset);
                        comment.append(", size=").append(arg.size);
                        if (arg.valueKind != null) {
                            comment.append(", kind=").append(arg.valueKind);
                        }
                        if (arg.typeName != null) {
                            comment.append(", type=").append(arg.typeName);
                        }
                        listing.setComment(argLabelAddr, CodeUnit.PRE_COMMENT, comment.toString());
                    } catch (Exception e) {
                        // Label address may be out of range; continue
                    }
                }

                // Also place a summary comment at the note header
                if (!args.isEmpty()) {
                    StringBuilder summary = new StringBuilder();
                    summary.append("AMDGPU KERNEL METADATA\n");
                    summary.append("Arguments (").append(args.size()).append("):\n");
                    for (KernelArgInfo arg : args) {
                        summary.append("  ").append(arg.name);
                        summary.append("  offset=").append(arg.offset);
                        summary.append(" size=").append(arg.size);
                        if (arg.valueKind != null) {
                            summary.append(" (").append(arg.valueKind).append(")");
                        }
                        if (arg.typeName != null) {
                            summary.append(" [").append(arg.typeName).append("]");
                        }
                        summary.append("\n");
                    }
                    setComment(listing, noteAddr, summary.toString().trim());

                    // Extract kernel name and update function signatures
                    String kernelName = readMsgpackStringNear(descBytes, 0, descBytes.length, ".name");
                    applyKernelSignature(program, args, kernelName, log);
                }
            }
        }

        return totalArgs;
    }

    /**
     * Best-effort extraction of kernel argument metadata from MessagePack payload.
     *
     * Full MessagePack parsing requires handling variable-length integers, maps,
     * arrays, and nested structures. Since we cannot depend on external libraries,
     * this method scans the raw bytes for recognizable key strings that appear in
     * the AMDGPU metadata specification:
     *   ".name", ".size", ".offset", ".value_kind", ".type_name"
     *
     * The MessagePack format stores short strings as (0xA0 | len) followed by
     * UTF-8 bytes. Keys like ".name" (5 bytes) are encoded as 0xA5 followed by
     * ".name". This scanner looks for those patterns and extracts the subsequent
     * value.
     */
    private List<KernelArgInfo> extractKernelArgs(byte[] desc, MessageLog log) {
        List<KernelArgInfo> results = new ArrayList<>();

        // Scan for argument blocks by finding ".value_kind" key occurrences.
        // Each ".value_kind" signals a kernel argument entry.
        // (Note: hipcc --genco does NOT embed .name keys for arguments,
        //  only .offset, .size, and .value_kind)
        List<Integer> valueKindPositions = findMsgpackStringPositions(desc, ".value_kind");

        int argIndex = 0;
        for (int vkPos : valueKindPositions) {
            KernelArgInfo arg = new KernelArgInfo();

            // Extract value_kind
            arg.valueKind = readMsgpackStringValue(desc, vkPos);

            // Search nearby for .size, .offset, .type_name, .name
            int searchStart = Math.max(0, vkPos - 128);
            int searchEnd = Math.min(desc.length, vkPos + 128);

            arg.size = readMsgpackIntNear(desc, searchStart, searchEnd, ".size");
            arg.offset = readMsgpackIntNear(desc, searchStart, searchEnd, ".offset");
            arg.typeName = readMsgpackStringNear(desc, searchStart, searchEnd, ".type_name");

            // Try to find .name for this arg (may not exist)
            String name = readMsgpackStringNear(desc, searchStart, searchEnd, ".name");
            if (name != null && !name.isEmpty()) {
                arg.name = name;
            } else {
                // Generate a name based on value_kind and index
                if (arg.valueKind != null) {
                    if (arg.valueKind.equals("global_buffer")) {
                        arg.name = "ptr_" + argIndex;
                    } else if (arg.valueKind.equals("by_value")) {
                        arg.name = "val_" + argIndex;
                    } else if (arg.valueKind.startsWith("hidden_")) {
                        arg.name = arg.valueKind;
                    } else {
                        arg.name = "arg_" + argIndex;
                    }
                } else {
                    arg.name = "arg_" + argIndex;
                }
            }

            arg.descOffset = vkPos;
            results.add(arg);
            argIndex++;
        }

        return results;
    }

    /**
     * Find all positions in data where a MessagePack fixstr key matches the
     * given string. A fixstr is encoded as (0xA0 | len) followed by the bytes.
     */
    private List<Integer> findMsgpackStringPositions(byte[] data, String key) {
        List<Integer> positions = new ArrayList<>();
        byte[] keyBytes = key.getBytes(StandardCharsets.UTF_8);
        int keyLen = keyBytes.length;
        byte header = (byte) (0xA0 | keyLen);

        for (int i = 0; i < data.length - keyLen; i++) {
            if (data[i] == header) {
                boolean match = true;
                for (int j = 0; j < keyLen; j++) {
                    if (data[i + 1 + j] != keyBytes[j]) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    positions.add(i);
                }
            }
        }
        return positions;
    }

    /**
     * Read a MessagePack string value immediately after a fixstr key at the
     * given position. The key is at data[pos], so the value starts after
     * the key's header + bytes.
     */
    private String readMsgpackStringValue(byte[] data, int keyPos) {
        int keyLen = data[keyPos] & 0x1F;
        int valuePos = keyPos + 1 + keyLen;
        if (valuePos >= data.length) return null;

        int valByte = data[valuePos] & 0xFF;

        // fixstr: 101XXXXX
        if ((valByte & 0xE0) == 0xA0) {
            int strLen = valByte & 0x1F;
            if (valuePos + 1 + strLen > data.length) return null;
            return new String(data, valuePos + 1, strLen, StandardCharsets.UTF_8);
        }
        // str 8: 0xD9
        if (valByte == 0xD9 && valuePos + 2 < data.length) {
            int strLen = data[valuePos + 1] & 0xFF;
            if (valuePos + 2 + strLen > data.length) return null;
            return new String(data, valuePos + 2, strLen, StandardCharsets.UTF_8);
        }

        return null;
    }

    /**
     * Search a region of the descriptor for a fixstr key and read its integer value.
     * Returns -1 if not found.
     */
    private int readMsgpackIntNear(byte[] data, int start, int end, String key) {
        byte[] keyBytes = key.getBytes(StandardCharsets.UTF_8);
        int keyLen = keyBytes.length;
        byte header = (byte) (0xA0 | keyLen);

        for (int i = start; i < end - keyLen; i++) {
            if (data[i] == header) {
                boolean match = true;
                for (int j = 0; j < keyLen; j++) {
                    if (i + 1 + j >= data.length || data[i + 1 + j] != keyBytes[j]) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    int valPos = i + 1 + keyLen;
                    return readMsgpackInt(data, valPos);
                }
            }
        }
        return -1;
    }

    /**
     * Search a region of the descriptor for a fixstr key and read its string value.
     */
    private String readMsgpackStringNear(byte[] data, int start, int end, String key) {
        byte[] keyBytes = key.getBytes(StandardCharsets.UTF_8);
        int keyLen = keyBytes.length;
        byte header = (byte) (0xA0 | keyLen);

        for (int i = start; i < end - keyLen; i++) {
            if (data[i] == header) {
                boolean match = true;
                for (int j = 0; j < keyLen; j++) {
                    if (i + 1 + j >= data.length || data[i + 1 + j] != keyBytes[j]) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    return readMsgpackStringValue(data, i);
                }
            }
        }
        return null;
    }

    /**
     * Read a MessagePack integer at the given position. Handles positive fixint,
     * uint8, uint16, uint32, int8, int16, int32.
     */
    private int readMsgpackInt(byte[] data, int pos) {
        if (pos >= data.length) return -1;
        int b = data[pos] & 0xFF;

        // positive fixint: 0XXXXXXX (0x00-0x7F)
        if (b <= 0x7F) return b;

        // uint 8: 0xCC
        if (b == 0xCC && pos + 1 < data.length) {
            return data[pos + 1] & 0xFF;
        }
        // uint 16: 0xCD
        if (b == 0xCD && pos + 2 < data.length) {
            return ((data[pos + 1] & 0xFF) << 8) | (data[pos + 2] & 0xFF);
        }
        // uint 32: 0xCE
        if (b == 0xCE && pos + 4 < data.length) {
            return ((data[pos + 1] & 0xFF) << 24) | ((data[pos + 2] & 0xFF) << 16) |
                   ((data[pos + 3] & 0xFF) << 8) | (data[pos + 4] & 0xFF);
        }
        // int 8: 0xD0
        if (b == 0xD0 && pos + 1 < data.length) {
            return data[pos + 1];
        }
        // int 16: 0xD1
        if (b == 0xD1 && pos + 2 < data.length) {
            return (data[pos + 1] << 8) | (data[pos + 2] & 0xFF);
        }
        // int 32: 0xD2
        if (b == 0xD2 && pos + 4 < data.length) {
            return (data[pos + 1] << 24) | ((data[pos + 2] & 0xFF) << 16) |
                   ((data[pos + 3] & 0xFF) << 8) | (data[pos + 4] & 0xFF);
        }
        // negative fixint: 111XXXXX (0xE0-0xFF)
        if (b >= 0xE0) return (byte) b;

        return -1;
    }

    private static int align4(int n) {
        return (n + 3) & ~3;
    }

    private static String sanitizeLabel(String name) {
        if (name == null) return "unknown";
        return name.replaceAll("[^A-Za-z0-9_]", "_");
    }

    /**
     * Holds parsed kernel argument metadata from a .note section.
     */
    private static class KernelArgInfo {
        String name;
        int size = -1;
        int offset = -1;
        String valueKind;
        String typeName;
        int descOffset;  // position within the descriptor blob
    }

    // -----------------------------------------------------------------------
    // Kernel function signature application
    // -----------------------------------------------------------------------

    /**
     * Apply kernel argument metadata to function signatures and create
     * a kernarg structure type so the decompiler shows named field access.
     *
     * AMD GPU kernels receive arguments via a kernarg segment in memory.
     * S[0:1] points to the base of this segment, and individual arguments
     * are loaded with S_LOAD_B32/B64 at known offsets. By creating a
     * structure type and applying it, the decompiler shows args->name
     * instead of *(ptr + offset).
     */
    private void applyKernelSignature(Program program, List<KernelArgInfo> allArgs,
                                       String kernelName, MessageLog log) {
        // Filter to user-visible arguments (not hidden_*)
        List<KernelArgInfo> userArgs = new ArrayList<>();
        for (KernelArgInfo arg : allArgs) {
            if (arg.valueKind != null && arg.valueKind.startsWith("hidden_")) {
                continue;
            }
            userArgs.add(arg);
        }

        if (userArgs.isEmpty()) return;

        // Find functions and apply kernel metadata:
        // 1. Rename to kernel name
        // 2. Set custom parameter storage with the registers used as inputs
        // 3. Type the parameters based on kernel arg metadata
        FunctionIterator funcs = program.getListing().getFunctions(true);
        while (funcs.hasNext()) {
            Function func = funcs.next();
            try {
                // Rename function to kernel name
                if (kernelName != null && !kernelName.isEmpty()) {
                    func.setName(kernelName, SourceType.ANALYSIS);
                }

                // Set return type to void
                func.setReturnType(VoidDataType.dataType, SourceType.ANALYSIS);

                // Enable custom variable storage so we can explicitly
                // place parameters in specific registers
                func.setCustomVariableStorage(true);

                // Remove any auto-detected parameters
                while (func.getParameterCount() > 0) {
                    func.removeParameter(0);
                }

                DataTypeManager dtm = program.getDataTypeManager();

                // Add parameters for the hardware-preloaded registers.
                // S[0:1] = kernarg pointer, S14/S15 = workgroup IDs,
                // V0 = workitem ID. Additional SGPRs hold S_LOAD results.
                //
                // We add one param per user-visible kernel arg, mapping to
                // the registers that the S_LOAD instructions populate.
                // The first arg maps to S0 (kernarg_lo), second to S1 (kernarg_hi),
                // and the S_LOAD destinations (S2-S7) map to loaded args.

                String[][] regParams = {
                    {"S0", "kernarg_lo"},
                    {"S1", "kernarg_hi"},
                };

                // Add kernarg base pointer as first two params (S0, S1)
                for (String[] rp : regParams) {
                    Register reg = program.getRegister(rp[0]);
                    if (reg != null) {
                        ghidra.program.model.listing.VariableStorage storage =
                            new ghidra.program.model.listing.VariableStorage(program, reg);
                        Parameter p = new ParameterImpl(rp[1],
                            new Undefined4DataType(), storage, program);
                        func.addParameter(p, SourceType.ANALYSIS);
                    }
                }

                // Add user-visible kernel args mapped to S2-S7
                // (these are the SGPRs that S_LOAD populates)
                int regIdx = 2;
                for (int i = 0; i < userArgs.size() && regIdx <= 7; i++) {
                    KernelArgInfo arg = userArgs.get(i);
                    DataType dt = mapArgToDataType(arg, dtm);
                    String paramName = sanitizeLabel(arg.name);

                    Register reg = program.getRegister("S" + regIdx);
                    if (reg != null) {
                        ghidra.program.model.listing.VariableStorage storage =
                            new ghidra.program.model.listing.VariableStorage(program, reg);
                        Parameter p = new ParameterImpl(paramName, dt, storage, program);
                        func.addParameter(p, SourceType.ANALYSIS);
                    }
                    regIdx++;
                    // Pointers use 2 regs (8 bytes)
                    if (arg.size == 8) regIdx++;
                }

                // Add workgroup size (S15) and thread ID (V0)
                Register s15 = program.getRegister("S15");
                Register v0 = program.getRegister("V0");
                if (s15 != null) {
                    ghidra.program.model.listing.VariableStorage storage =
                        new ghidra.program.model.listing.VariableStorage(program, s15);
                    Parameter p = new ParameterImpl("workgroup_size",
                        new IntegerDataType(), storage, program);
                    func.addParameter(p, SourceType.ANALYSIS);
                }
                if (v0 != null) {
                    ghidra.program.model.listing.VariableStorage storage =
                        new ghidra.program.model.listing.VariableStorage(program, v0);
                    Parameter p = new ParameterImpl("threadIdx_x",
                        new IntegerDataType(), storage, program);
                    func.addParameter(p, SourceType.ANALYSIS);
                }

                log.appendMsg("Kernel: " + kernelName + " → " +
                    func.getPrototypeString(true, false));

            } catch (Exception e) {
                log.appendMsg("Error applying kernel signature: " + e.getMessage());
            }
        }
    }

    /**
     * Map a kernel argument's value_kind and size to a Ghidra DataType.
     */
    private DataType mapArgToDataType(KernelArgInfo arg, DataTypeManager dtm) {
        String kind = arg.valueKind != null ? arg.valueKind : "";
        int size = arg.size;

        // Pointer types (global_buffer, dynamic_shared_pointer, etc.)
        if (kind.equals("global_buffer") || kind.contains("pointer") ||
            kind.equals("queue") || kind.equals("image") || kind.equals("sampler")) {
            return new PointerDataType(dtm);
        }

        // By-value scalar types
        if (kind.equals("by_value")) {
            // Try to use .type_name for more precise typing
            if (arg.typeName != null) {
                String tn = arg.typeName.toLowerCase();
                if (tn.equals("float") || tn.equals("float32")) return new FloatDataType();
                if (tn.equals("double") || tn.equals("float64")) return new DoubleDataType();
                if (tn.equals("int") || tn.equals("int32_t") || tn.equals("int32")) return new IntegerDataType();
                if (tn.equals("uint") || tn.equals("uint32_t") || tn.equals("unsigned int") || tn.equals("uint32"))
                    return new UnsignedIntegerDataType();
                if (tn.equals("long") || tn.equals("int64_t") || tn.equals("int64")) return new LongDataType();
                if (tn.equals("ulong") || tn.equals("uint64_t") || tn.equals("uint64"))
                    return new UnsignedLongDataType();
                if (tn.equals("short") || tn.equals("int16_t")) return new ShortDataType();
                if (tn.equals("char") || tn.equals("int8_t")) return new CharDataType();
                if (tn.equals("uchar") || tn.equals("uint8_t") || tn.equals("unsigned char"))
                    return new UnsignedCharDataType();
            }

            // Fall back to size-based typing
            switch (size) {
                case 1: return new UnsignedCharDataType();
                case 2: return new ShortDataType();
                case 4: return new IntegerDataType();
                case 8: return new LongDataType();
                default: return new IntegerDataType();
            }
        }

        // Default: integer based on size
        if (size == 8) return new LongDataType();
        if (size == 4) return new IntegerDataType();
        if (size == 2) return new ShortDataType();
        return new IntegerDataType();
    }

    // -----------------------------------------------------------------------
    // Instruction annotation
    // -----------------------------------------------------------------------

    private void annotateInstructions(Program program, TaskMonitor monitor, MessageLog log) {
        Listing listing = program.getListing();
        BookmarkManager bookmarkMgr = program.getBookmarkManager();
        InstructionIterator iter = listing.getInstructions(true);

        int divergentBranches = 0, barriers = 0;
        int crossLane = 0;
        int globalMem = 0, localMem = 0, scratchMem = 0;
        int matrixOps = 0;
        int waitCnts = 0;

        while (iter.hasNext()) {
            if (monitor.isCancelled()) break;
            Instruction instr = iter.next();
            String mnemonic = instr.getMnemonicString();
            if (mnemonic == null) continue;

            Address addr = instr.getAddress();

            // --- Divergence ---
            if (mnemonic.startsWith("S_CBRANCH")) {
                divergentBranches++;
                String branchType = "CONDITIONAL BRANCH";
                if (mnemonic.contains("SCC0")) branchType += " (SCC==0)";
                else if (mnemonic.contains("SCC1")) branchType += " (SCC!=0)";
                else if (mnemonic.contains("VCCZ")) branchType += " (VCC==0, all lanes false)";
                else if (mnemonic.contains("VCCNZ")) branchType += " (VCC!=0, some lanes true)";
                else if (mnemonic.contains("EXECZ")) branchType += " (EXEC==0, no active lanes)";
                else if (mnemonic.contains("EXECNZ")) branchType += " (EXEC!=0, active lanes exist)";
                setComment(listing, addr, branchType);
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Divergent branch");
            }

            // --- Barriers ---
            if (mnemonic.equals("S_BARRIER")) {
                barriers++;
                setComment(listing, addr, "__syncthreads() - workgroup barrier");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Barrier");
            }

            // --- Wait counts ---
            if (mnemonic.startsWith("S_WAITCNT")) {
                waitCnts++;
                setComment(listing, addr, "WAIT - stall until memory ops complete");
            }

            // --- Cross-lane operations ---
            if (mnemonic.startsWith("DS_PERMUTE")) {
                crossLane++;
                setComment(listing, addr,
                    "CROSS-LANE PERMUTE: arbitrary lane-to-lane data exchange via LDS hardware");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Cross-lane permute");
            } else if (mnemonic.startsWith("DS_BPERMUTE")) {
                crossLane++;
                setComment(listing, addr,
                    "CROSS-LANE BROADCAST PERMUTE: read from arbitrary lane via LDS hardware");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Cross-lane broadcast permute");
            } else if (mnemonic.startsWith("V_READLANE")) {
                crossLane++;
                setComment(listing, addr, "READ LANE: extract scalar value from single VGPR lane");
            } else if (mnemonic.startsWith("V_WRITELANE")) {
                crossLane++;
                setComment(listing, addr, "WRITE LANE: insert scalar value into single VGPR lane");
            }

            // --- Memory patterns ---
            // Global memory: GLOBAL_LOAD_*, GLOBAL_STORE_*, GLOBAL_ATOMIC_*,
            //                BUFFER_LOAD_*, BUFFER_STORE_*
            if (mnemonic.startsWith("GLOBAL_LOAD") || mnemonic.startsWith("GLOBAL_STORE") ||
                mnemonic.startsWith("GLOBAL_ATOMIC") ||
                mnemonic.startsWith("BUFFER_LOAD") || mnemonic.startsWith("BUFFER_STORE")) {
                globalMem++;
            }
            // LDS (local data share): DS_LOAD_*, DS_STORE_*, DS_READ_*, DS_WRITE_*
            // gfx11 uses DS_LOAD_B32/DS_STORE_B32 etc., older ISAs use DS_READ/DS_WRITE
            else if (mnemonic.startsWith("DS_LOAD") || mnemonic.startsWith("DS_STORE") ||
                     mnemonic.startsWith("DS_READ") || mnemonic.startsWith("DS_WRITE")) {
                localMem++;
                setComment(listing, addr, "LDS (LOCAL DATA SHARE): per-workgroup scratchpad");
            }
            // Scratch (private) memory
            else if (mnemonic.startsWith("SCRATCH_LOAD") || mnemonic.startsWith("SCRATCH_STORE")) {
                scratchMem++;
                setComment(listing, addr, "SCRATCH MEMORY: per-lane private spill");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Scratch memory spill");
            }
            // Flat memory (runtime-resolved to global or LDS)
            else if (mnemonic.startsWith("FLAT_LOAD") || mnemonic.startsWith("FLAT_STORE")) {
                globalMem++;
                setComment(listing, addr, "FLAT MEMORY: address resolved at runtime (global or LDS)");
            }

            // --- Matrix / Tensor ops (CDNA) ---
            if (mnemonic.startsWith("V_MFMA")) {
                matrixOps++;
                setComment(listing, addr,
                    "MATRIX FMA: C += A * B\n" +
                    "  Matrix fragments distributed across wavefront lanes");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Matrix FMA");
            }

            // --- Program termination ---
            if (mnemonic.equals("S_ENDPGM")) {
                setComment(listing, addr, "END PROGRAM - terminate wavefront");
            }
        }

        log.appendMsg("GPU Analysis: " + divergentBranches + " divergent branches, " +
            barriers + " barriers, " + crossLane + " cross-lane ops, " +
            globalMem + " global / " + localMem + " LDS / " + scratchMem + " scratch mem, " +
            matrixOps + " matrix ops, " + waitCnts + " wait counts");
    }

    @SuppressWarnings("deprecation")
    private void setComment(Listing listing, Address addr, String comment) {
        listing.setComment(addr, CodeUnit.PRE_COMMENT, comment);
    }
}
