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
import ghidra.util.task.TaskMonitor;

import java.util.*;

/**
 * Ghidra analyzer for AMD GPU kernel analysis.
 *
 * Runs automatically after disassembly to provide:
 * 1. Divergence region annotation (S_CBRANCH_* / S_BARRIER pairs)
 * 2. Cross-lane data exchange annotation (DS_PERMUTE, DS_BPERMUTE, DPP)
 * 3. Memory access pattern classification (FLAT, GLOBAL, LOCAL, SCRATCH)
 * 4. Matrix operation annotation (MFMA on CDNA)
 * 5. Barrier and synchronization annotation
 */
public class AmdgpuAnalyzer extends AbstractAnalyzer {

    private static final String NAME = "AMD GPU Analysis";
    private static final String DESCRIPTION =
        "Comprehensive AMD GPU kernel analysis: divergence regions, " +
        "cross-lane operations, memory patterns, matrix ops, and " +
        "synchronization annotations.";

    public AmdgpuAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
        setDefaultEnablement(true);
        setPriority(ghidra.app.services.AnalysisPriority.DATA_ANALYSIS.after());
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

        annotateInstructions(program, monitor, log);
        return true;
    }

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
                setComment(listing, addr, "CROSS-LANE PERMUTE: arbitrary lane-to-lane data exchange via LDS hardware");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Cross-lane permute");
            } else if (mnemonic.startsWith("DS_BPERMUTE")) {
                crossLane++;
                setComment(listing, addr, "CROSS-LANE BROADCAST PERMUTE: broadcast from arbitrary lane via LDS hardware");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Cross-lane broadcast");
            } else if (mnemonic.startsWith("V_READLANE")) {
                crossLane++;
                setComment(listing, addr, "READ LANE: extract scalar value from single VGPR lane");
            } else if (mnemonic.startsWith("V_WRITELANE")) {
                crossLane++;
                setComment(listing, addr, "WRITE LANE: insert scalar value into single VGPR lane");
            }

            // --- Memory patterns ---
            if (mnemonic.startsWith("GLOBAL_LOAD") || mnemonic.startsWith("GLOBAL_STORE") ||
                mnemonic.startsWith("BUFFER_LOAD") || mnemonic.startsWith("BUFFER_STORE")) {
                globalMem++;
            } else if (mnemonic.startsWith("DS_READ") || mnemonic.startsWith("DS_WRITE")) {
                localMem++;
                setComment(listing, addr, "LDS (LOCAL DATA SHARE): per-workgroup scratchpad");
            } else if (mnemonic.startsWith("SCRATCH_LOAD") || mnemonic.startsWith("SCRATCH_STORE")) {
                scratchMem++;
                setComment(listing, addr, "SCRATCH MEMORY: per-lane private spill");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE, "GPU", "Scratch memory spill");
            } else if (mnemonic.startsWith("FLAT_LOAD") || mnemonic.startsWith("FLAT_STORE")) {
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
