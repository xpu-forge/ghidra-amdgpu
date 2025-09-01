// Annotate cross-lane data exchange operations in AMD GPU disassembly.
// AMD GPU uses DS_PERMUTE, DS_BPERMUTE, DPP, and V_READLANE/V_WRITELANE
// instead of NVIDIA's SHFL instruction.
// @category AMDGPU

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;

public class AnnotateShuffles extends GhidraScript {

    @Override
    public void run() throws Exception {
        Listing listing = currentProgram.getListing();
        BookmarkManager bookmarkMgr = currentProgram.getBookmarkManager();

        int permuteCount = 0;
        int readlaneCount = 0;
        int dppCount = 0;

        InstructionIterator iter = listing.getInstructions(true);
        while (iter.hasNext()) {
            if (monitor.isCancelled()) break;

            Instruction instr = iter.next();
            String mnemonic = instr.getMnemonicString();
            if (mnemonic == null) continue;

            if (mnemonic.startsWith("DS_PERMUTE")) {
                permuteCount++;
                listing.setComment(instr.getAddress(), CodeUnit.PRE_COMMENT,
                    "CROSS-LANE PERMUTE: arbitrary lane-to-lane data exchange via LDS hardware\n" +
                    "  Equivalent to NVIDIA's SHFL.IDX but uses LDS unit (no actual LDS memory access)");
                bookmarkMgr.setBookmark(instr.getAddress(), BookmarkType.NOTE,
                    "Cross-Lane", "DS_PERMUTE");

            } else if (mnemonic.startsWith("DS_BPERMUTE")) {
                permuteCount++;
                listing.setComment(instr.getAddress(), CodeUnit.PRE_COMMENT,
                    "CROSS-LANE BROADCAST PERMUTE: each lane reads from specified source lane\n" +
                    "  Equivalent to NVIDIA's SHFL.IDX with broadcast semantics");
                bookmarkMgr.setBookmark(instr.getAddress(), BookmarkType.NOTE,
                    "Cross-Lane", "DS_BPERMUTE");

            } else if (mnemonic.startsWith("V_READLANE")) {
                readlaneCount++;
                listing.setComment(instr.getAddress(), CodeUnit.PRE_COMMENT,
                    "READ LANE: extract scalar value from single VGPR lane\n" +
                    "  Result is uniform (same value across wavefront)");
                bookmarkMgr.setBookmark(instr.getAddress(), BookmarkType.NOTE,
                    "Cross-Lane", "V_READLANE");

            } else if (mnemonic.startsWith("V_WRITELANE")) {
                readlaneCount++;
                listing.setComment(instr.getAddress(), CodeUnit.PRE_COMMENT,
                    "WRITE LANE: insert scalar value into single VGPR lane");
                bookmarkMgr.setBookmark(instr.getAddress(), BookmarkType.NOTE,
                    "Cross-Lane", "V_WRITELANE");

            } else if (mnemonic.contains("DPP")) {
                dppCount++;
                listing.setComment(instr.getAddress(), CodeUnit.PRE_COMMENT,
                    "DPP (Data Parallel Primitives): inter-lane data movement within sub-groups\n" +
                    "  Supports row shifts, row rotates, row broadcasts, wave shifts, etc.");
                bookmarkMgr.setBookmark(instr.getAddress(), BookmarkType.NOTE,
                    "Cross-Lane", "DPP operation");
            }
        }

        int total = permuteCount + readlaneCount + dppCount;
        println("Found " + total + " cross-lane operations (" +
                permuteCount + " permute, " + readlaneCount + " readlane/writelane, " +
                dppCount + " DPP)");
    }
}
