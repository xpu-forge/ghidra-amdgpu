// Mark divergence regions (S_CBRANCH_* conditional branches) in AMD GPU disassembly.
// AMD GPU uses EXEC mask for predication rather than per-instruction guards.
// @category AMDGPU

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;

public class AnnotateDivergence extends GhidraScript {

    @Override
    public void run() throws Exception {
        Listing listing = currentProgram.getListing();
        BookmarkManager bookmarkMgr = currentProgram.getBookmarkManager();

        int barrierCount = 0;
        int divergentBranchCount = 0;
        int execMaskOps = 0;

        InstructionIterator iter = listing.getInstructions(true);
        while (iter.hasNext()) {
            if (monitor.isCancelled()) break;

            Instruction instr = iter.next();
            String mnemonic = instr.getMnemonicString();
            if (mnemonic == null) continue;

            if (mnemonic.equals("S_BARRIER")) {
                barrierCount++;
                listing.setComment(instr.getAddress(), CodeUnit.PRE_COMMENT,
                    "WORKGROUP BARRIER - all wavefronts in workgroup synchronize here");
                bookmarkMgr.setBookmark(instr.getAddress(), BookmarkType.NOTE,
                    "Divergence", "Workgroup barrier");

            } else if (mnemonic.startsWith("S_CBRANCH")) {
                divergentBranchCount++;
                String comment = "DIVERGENT BRANCH";
                if (mnemonic.contains("VCCZ") || mnemonic.contains("VCCNZ")) {
                    comment += " - vector condition (VCC-based)";
                } else if (mnemonic.contains("EXECZ") || mnemonic.contains("EXECNZ")) {
                    comment += " - execution mask check";
                } else if (mnemonic.contains("SCC0") || mnemonic.contains("SCC1")) {
                    comment += " - scalar condition (uniform across wavefront)";
                }
                listing.setComment(instr.getAddress(), CodeUnit.PRE_COMMENT, comment);
                bookmarkMgr.setBookmark(instr.getAddress(), BookmarkType.NOTE,
                    "Divergence", "Conditional branch");

            } else if (mnemonic.startsWith("S_AND_B") && instr.toString().contains("EXEC")) {
                execMaskOps++;
                listing.setComment(instr.getAddress(), CodeUnit.PRE_COMMENT,
                    "EXEC MASK UPDATE - modifying active lane mask for divergence");
            } else if (mnemonic.startsWith("S_OR_B") && instr.toString().contains("EXEC")) {
                execMaskOps++;
                listing.setComment(instr.getAddress(), CodeUnit.PRE_COMMENT,
                    "EXEC MASK RESTORE - reconverging lanes after divergent region");
            } else if (mnemonic.startsWith("S_MOV_B") && instr.toString().contains("EXEC")) {
                execMaskOps++;
            }
        }

        println("Found " + divergentBranchCount + " divergent branches, " +
                barrierCount + " barriers, " + execMaskOps + " EXEC mask operations");
    }
}
