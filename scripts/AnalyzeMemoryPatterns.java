// Classify memory access patterns in AMD GPU disassembly.
// AMD GPU has FLAT, GLOBAL, LOCAL (LDS), SCRATCH, and BUFFER address spaces.
// @category AMDGPU

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;

public class AnalyzeMemoryPatterns extends GhidraScript {

    @Override
    public void run() throws Exception {
        Listing listing = currentProgram.getListing();
        BookmarkManager bookmarkMgr = currentProgram.getBookmarkManager();

        int globalCount = 0;
        int ldsCount = 0;
        int scratchCount = 0;
        int flatCount = 0;
        int bufferCount = 0;
        int smemCount = 0;

        InstructionIterator iter = listing.getInstructions(true);
        while (iter.hasNext()) {
            if (monitor.isCancelled()) break;

            Instruction instr = iter.next();
            String mnemonic = instr.getMnemonicString();
            if (mnemonic == null) continue;

            Address addr = instr.getAddress();

            if (mnemonic.startsWith("GLOBAL_LOAD") || mnemonic.startsWith("GLOBAL_STORE")) {
                globalCount++;
                listing.setComment(addr, CodeUnit.PRE_COMMENT, "GLOBAL MEMORY ACCESS");

            } else if (mnemonic.startsWith("DS_READ") || mnemonic.startsWith("DS_WRITE")) {
                ldsCount++;
                listing.setComment(addr, CodeUnit.PRE_COMMENT,
                    "LDS (LOCAL DATA SHARE): per-workgroup scratchpad (64KB)");

            } else if (mnemonic.startsWith("SCRATCH_LOAD") || mnemonic.startsWith("SCRATCH_STORE")) {
                scratchCount++;
                listing.setComment(addr, CodeUnit.PRE_COMMENT,
                    "SCRATCH MEMORY: per-lane private spill to VRAM");
                bookmarkMgr.setBookmark(addr, BookmarkType.NOTE,
                    "Memory Pattern", "Scratch memory spill");

            } else if (mnemonic.startsWith("FLAT_LOAD") || mnemonic.startsWith("FLAT_STORE")) {
                flatCount++;
                listing.setComment(addr, CodeUnit.PRE_COMMENT,
                    "FLAT MEMORY: address space resolved at runtime (global or LDS)");

            } else if (mnemonic.startsWith("BUFFER_LOAD") || mnemonic.startsWith("BUFFER_STORE")) {
                bufferCount++;
                listing.setComment(addr, CodeUnit.PRE_COMMENT,
                    "BUFFER MEMORY: structured buffer access via resource descriptor");

            } else if (mnemonic.startsWith("S_LOAD")) {
                smemCount++;
            }
        }

        println("Memory accesses: " + globalCount + " global, " + ldsCount + " LDS, " +
                scratchCount + " scratch, " + flatCount + " flat, " +
                bufferCount + " buffer, " + smemCount + " scalar loads");
    }
}
