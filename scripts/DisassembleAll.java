// Force disassembly of every address in executable blocks.
// Unlike DisassembleEntry which follows control flow, this script
// attempts disassembly at every 4-byte aligned address to catch
// code that isn't reachable via normal flow analysis.
// @category AMDGPU

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.address.*;

public class DisassembleAll extends GhidraScript {
    @Override
    public void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        int disCount = 0;

        for (MemoryBlock block : memory.getBlocks()) {
            if (!block.isExecute() || !block.isInitialized()) continue;

            Address start = block.getStart();
            Address end = block.getEnd();
            long size = block.getSize();

            println("Force-disassembling: " + block.getName() + " [" + start + " - " + end + "] (" + size + " bytes)");

            // Disassemble at every 4-byte boundary
            Address addr = start;
            while (addr.compareTo(end) <= 0) {
                Instruction existing = getInstructionAt(addr);
                if (existing == null) {
                    try {
                        disassemble(addr);
                        disCount++;
                    } catch (Exception e) { /* skip */ }
                }
                try { addr = addr.add(4); } catch (Exception e) { break; }
            }
        }

        // Count results
        InstructionIterator iter = currentProgram.getListing().getInstructions(true);
        int total = 0, unknown = 0;
        while (iter.hasNext()) {
            Instruction instr = iter.next();
            total++;
            if ("UNKNOWN".equals(instr.getMnemonicString())) unknown++;
        }
        println("Total: " + total + " instructions, " + unknown + " UNKNOWN");
    }
}
