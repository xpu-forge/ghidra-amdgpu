// Disassemble all executable blocks in GPU code objects
// @category AMDGPU

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.listing.*;

public class DisassembleEntry extends GhidraScript {

    @Override
    public void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        int blockCount = 0;

        for (MemoryBlock block : memory.getBlocks()) {
            if (block.isExecute() && block.isInitialized()) {
                Address start = block.getStart();
                Address end = block.getEnd();
                long size = block.getSize();
                String name = block.getName();

                println("Disassembling block: " + name + " [" + start + " - " + end + "] (" + size + " bytes)");

                // Disassemble the entire block
                disassemble(start);

                // Create function from block name if it looks like a kernel
                String funcName = name;
                if (name.startsWith(".text.")) {
                    funcName = name.substring(6);
                } else if (name.equals(".text")) {
                    funcName = "_kernel";
                }

                // Only create function if one doesn't already exist
                Function existing = getFunctionAt(start);
                if (existing == null) {
                    try {
                        createFunction(start, funcName);
                        println("  Created function: " + funcName);
                    } catch (Exception e) {
                        println("  Function creation skipped: " + e.getMessage());
                    }
                }
                blockCount++;
            }
        }

        if (blockCount == 0) {
            println("No executable blocks found. Attempting to disassemble from address 0.");
            Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0);
            if (memory.contains(addr)) {
                disassemble(addr);
                createFunction(addr, "_entry");
            }
        }

        println("Disassembled " + blockCount + " executable block(s)");
    }
}
