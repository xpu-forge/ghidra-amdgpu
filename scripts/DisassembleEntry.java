// Disassemble at the beginning of .text for GPU code objects
// @category AMDGPU

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;

public class DisassembleEntry extends GhidraScript {

    @Override
    public void run() throws Exception {
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (block.isExecute()) {
                Address start = block.getStart();
                println("Disassembling at: " + start);
                disassemble(start);
                createFunction(start, "_kernel_entry");
                break;
            }
        }
    }
}
