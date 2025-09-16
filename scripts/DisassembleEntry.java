// Disassemble all executable blocks in GPU code objects.
// AMD GPU kernels have a 256-byte Kernel Descriptor (KD) at the start of .text,
// followed by the actual instruction stream. The code entry offset is at KD+16.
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
            if (!block.isExecute() || !block.isInitialized()) continue;

            Address blockStart = block.getStart();
            long blockSize = block.getSize();
            String name = block.getName();

            println("Processing block: " + name + " [" + blockStart + "] (" + blockSize + " bytes)");

            // AMD GPU code objects: .text starts with a 256-byte Kernel Descriptor
            // The kernel_code_entry_byte_offset is at KD offset 16 (8 bytes, LE)
            // The actual code entry = blockStart + kernel_code_entry_byte_offset
            if (blockSize >= 256) {
                try {
                    // Read kernel_code_entry_byte_offset from KD+16
                    Address kdOffsetAddr = blockStart.add(16);
                    long codeEntryOffset = 0;
                    if (memory.contains(kdOffsetAddr)) {
                        byte[] offsetBytes = new byte[8];
                        memory.getBytes(kdOffsetAddr, offsetBytes);
                        codeEntryOffset = (offsetBytes[0] & 0xFFL) |
                                         ((offsetBytes[1] & 0xFFL) << 8) |
                                         ((offsetBytes[2] & 0xFFL) << 16) |
                                         ((offsetBytes[3] & 0xFFL) << 24) |
                                         ((offsetBytes[4] & 0xFFL) << 32) |
                                         ((offsetBytes[5] & 0xFFL) << 40) |
                                         ((offsetBytes[6] & 0xFFL) << 48) |
                                         ((offsetBytes[7] & 0xFFL) << 56);
                    }

                    if (codeEntryOffset >= 64 && codeEntryOffset < blockSize) {
                        Address codeStart = blockStart.add(codeEntryOffset);
                        println("  Kernel Descriptor found: code entry at offset 0x" +
                                Long.toHexString(codeEntryOffset) + " -> " + codeStart);

                        disassemble(codeStart);

                        // Extract kernel name
                        String funcName = name.startsWith(".text.") ? name.substring(6) :
                                          name.equals(".text") ? "_kernel" : name;

                        if (getFunctionAt(codeStart) == null) {
                            try {
                                createFunction(codeStart, funcName);
                                println("  Created function: " + funcName + " at " + codeStart);
                            } catch (Exception e) {
                                println("  Function creation skipped: " + e.getMessage());
                            }
                        }
                        blockCount++;
                        continue;
                    }
                } catch (Exception e) {
                    println("  KD parsing failed: " + e.getMessage());
                }
            }

            // Fallback: just disassemble from block start
            disassemble(blockStart);
            String funcName = name.startsWith(".text.") ? name.substring(6) :
                              name.equals(".text") ? "_kernel" : name;
            if (getFunctionAt(blockStart) == null) {
                try {
                    createFunction(blockStart, funcName);
                } catch (Exception e) { /* skip */ }
            }
            blockCount++;
        }

        println("Disassembled " + blockCount + " executable block(s)");
    }
}
