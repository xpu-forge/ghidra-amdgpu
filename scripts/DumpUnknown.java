import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import java.io.*;

public class DumpUnknown extends GhidraScript {
    @Override
    public void run() throws Exception {
        PrintWriter pw = new PrintWriter(new FileWriter("/tmp/ghidra_unknown.txt"));
        Memory memory = currentProgram.getMemory();
        InstructionIterator iter = currentProgram.getListing().getInstructions(true);
        int total = 0, unknown = 0;
        java.util.Map<String, Integer> opcodes = new java.util.TreeMap<>();

        while (iter.hasNext()) {
            Instruction instr = iter.next();
            total++;
            if (instr.getMnemonicString().equals("UNKNOWN")) {
                unknown++;
                try {
                    byte[] bytes = new byte[4];
                    memory.getBytes(instr.getAddress(), bytes);
                    int word = (bytes[0] & 0xFF) | ((bytes[1] & 0xFF) << 8) |
                               ((bytes[2] & 0xFF) << 16) | ((bytes[3] & 0xFF) << 24);
                    String key = String.format("0x%08X", word);
                    opcodes.merge(key, 1, Integer::sum);
                } catch (Exception e) {
                    // ignore read errors
                }
            }
        }

        pw.println("Total: " + total + " instructions, " + unknown + " UNKNOWN");
        pw.println();
        pw.println("UNKNOWN opcodes:");
        for (var entry : opcodes.entrySet()) {
            pw.println("  " + entry.getValue() + "x " + entry.getKey());
        }
        pw.close();
        println("Unknown analysis written to /tmp/ghidra_unknown.txt");
    }
}
