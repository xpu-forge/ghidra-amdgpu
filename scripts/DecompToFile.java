import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.io.*;

public class DecompToFile extends GhidraScript {
    @Override
    public void run() throws Exception {
        String outPath = "/tmp/ghidra_decompile_output.txt";
        PrintWriter pw = new PrintWriter(new FileWriter(outPath));

        pw.println("Program: " + currentProgram.getName());
        pw.println("Language: " + currentProgram.getLanguageID());
        pw.println("");

        InstructionIterator iter = currentProgram.getListing().getInstructions(true);
        int total = 0, unknown = 0;
        while (iter.hasNext()) {
            Instruction instr = iter.next();
            total++;
            if (instr.toString().contains("UNKNOWN")) unknown++;
        }
        pw.println("Instructions: " + total + " total, " + unknown + " UNKNOWN");
        pw.println("");

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        FunctionIterator funcs = currentProgram.getListing().getFunctions(true);
        while (funcs.hasNext()) {
            Function func = funcs.next();
            pw.println("// === " + func.getName() + " at " + func.getEntryPoint() + " ===");
            DecompileResults results = decomp.decompileFunction(func, 30, monitor);
            if (results.decompileCompleted()) {
                DecompiledFunction df = results.getDecompiledFunction();
                if (df != null) {
                    pw.println(df.getC());
                } else {
                    pw.println("// (no C output)");
                }
            } else {
                pw.println("// DECOMPILE FAILED: " + results.getErrorMessage());
            }
            pw.println("");
        }

        decomp.dispose();
        pw.close();
        println("Decompiler output written to: " + outPath);
    }
}
