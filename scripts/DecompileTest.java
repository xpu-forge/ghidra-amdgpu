import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;

public class DecompileTest extends GhidraScript {
    @Override
    public void run() throws Exception {
        println("=== Disassembly Summary ===");
        InstructionIterator iter = currentProgram.getListing().getInstructions(true);
        int total = 0, unknown = 0;
        while (iter.hasNext()) {
            Instruction instr = iter.next();
            total++;
            if (instr.toString().contains("UNKNOWN")) unknown++;
        }
        println("Total: " + total + " instructions, " + unknown + " UNKNOWN");

        println("\n=== Functions ===");
        FunctionIterator funcs = currentProgram.getListing().getFunctions(true);
        int funcCount = 0;
        while (funcs.hasNext()) {
            Function func = funcs.next();
            println("  " + func.getName() + " at " + func.getEntryPoint());
            funcCount++;
        }
        println("Total: " + funcCount + " functions");

        println("\n=== Decompiler Output ===");
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        funcs = currentProgram.getListing().getFunctions(true);
        while (funcs.hasNext()) {
            Function func = funcs.next();
            println("\n--- " + func.getName() + " ---");
            DecompileResults results = decomp.decompileFunction(func, 30, monitor);
            if (results.decompileCompleted()) {
                DecompiledFunction df = results.getDecompiledFunction();
                if (df != null) {
                    println(df.getC());
                } else {
                    println("  (no C output)");
                }
            } else {
                println("  FAILED: " + results.getErrorMessage());
            }
        }
        decomp.dispose();
    }
}
