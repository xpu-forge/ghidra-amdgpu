import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.*;

/**
 * Linear-sweep dump of every executable byte, mirroring llvm-objdump's
 * algorithm: decode at the cursor, print, advance by the decoded length.
 *
 * A flow-following dump conflates two different failures -- a constructor
 * that renders the wrong operands, and a block the disassembler never
 * reached. The sweep isolates the first, which is what the grammar is
 * responsible for. Reachability is measured separately.
 *
 * Output: addr \t rawbytes \t text, tab separated, to DUMPLINEAR_OUT.
 */
public class DumpLinear extends GhidraScript {
    @Override
    public void run() throws Exception {
        String out = System.getenv("DUMPLINEAR_OUT");
        if (out == null) out = "/tmp/ghidra_linear.txt";
        PrintWriter pw = new PrintWriter(new BufferedWriter(new FileWriter(out)));
        Memory memory = currentProgram.getMemory();
        PseudoDisassembler pd = new PseudoDisassembler(currentProgram);
        int ok = 0, bad = 0;
        for (MemoryBlock block : memory.getBlocks()) {
            if (!block.isExecute() || !block.isInitialized()) continue;
            Address addr = block.getStart();
            Address end = block.getEnd();
            while (addr.compareTo(end) <= 0) {
                PseudoInstruction ins = null;
                try {
                    ins = pd.disassemble(addr);
                } catch (Throwable t) {
                    ins = null;
                }
                if (ins == null) {
                    pw.println(addr + "\t\t??? BADDECODE");
                    bad++;
                    try { addr = addr.add(4); } catch (Exception e) { break; }
                    continue;
                }
                int len = ins.getLength();
                if (len <= 0) len = 4;
                byte[] b = new byte[len];
                String hex = "";
                try {
                    memory.getBytes(addr, b);
                    StringBuilder sb = new StringBuilder();
                    for (byte x : b) sb.append(String.format("%02x", x));
                    hex = sb.toString();
                } catch (Exception e) { hex = ""; }
                String txt;
                try { txt = ins.toString(); } catch (Throwable t) { txt = "??? RENDER_ERR"; }
                pw.println(addr + "\t" + hex + "\t" + txt);
                ok++;
                try { addr = addr.add(len); } catch (Exception e) { break; }
            }
        }
        pw.close();
        println("DumpLinear wrote " + out + " ok=" + ok + " bad=" + bad);
    }
}
