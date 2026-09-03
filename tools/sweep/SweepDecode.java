import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.*;

/**
 * Decode one candidate word per fixed-size slot.
 *
 * The sweep lays each candidate out at a stride boundary and pads the rest of
 * the slot, so only the decode at offset 0 of a slot is a candidate.  Decoding
 * exactly there -- rather than sweeping linearly -- keeps a candidate that the
 * grammar gives a different length from shifting every later candidate, which
 * would turn one disagreement into thousands.
 *
 * Output: slotIndex \t rawbytes \t text, tab separated, to SWEEP_OUT.
 * A word the grammar cannot decode is written with an empty byte column and
 * the text BADDECODE -- that is the answer the oracle-rejects half of the
 * sweep is looking for, so it is a result and not an error.
 */
public class SweepDecode extends GhidraScript {
    @Override
    public void run() throws Exception {
        String out = System.getenv("SWEEP_OUT");
        if (out == null) out = "/tmp/sweep.txt";
        int stride = Integer.parseInt(System.getenv().getOrDefault("SWEEP_STRIDE", "16"));
        PrintWriter pw = new PrintWriter(new BufferedWriter(new FileWriter(out), 1 << 20));
        Memory memory = currentProgram.getMemory();
        PseudoDisassembler pd = new PseudoDisassembler(currentProgram);
        long slot = 0;
        int ok = 0, bad = 0;
        for (MemoryBlock block : memory.getBlocks()) {
            if (!block.isInitialized()) continue;
            Address addr = block.getStart();
            long size = block.getSize();
            for (long off = 0; off + stride <= size; off += stride, slot++) {
                Address a = addr.add(off);
                PseudoInstruction ins = null;
                try {
                    ins = pd.disassemble(a);
                } catch (Throwable t) {
                    ins = null;
                }
                if (ins == null) {
                    pw.println(slot + "\t\tBADDECODE");
                    bad++;
                    continue;
                }
                int len = ins.getLength();
                if (len <= 0) len = 4;
                byte[] b = new byte[len];
                String hex = "";
                try {
                    memory.getBytes(a, b);
                    StringBuilder sb = new StringBuilder();
                    for (byte x : b) sb.append(String.format("%02x", x));
                    hex = sb.toString();
                } catch (Exception e) { hex = ""; }
                String txt;
                try { txt = ins.toString(); } catch (Throwable t) { txt = "??? RENDER_ERR"; }
                pw.println(slot + "\t" + hex + "\t" + txt);
                ok++;
            }
        }
        pw.close();
        println("SweepDecode wrote " + out + " ok=" + ok + " bad=" + bad);
    }
}
