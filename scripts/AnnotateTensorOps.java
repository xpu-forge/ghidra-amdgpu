// Annotate matrix operations (V_MFMA_* on CDNA, V_DOT* on RDNA) in AMD GPU disassembly.
// @category AMDGPU

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;

import java.util.*;

public class AnnotateTensorOps extends GhidraScript {

    @Override
    public void run() throws Exception {
        Listing listing = currentProgram.getListing();
        BookmarkManager bookmarkMgr = currentProgram.getBookmarkManager();

        int mfmaCount = 0;
        int dotCount = 0;

        InstructionIterator iter = listing.getInstructions(true);
        List<Address> mfmaSequence = new ArrayList<>();
        Address sequenceStart = null;
        int gapCount = 0;
        final int MAX_GAP = 8;

        while (iter.hasNext()) {
            if (monitor.isCancelled()) break;

            Instruction instr = iter.next();
            String mnemonic = instr.getMnemonicString();
            if (mnemonic == null) {
                gapCount++;
                if (gapCount > MAX_GAP && !mfmaSequence.isEmpty()) {
                    annotateSequence(listing, bookmarkMgr, mfmaSequence, sequenceStart);
                    mfmaSequence.clear();
                    sequenceStart = null;
                    gapCount = 0;
                }
                continue;
            }

            if (mnemonic.startsWith("V_MFMA")) {
                mfmaCount++;
                String comment = getMfmaComment(mnemonic);
                listing.setComment(instr.getAddress(), CodeUnit.PRE_COMMENT, comment);
                bookmarkMgr.setBookmark(instr.getAddress(), BookmarkType.NOTE,
                    "Matrix Core", "MFMA: matrix fused multiply-add");

                if (mfmaSequence.isEmpty()) {
                    sequenceStart = instr.getAddress();
                }
                mfmaSequence.add(instr.getAddress());
                gapCount = 0;

            } else if (mnemonic.startsWith("V_DOT")) {
                dotCount++;
                listing.setComment(instr.getAddress(), CodeUnit.PRE_COMMENT,
                    "DOT PRODUCT: packed integer/FP dot product acceleration");
                bookmarkMgr.setBookmark(instr.getAddress(), BookmarkType.NOTE,
                    "Matrix Core", "Dot product");
                gapCount++;
            } else {
                gapCount++;
                if (gapCount > MAX_GAP && !mfmaSequence.isEmpty()) {
                    annotateSequence(listing, bookmarkMgr, mfmaSequence, sequenceStart);
                    mfmaSequence.clear();
                    sequenceStart = null;
                    gapCount = 0;
                }
            }
        }

        if (!mfmaSequence.isEmpty()) {
            annotateSequence(listing, bookmarkMgr, mfmaSequence, sequenceStart);
        }

        int total = mfmaCount + dotCount;
        println("Found " + total + " matrix operations (" +
                mfmaCount + " MFMA, " + dotCount + " DOT)");
    }

    private String getMfmaComment(String mnemonic) {
        StringBuilder sb = new StringBuilder();
        sb.append("MATRIX FMA: C += A * B\n");
        sb.append("  Matrix fragments distributed across wavefront lanes");

        if (mnemonic.contains("F32")) {
            sb.append("\n  Accumulator: FP32");
        } else if (mnemonic.contains("F16")) {
            sb.append("\n  Input: FP16, Accumulator: FP32");
        } else if (mnemonic.contains("BF16")) {
            sb.append("\n  Input: BF16, Accumulator: FP32");
        } else if (mnemonic.contains("I32")) {
            sb.append("\n  Input: INT8, Accumulator: INT32");
        }

        return sb.toString();
    }

    private void annotateSequence(Listing listing, BookmarkManager bookmarkMgr,
                                  java.util.List<Address> addresses, Address start) {
        if (addresses.size() < 2 || start == null) return;

        String existing = listing.getComment(CodeUnit.PRE_COMMENT, start);
        String note = "MATRIX LOOP: accumulating matrix product over K dimension\n" +
                "  MATRIX TILE: " + addresses.size() + " MFMA instructions in this tile";

        if (existing != null) {
            listing.setComment(start, CodeUnit.PRE_COMMENT, existing + "\n" + note);
        } else {
            listing.setComment(start, CodeUnit.PRE_COMMENT, note);
        }
        bookmarkMgr.setBookmark(start, BookmarkType.NOTE,
            "Matrix Core", "Matrix tile: " + addresses.size() + " MFMA ops");
    }
}
