// Heuristic type inference for kernel parameters in AMD GPU disassembly.
// Analyzes how kernel argument references (kernarg segment) are used to infer types.
// @category AMDGPU

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;

import java.util.*;
import java.util.regex.*;

public class InferParamTypes extends GhidraScript {

    private static final String TYPE_POINTER = "pointer";
    private static final String TYPE_INT = "int";
    private static final String TYPE_FLOAT = "float";
    private static final String TYPE_DOUBLE = "double";

    private static class ParamInfo {
        String name;           // e.g., "param_0"
        Address address;       // kernarg address
        String inferredType;   // pointer, int, float, double
        String reason;         // why we inferred this type
        boolean isWide;        // spans 8 bytes (64-bit pointer)

        ParamInfo(String name, Address address) {
            this.name = name;
            this.address = address;
            this.inferredType = null;
            this.reason = null;
            this.isWide = false;
        }
    }

    @Override
    public void run() throws Exception {
        Listing listing = currentProgram.getListing();
        SymbolTable symbolTable = currentProgram.getSymbolTable();

        // Step 1: Find all param_* symbols (kernel arguments)
        Map<String, ParamInfo> params = new LinkedHashMap<>();
        SymbolIterator symIter = symbolTable.getAllSymbols(true);
        while (symIter.hasNext()) {
            if (monitor.isCancelled()) break;
            Symbol sym = symIter.next();
            String symName = sym.getName();
            if (symName != null && symName.matches("param_\\d+")) {
                params.put(symName, new ParamInfo(symName, sym.getAddress()));
            }
        }

        if (params.isEmpty()) {
            println("No param_* symbols found in kernarg segment.");
            return;
        }

        println("Found " + params.size() + " kernel parameters. Analyzing usage...");

        // Step 2: Iterate all instructions and determine how each param is used
        Map<String, List<String>> paramMnemonics = new LinkedHashMap<>();
        for (String pName : params.keySet()) {
            paramMnemonics.put(pName, new ArrayList<>());
        }

        Pattern paramPattern = Pattern.compile("param_(\\d+)");

        InstructionIterator instrIter = listing.getInstructions(true);
        while (instrIter.hasNext()) {
            if (monitor.isCancelled()) break;

            Instruction instr = instrIter.next();
            String mnemonic = instr.getMnemonicString();
            if (mnemonic == null) continue;

            String repr = instr.toString();

            // Check if this instruction references any param
            Matcher matcher = paramPattern.matcher(repr);
            while (matcher.find()) {
                String paramName = "param_" + matcher.group(1);
                if (paramMnemonics.containsKey(paramName)) {
                    paramMnemonics.get(paramName).add(mnemonic);
                }
            }

            // Also check operand references for kernarg references
            for (int i = 0; i < instr.getNumOperands(); i++) {
                Reference[] refs = instr.getOperandReferences(i);
                for (Reference ref : refs) {
                    Address toAddr = ref.getToAddress();
                    for (Map.Entry<String, ParamInfo> entry : params.entrySet()) {
                        if (toAddr.equals(entry.getValue().address)) {
                            paramMnemonics.get(entry.getKey()).add(mnemonic);
                        }
                    }
                }
            }

            // Check for s_load_* references with offsets that map to params
            java.util.regex.Matcher sloadMatch =
                java.util.regex.Pattern.compile("s_load_\\w+.*0x([0-9a-f]+)").matcher(repr);
            while (sloadMatch.find()) {
                try {
                    long offset = Long.parseLong(sloadMatch.group(1), 16);
                    for (Map.Entry<String, ParamInfo> entry : params.entrySet()) {
                        if (entry.getValue().address.getOffset() == offset) {
                            paramMnemonics.get(entry.getKey()).add(mnemonic);
                        }
                    }
                } catch (Exception e) { /* ignore parse errors */ }
            }
        }

        // Step 3: Apply heuristics to infer types
        for (Map.Entry<String, ParamInfo> entry : params.entrySet()) {
            String paramName = entry.getKey();
            ParamInfo info = entry.getValue();
            List<String> mnemonics = paramMnemonics.get(paramName);

            if (mnemonics == null || mnemonics.isEmpty()) {
                continue;
            }

            inferType(info, mnemonics);
        }

        // Step 4: Check for consecutive param pairs that form 64-bit pointers
        List<String> sortedParams = new ArrayList<>(params.keySet());
        Collections.sort(sortedParams, (a, b) -> {
            int numA = Integer.parseInt(a.replace("param_", ""));
            int numB = Integer.parseInt(b.replace("param_", ""));
            return numA - numB;
        });

        for (int i = 0; i < sortedParams.size() - 1; i++) {
            ParamInfo current = params.get(sortedParams.get(i));
            ParamInfo next = params.get(sortedParams.get(i + 1));
            if (current.inferredType != null && current.inferredType.equals(TYPE_POINTER)) {
                long addrDiff = next.address.getOffset() - current.address.getOffset();
                if (addrDiff == 4 && (next.inferredType == null || next.inferredType.equals(TYPE_POINTER))) {
                    current.isWide = true;
                    current.reason = current.reason + " (64-bit, paired with " + next.name + ")";
                    next.inferredType = TYPE_POINTER;
                    next.reason = "high 32 bits of 64-bit pointer (paired with " + current.name + ")";
                    next.isWide = true;
                }
            }
        }

        // Step 5: Set comments and rename symbols
        int pointerCount = 0;
        int intCount = 0;
        int floatCount = 0;
        int doubleCount = 0;
        int ptrIndex = 0;

        for (Map.Entry<String, ParamInfo> entry : params.entrySet()) {
            ParamInfo info = entry.getValue();
            if (info.inferredType == null) continue;

            // Build comment
            String comment = buildComment(info);
            listing.setComment(info.address, CodeUnit.PRE_COMMENT, comment);

            // Rename symbol
            String newName = null;
            switch (info.inferredType) {
                case TYPE_POINTER:
                    pointerCount++;
                    newName = "ptr_arg_" + ptrIndex++;
                    break;
                case TYPE_INT:
                    intCount++;
                    newName = "n";
                    if (intCount > 1) {
                        newName = "n_" + (intCount - 1);
                    }
                    break;
                case TYPE_FLOAT:
                    floatCount++;
                    newName = "scalar_arg";
                    if (floatCount > 1) {
                        newName = "scalar_arg_" + (floatCount - 1);
                    }
                    break;
                case TYPE_DOUBLE:
                    doubleCount++;
                    newName = "dbl_arg";
                    if (doubleCount > 1) {
                        newName = "dbl_arg_" + (doubleCount - 1);
                    }
                    break;
            }

            if (newName != null) {
                try {
                    Symbol[] syms = symbolTable.getSymbols(info.address);
                    for (Symbol sym : syms) {
                        if (sym.getName().equals(info.name)) {
                            sym.setName(newName, SourceType.ANALYSIS);
                            break;
                        }
                    }
                } catch (Exception e) {
                    println("Warning: could not rename " + info.name + " to " + newName +
                            ": " + e.getMessage());
                }
            }
        }

        int totalTyped = pointerCount + intCount + floatCount + doubleCount;
        int scalarTotal = intCount + floatCount + doubleCount;
        println("Inferred types for " + totalTyped + " parameters: " +
                pointerCount + " pointers, " + scalarTotal + " scalars (" +
                intCount + " int, " + floatCount + " float" +
                (doubleCount > 0 ? ", " + doubleCount + " double" : "") + ")");
    }

    private void inferType(ParamInfo info, List<String> mnemonics) {
        // Check heuristics in priority order

        // Int: used in v_cmp_gt_i32 or similar integer comparisons (bounds check)
        for (String m : mnemonics) {
            if (m.contains("v_cmp_gt_i32") || m.contains("v_cmp_lt_i32") ||
                m.contains("v_cmp_ge_i32") || m.contains("v_cmp_le_i32") ||
                m.contains("v_cmp_eq_i32") || m.contains("v_cmpx_gt_i32") ||
                m.contains("v_cmpx_lt_i32") || m.contains("s_cmp_")) {
                info.inferredType = TYPE_INT;
                info.reason = "bounds check (comparison)";
                return;
            }
        }

        // Float: used in v_fmac_f32, v_fma_f32, v_mul_f32, v_add_f32
        for (String m : mnemonics) {
            if (m.contains("v_fmac_f32") || m.contains("v_fma_f32") ||
                m.contains("v_mul_f32") || m.contains("v_add_f32") ||
                m.contains("v_sub_f32") || m.contains("v_fmaak_f32") ||
                m.contains("v_fmamk_f32") || m.contains("v_div_")) {
                info.inferredType = TYPE_FLOAT;
                info.reason = "used in FP32 arithmetic";
                return;
            }
        }

        // Double: used in v_fma_f64, v_mul_f64, v_add_f64
        for (String m : mnemonics) {
            if (m.contains("v_fma_f64") || m.contains("v_mul_f64") ||
                m.contains("v_add_f64")) {
                info.inferredType = TYPE_DOUBLE;
                info.reason = "used in FP64 arithmetic";
                return;
            }
        }

        // Pointer: used as base address for global_load/global_store
        for (String m : mnemonics) {
            if (m.contains("global_load") || m.contains("global_store") ||
                m.contains("flat_load") || m.contains("flat_store") ||
                m.contains("buffer_load") || m.contains("buffer_store")) {
                info.inferredType = TYPE_POINTER;
                info.reason = "used as memory address";
                return;
            }
        }

        // Pointer: used in v_mad_u64_u32 (pointer arithmetic / indexed access)
        for (String m : mnemonics) {
            if (m.contains("v_mad_u64_u32")) {
                info.inferredType = TYPE_POINTER;
                info.reason = "base for indexed access";
                return;
            }
        }

        // Pointer: used in v_add_co_u32 (address arithmetic)
        for (String m : mnemonics) {
            if (m.contains("v_add_co_u32") || m.contains("v_add_co_ci_u32")) {
                info.inferredType = TYPE_POINTER;
                info.reason = "used in address arithmetic";
                return;
            }
        }

        // Fallback: used in any scalar/integer op -> int
        for (String m : mnemonics) {
            if (m.contains("s_add_") || m.contains("s_sub_") || m.contains("s_mul_") ||
                m.contains("s_lshl_") || m.contains("s_lshr_") || m.contains("s_and_") ||
                m.contains("s_or_") || m.contains("v_add_nc_u32") ||
                m.contains("s_mov_") || m.contains("v_mov_")) {
                info.inferredType = TYPE_INT;
                info.reason = "used in integer operations";
                return;
            }
        }
    }

    private String buildComment(ParamInfo info) {
        switch (info.inferredType) {
            case TYPE_POINTER:
                if (info.reason != null && info.reason.contains("base for indexed access")) {
                    return "PARAM TYPE: pointer (base for indexed access)" +
                           (info.isWide ? "\n  64-bit pointer (spans 8 bytes)" : "");
                }
                if (info.reason != null && info.reason.contains("high 32 bits")) {
                    return "PARAM TYPE: pointer (" + info.reason + ")";
                }
                return "PARAM TYPE: pointer (used as memory address)" +
                       (info.isWide ? "\n  64-bit pointer (spans 8 bytes)" : "");
            case TYPE_INT:
                if (info.reason != null && info.reason.contains("bounds check")) {
                    return "PARAM TYPE: int (bounds check against thread index)";
                }
                return "PARAM TYPE: int (" + info.reason + ")";
            case TYPE_FLOAT:
                return "PARAM TYPE: float (used in FP32 arithmetic)";
            case TYPE_DOUBLE:
                return "PARAM TYPE: double (used in FP64 arithmetic)";
            default:
                return "PARAM TYPE: unknown";
        }
    }
}
