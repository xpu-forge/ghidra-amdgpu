package ghidra.app.util.bin.format.elf.extend;

import ghidra.app.util.bin.format.elf.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;

/**
 * Ghidra ELF extension for AMD GPU code object files.
 *
 * AMD GPU code objects are ELF binaries with machine type EM_AMDGPU (224/0xE0).
 * They use the HSA (Heterogeneous System Architecture) ABI, with kernel code
 * in .text sections and metadata in .note sections (MessagePack format).
 */
public class AMDGPU_ElfExtension extends ElfExtension {

    public static final int EM_AMDGPU = 224;

    @Override
    public boolean canHandle(ElfHeader elf) {
        return elf.e_machine() == EM_AMDGPU;
    }

    @Override
    public boolean canHandle(ElfLoadHelper elfLoadHelper) {
        return canHandle(elfLoadHelper.getElfHeader());
    }

    @Override
    public String getDataTypeSuffix() {
        return "AMDGPU";
    }

    /**
     * Returns the preferred language variant for this code object based on
     * the GPU target encoded in ELF flags.
     */
    public static String getLanguageIdForFlags(int elfFlags) {
        return "AMDGPU:LE:64:gfx1100";
    }
}
