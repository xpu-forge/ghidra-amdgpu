package ghidra.app.util.bin.format.elf.relocation;

import ghidra.app.util.bin.format.elf.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.reloc.RelocationResult;
import ghidra.util.exception.NotFoundException;

/**
 * Relocation handler for AMD GPU code object ELF binaries.
 *
 * AMD GPU binaries may contain architecture-specific relocation types.
 * This handler prevents Ghidra from crashing on unrecognized AMDGPU
 * relocations by marking them as unsupported.
 */
public class AMDGPU_ElfRelocationHandler extends ElfRelocationHandler {

    public static final int EM_AMDGPU = 224;

    @Override
    public boolean canRelocate(ElfHeader elfHeader) {
        return elfHeader.e_machine() == EM_AMDGPU;
    }

    @Override
    protected RelocationResult relocate(ElfRelocationContext elfRelocationContext,
                                         ElfRelocation relocation,
                                         Address relocationAddress)
            throws MemoryAccessException, NotFoundException {
        return RelocationResult.UNSUPPORTED;
    }
}
