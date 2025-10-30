package amdgpu;

import java.io.IOException;
import java.io.InputStream;
import java.util.*;

import ghidra.app.util.Option;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.AbstractLibrarySupportLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Ghidra Loader for AMD GPU code object ELF files.
 *
 * AMD GPU binaries use ELF format with machine type EM_AMDGPU (224/0xE0).
 * Uses section-based loading to handle code objects where kernel code is in
 * .text sections and kernel metadata is in .note sections.
 */
public class AmdgpuLoader extends AbstractLibrarySupportLoader {

    public static final String LOADER_NAME = "AMD GPU Code Object";
    public static final int EM_AMDGPU = 224;

    @Override
    public String getName() {
        return LOADER_NAME;
    }

    @Override
    public int getTierPriority() {
        return 40; // Higher priority than ElfLoader (50) for AMD GPU files
    }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        List<LoadSpec> loadSpecs = new ArrayList<>();
        try {
            BinaryReader reader = new BinaryReader(provider, true);
            if (provider.length() < 16) return loadSpecs;

            // Check for ELF with EM_AMDGPU
            byte[] magic = reader.readByteArray(0, 4);
            if (magic[0] == 0x7F && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') {
                int machineType = reader.readUnsignedShort(18);
                if (machineType == EM_AMDGPU) {
                    int elfClass = reader.readUnsignedByte(4);
                    int flags = (elfClass == 2) ? reader.readInt(48) : reader.readInt(36);
                    String variant = getGfxVariant(flags);
                    loadSpecs.add(new LoadSpec(this, 0,
                        new LanguageCompilerSpecPair("AMDGPU:LE:64:" + variant, "amdhsa"), true));
                }
            }
        } catch (Exception e) {
            // Not a valid AMD GPU code object
        }
        return loadSpecs;
    }

    @Override
    protected void load(Program program, Loader.ImporterSettings settings)
            throws CancelledException, IOException {

        ByteProvider provider = settings.provider();
        MessageLog log = settings.log();
        TaskMonitor monitor = settings.monitor();
        Memory memory = program.getMemory();
        BinaryReader reader = new BinaryReader(provider, true);

        try {
            int elfClass = reader.readUnsignedByte(4);
            boolean is64 = (elfClass == 2);

            long shoff;
            int shentsize, shnum, shstrndx;
            if (is64) {
                shoff = reader.readLong(40);
                shentsize = reader.readUnsignedShort(58);
                shnum = reader.readUnsignedShort(60);
                shstrndx = reader.readUnsignedShort(62);
            } else {
                shoff = reader.readInt(32) & 0xFFFFFFFFL;
                shentsize = reader.readUnsignedShort(46);
                shnum = reader.readUnsignedShort(48);
                shstrndx = reader.readUnsignedShort(50);
            }

            if (shoff == 0 || shnum == 0) {
                log.appendMsg("No section headers found in code object");
                return;
            }

            // Read section name string table
            long strTabOff, strTabSize;
            if (is64) {
                strTabOff = reader.readLong(shoff + (long) shstrndx * shentsize + 24);
                strTabSize = reader.readLong(shoff + (long) shstrndx * shentsize + 32);
            } else {
                strTabOff = reader.readInt((int)(shoff + shstrndx * shentsize + 16)) & 0xFFFFFFFFL;
                strTabSize = reader.readInt((int)(shoff + shstrndx * shentsize + 20)) & 0xFFFFFFFFL;
            }
            byte[] strTab = reader.readByteArray(strTabOff, (int) strTabSize);

            AddressSpace globalSpace = program.getAddressFactory().getDefaultAddressSpace();
            AddressSpace ldsSpace = program.getAddressFactory().getAddressSpace("lds");
            long textFallbackAddr = 0;

            for (int i = 0; i < shnum; i++) {
                long shEntryOff = shoff + (long) i * shentsize;
                int nameIdx, shType;
                long shFlags, shAddr, shFileOff, shSize;

                if (is64) {
                    nameIdx = reader.readInt(shEntryOff);
                    shType = reader.readInt(shEntryOff + 4);
                    shFlags = reader.readLong(shEntryOff + 8);
                    shAddr = reader.readLong(shEntryOff + 16);
                    shFileOff = reader.readLong(shEntryOff + 24);
                    shSize = reader.readLong(shEntryOff + 32);
                } else {
                    nameIdx = reader.readInt((int) shEntryOff);
                    shType = reader.readInt((int) shEntryOff + 4);
                    shFlags = reader.readInt((int) shEntryOff + 8) & 0xFFFFFFFFL;
                    shAddr = reader.readInt((int) shEntryOff + 12) & 0xFFFFFFFFL;
                    shFileOff = reader.readInt((int) shEntryOff + 16) & 0xFFFFFFFFL;
                    shSize = reader.readInt((int) shEntryOff + 20) & 0xFFFFFFFFL;
                }

                String name = readString(strTab, nameIdx);
                if (shSize == 0 || shType == 0) continue;

                if (name.startsWith(".text")) {
                    byte[] data = reader.readByteArray(shFileOff, (int) shSize);
                    // Use the section's actual virtual address from the ELF header
                    // AMD GPU code objects have real VAs (e.g., 0x1A00 for kernels)
                    long loadAddr = (shAddr != 0) ? shAddr : textFallbackAddr;
                    Address addr = globalSpace.getAddress(loadAddr);
                    InputStream is = new java.io.ByteArrayInputStream(data);
                    MemoryBlock block = memory.createInitializedBlock(
                        name, addr, is, data.length, monitor, false);
                    block.setRead(true);
                    block.setWrite(false);
                    block.setExecute(true);

                    // Create entry point and function so auto-analysis disassembles
                    String kernelName = "_kernel";
                    if (name.length() > 6) {
                        kernelName = name.substring(6);  // e.g., ".text.saxpy" -> "saxpy"
                    }
                    program.getSymbolTable().createLabel(addr, kernelName, SourceType.IMPORTED);
                    program.getSymbolTable().addExternalEntryPoint(addr);
                    try {
                        program.getFunctionManager().createFunction(
                            kernelName, addr,
                            new AddressSet(addr, addr.add(shSize - 1)),
                            SourceType.IMPORTED);
                    } catch (Exception e) {
                        log.appendMsg("Function creation: " + e.getMessage());
                    }
                    textFallbackAddr = loadAddr + shSize;
                    textFallbackAddr = (textFallbackAddr + 0xFF) & ~0xFFL;
                    log.appendMsg("Loaded: " + name + " (" + shSize + " bytes) at " + addr);

                } else if (name.equals(".note") || name.startsWith(".note.")) {
                    // Load .note sections for kernel metadata (MessagePack encoded)
                    byte[] data = reader.readByteArray(shFileOff, (int) shSize);
                    try {
                        InputStream is = new java.io.ByteArrayInputStream(data);
                        MemoryBlock block = memory.createInitializedBlock(
                            name, globalSpace.getAddress(0), is, data.length, monitor, true);
                        block.setRead(true);
                        block.setWrite(false);
                        block.setExecute(false);
                        log.appendMsg("Loaded: " + name + " (" + shSize + " bytes)");
                    } catch (Exception e) {
                        log.appendMsg("Could not load " + name + ": " + e.getMessage());
                    }
                } else if (name.equals(".rodata") || name.startsWith(".rodata.")) {
                    byte[] data = reader.readByteArray(shFileOff, (int) shSize);
                    try {
                        Address addr = globalSpace.getAddress(0x10000000L + textFallbackAddr);
                        InputStream is = new java.io.ByteArrayInputStream(data);
                        MemoryBlock block = memory.createInitializedBlock(
                            name, addr, is, data.length, monitor, false);
                        block.setRead(true);
                        block.setWrite(false);
                        block.setExecute(false);
                        log.appendMsg("Loaded: " + name + " (" + shSize + " bytes)");
                    } catch (Exception e) {
                        log.appendMsg("Could not load " + name + ": " + e.getMessage());
                    }
                }
            }
        } catch (Exception e) {
            throw new IOException("Failed to load AMD GPU code object: " + e.getMessage(), e);
        }
    }

    /**
     * Map ELF flags to GPU target variant.
     * The EF_AMDGPU_MACH field in e_flags encodes the GPU architecture.
     */
    static String getGfxVariant(int flags) {
        int mach = flags & 0xFF;
        // RDNA 3: gfx1100-gfx1103
        if (mach >= 0x41 && mach <= 0x46) return "gfx1100";
        // CDNA 3: gfx940/gfx942 (MI300)
        if (mach >= 0x3C && mach <= 0x3F) return "gfx942";
        // Default to gfx1100
        return "gfx1100";
    }

    private String readString(byte[] data, int offset) {
        if (offset < 0 || offset >= data.length) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = offset; i < data.length && data[i] != 0; i++) {
            sb.append((char) data[i]);
        }
        return sb.toString();
    }

    @Override
    public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
                                          DomainObject domainObject, boolean isLoadIntoProgram,
                                          boolean isAddToProgram) {
        return new ArrayList<>();
    }

    @Override
    public String validateOptions(ByteProvider provider, LoadSpec loadSpec,
                                 List<Option> options, Program program) {
        return null;
    }
}
