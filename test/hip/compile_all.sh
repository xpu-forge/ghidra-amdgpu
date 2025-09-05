#!/bin/bash
# Compile all HIP kernels to gfx1100 code objects and generate disassembly
set -e
cd /workspace

for src in *.hip; do
    name="${src%.hip}"
    echo "Compiling: $name"

    # Compile to code object
    /opt/rocm/bin/hipcc --genco --offload-arch=gfx1100 "$src" -o "${name}_gfx1100.co" 2>&1 || {
        echo "  WARNING: hipcc failed for $name, trying clang directly..."
        /opt/rocm/llvm/bin/clang -x hip --offload-arch=gfx1100 -nogpulib \
            --cuda-device-only -O2 -emit-llvm -c "$src" -o "${name}.bc" 2>/dev/null && \
        /opt/rocm/llvm/bin/clang -target amdgcn-amd-amdhsa -mcpu=gfx1100 \
            -O2 "${name}.bc" -o "${name}_gfx1100.co" 2>/dev/null || \
        echo "  SKIP: $name (compilation failed)"
        continue
    }

    # Disassemble with llvm-objdump
    if [ -f "${name}_gfx1100.co" ]; then
        /opt/rocm/llvm/bin/llvm-objdump -d --mcpu=gfx1100 "${name}_gfx1100.co" > "${name}_gfx1100.dis" 2>/dev/null || true
        echo "  OK: ${name}_gfx1100.co ($(wc -c < "${name}_gfx1100.co") bytes)"
    fi
done

echo ""
echo "=== Compilation complete ==="
ls -la *.co 2>/dev/null || echo "No code objects produced"
