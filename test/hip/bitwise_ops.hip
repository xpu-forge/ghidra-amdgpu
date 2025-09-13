#include <hip/hip_runtime.h>

extern "C" __global__ void popcount_kernel(int* out, const unsigned int* in, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) {
        out[i] = __popc(in[i]);
    }
}

extern "C" __global__ void clz_kernel(int* out, const unsigned int* in, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) {
        out[i] = __clz(in[i]);
    }
}

extern "C" __global__ void bfe_kernel(unsigned int* out, const unsigned int* in, int n,
                                       int offset, int width) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) {
        out[i] = (in[i] >> offset) & ((1u << width) - 1u);
    }
}

extern "C" __global__ void bfi_kernel(unsigned int* out, const unsigned int* src,
                                       const unsigned int* insert, int n,
                                       int offset, int width) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) {
        unsigned int mask = ((1u << width) - 1u) << offset;
        out[i] = (src[i] & ~mask) | ((insert[i] << offset) & mask);
    }
}
