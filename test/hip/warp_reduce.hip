#include <hip/hip_runtime.h>

extern "C" __global__ void warp_reduce(float* output, const float* input, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    float val = (i < n) ? input[i] : 0.0f;

    // Wavefront reduction using DPP
    for (int offset = 16; offset > 0; offset >>= 1) {
        val += __shfl_down(val, offset);
    }

    if (threadIdx.x % 32 == 0) {
        atomicAdd(&output[blockIdx.x], val);
    }
}
