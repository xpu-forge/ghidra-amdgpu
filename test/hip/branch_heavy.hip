#include <hip/hip_runtime.h>

extern "C" __global__ void branch_heavy(float* out, const float* in, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;

    float val = in[i];
    float result;

    if (val > 100.0f) {
        result = val * 2.0f;
    } else if (val > 50.0f) {
        result = val * 1.5f;
    } else if (val > 0.0f) {
        result = val + 1.0f;
    } else {
        result = 0.0f;
    }

    out[i] = result;
}
