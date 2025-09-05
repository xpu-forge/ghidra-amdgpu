#include <hip/hip_runtime.h>

extern "C" __global__ void fp64_math(double* out, const double* a, const double* b, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) {
        out[i] = a[i] * b[i] + a[i] - b[i] * 0.5;
    }
}
