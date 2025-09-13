#include <hip/hip_runtime.h>

extern "C" __global__ void inclusive_scan(float* output, const float* input, int n) {
    __shared__ float temp[512];
    int tid = threadIdx.x;
    int offset = 1;

    int ai = tid;
    int bi = tid + (n / 2);
    temp[ai] = (ai < n) ? input[ai] : 0;
    temp[bi] = (bi < n) ? input[bi] : 0;

    for (int d = n >> 1; d > 0; d >>= 1) {
        __syncthreads();
        if (tid < d) {
            int ai2 = offset * (2 * tid + 1) - 1;
            int bi2 = offset * (2 * tid + 2) - 1;
            temp[bi2] += temp[ai2];
        }
        offset *= 2;
    }

    if (tid == 0) temp[n - 1] = 0;

    for (int d = 1; d < n; d *= 2) {
        offset >>= 1;
        __syncthreads();
        if (tid < d) {
            int ai2 = offset * (2 * tid + 1) - 1;
            int bi2 = offset * (2 * tid + 2) - 1;
            float t = temp[ai2];
            temp[ai2] = temp[bi2];
            temp[bi2] += t;
        }
    }

    __syncthreads();
    if (ai < n) output[ai] = temp[ai];
    if (bi < n) output[bi] = temp[bi];
}
