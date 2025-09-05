#include <hip/hip_runtime.h>

extern "C" __global__ void atomic_histogram(unsigned int* hist, const unsigned char* data, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) {
        atomicAdd(&hist[data[i]], 1);
    }
}
