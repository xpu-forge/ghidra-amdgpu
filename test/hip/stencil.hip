#include <hip/hip_runtime.h>

extern "C" __global__ void stencil_2d(float* out, const float* in, int nx, int ny) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    int j = blockIdx.y * blockDim.y + threadIdx.y;

    if (i > 0 && i < nx - 1 && j > 0 && j < ny - 1) {
        out[j * nx + i] = 0.25f * (in[(j-1)*nx + i] + in[(j+1)*nx + i] +
                                    in[j*nx + (i-1)] + in[j*nx + (i+1)]);
    }
}

extern "C" __global__ void stencil_1d(float* out, const float* in, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i > 0 && i < n - 1) {
        out[i] = 0.5f * (in[i-1] + in[i+1]);
    }
}
