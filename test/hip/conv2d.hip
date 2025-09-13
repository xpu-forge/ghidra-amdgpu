#include <hip/hip_runtime.h>

extern "C" __global__ void conv2d_3x3(float* out, const float* in, const float* kernel,
                                       int width, int height, int channels) {
    int x = blockIdx.x * blockDim.x + threadIdx.x;
    int y = blockIdx.y * blockDim.y + threadIdx.y;

    if (x >= 1 && x < width - 1 && y >= 1 && y < height - 1) {
        for (int c = 0; c < channels; c++) {
            float sum = 0.0f;
            for (int ky = -1; ky <= 1; ky++) {
                for (int kx = -1; kx <= 1; kx++) {
                    sum += in[((y + ky) * width + (x + kx)) * channels + c] *
                           kernel[(ky + 1) * 3 + (kx + 1)];
                }
            }
            out[(y * width + x) * channels + c] = sum;
        }
    }
}

extern "C" __global__ void relu(float* data, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) {
        if (data[i] < 0.0f) data[i] = 0.0f;
    }
}

extern "C" __global__ void bias_add(float* data, const float* bias, int width, int height, int channels) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    int total = width * height * channels;
    if (i < total) {
        int c = i % channels;
        data[i] += bias[c];
    }
}
