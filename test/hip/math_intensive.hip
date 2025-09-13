#include <hip/hip_runtime.h>
#include <math.h>

extern "C" __global__ void math_ops(float* out, const float* in, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) {
        float x = in[i];
        out[i] = sqrtf(x * x + 1.0f) + sinf(x) * cosf(x) + expf(-x * 0.1f) + logf(x + 1.0f);
    }
}

extern "C" __global__ void normalize(float* data, int n, float mean, float inv_std) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) {
        data[i] = (data[i] - mean) * inv_std;
    }
}

extern "C" __global__ void softmax(float* out, const float* in, int n) {
    __shared__ float smax;
    __shared__ float ssum;

    int tid = threadIdx.x;
    float local_max = -1e30f;

    for (int i = tid; i < n; i += blockDim.x) {
        if (in[i] > local_max) local_max = in[i];
    }

    __shared__ float shared_max[256];
    shared_max[tid] = local_max;
    __syncthreads();

    for (int s = blockDim.x / 2; s > 0; s >>= 1) {
        if (tid < s && shared_max[tid + s] > shared_max[tid])
            shared_max[tid] = shared_max[tid + s];
        __syncthreads();
    }
    if (tid == 0) smax = shared_max[0];
    __syncthreads();

    float local_sum = 0.0f;
    for (int i = tid; i < n; i += blockDim.x) {
        local_sum += expf(in[i] - smax);
    }

    __shared__ float shared_sum[256];
    shared_sum[tid] = local_sum;
    __syncthreads();

    for (int s = blockDim.x / 2; s > 0; s >>= 1) {
        if (tid < s) shared_sum[tid] += shared_sum[tid + s];
        __syncthreads();
    }
    if (tid == 0) ssum = shared_sum[0];
    __syncthreads();

    for (int i = tid; i < n; i += blockDim.x) {
        out[i] = expf(in[i] - smax) / ssum;
    }
}
