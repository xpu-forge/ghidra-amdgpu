#include <hip/hip_runtime.h>

extern "C" __global__ void gather(float* out, const float* data, const int* indices, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) {
        out[i] = data[indices[i]];
    }
}

extern "C" __global__ void scatter_add(float* out, const float* values, const int* indices, int n) {
    int i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i < n) {
        atomicAdd(&out[indices[i]], values[i]);
    }
}

extern "C" __global__ void sparse_matvec(float* y, const float* values, const int* col_idx,
                                          const int* row_ptr, const float* x, int nrows) {
    int row = blockIdx.x * blockDim.x + threadIdx.x;
    if (row < nrows) {
        float sum = 0.0f;
        for (int j = row_ptr[row]; j < row_ptr[row + 1]; j++) {
            sum += values[j] * x[col_idx[j]];
        }
        y[row] = sum;
    }
}
