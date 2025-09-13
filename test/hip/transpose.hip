#include <hip/hip_runtime.h>

#define TILE_DIM 32
#define BLOCK_ROWS 8

extern "C" __global__ void transpose(float* out, const float* in, int width, int height) {
    __shared__ float tile[TILE_DIM][TILE_DIM + 1];

    int xIndex = blockIdx.x * TILE_DIM + threadIdx.x;
    int yIndex = blockIdx.y * TILE_DIM + threadIdx.y;

    for (int j = 0; j < TILE_DIM; j += BLOCK_ROWS) {
        if (xIndex < width && (yIndex + j) < height)
            tile[threadIdx.y + j][threadIdx.x] = in[(yIndex + j) * width + xIndex];
    }

    __syncthreads();

    xIndex = blockIdx.y * TILE_DIM + threadIdx.x;
    yIndex = blockIdx.x * TILE_DIM + threadIdx.y;

    for (int j = 0; j < TILE_DIM; j += BLOCK_ROWS) {
        if (xIndex < height && (yIndex + j) < width)
            out[(yIndex + j) * height + xIndex] = tile[threadIdx.x][threadIdx.y + j];
    }
}
