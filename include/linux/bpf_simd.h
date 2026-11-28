#ifndef _LINUX_BPF_SIMD_H
#define _LINUX_BPF_SIMD_H


#include <linux/types.h>
#include <uapi/linux/bpf.h>

/*
 * Architecture-independent SIMD register model.
 *
 * The existing bpf instruction encoding provide 4-bits
 * register operand fields, allowing 16 virtual registers.
 *
 * Each vector register has a fixed logical width of 512 bits.
 * Indipendelty by the physical register width of the target architecture.
 */

#define BPF_SIMD_REG_COUNT 16
#define BPF_SIMD_REG_BITS 512
#define BPF_SIMD_REG_BYTES (BPF_SIMD_REG_BITS / 8)

#define BPF_SIMD_LANE_32 (BPF_SIMD_REG_BITS / 32)
#define BPF_SIMD_LANE_64 (BPF_SIMD_REG_BITS / 64)

/*
 * Virtual ISA capability
 *
 * These capabilities describe supported BPF_SIMD
 * instructions groups, not physical CPU features.
 */
enum bpf_simd_capability {
	BPF_SIMD_CAP_BASE = (1ULL << 0),
	BPF_SIMD_CAP_MADD52 = (1ULL << 1),
};


#endif
