/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_BPF_SIMD_H
#define _LINUX_BPF_SIMD_H

#include <linux/types.h>
#include <uapi/linux/bpf.h>

/*
 * Architecture-independent SIMD register model.
 *
 * The 4-bit register operand fields of struct bpf_insn
 * encode 16 virtual vector registers.
 *
 * The logical register width is independent of the
 * physical vector register width of the target architecture.
 */
#define BPF_SIMD_REG_COUNT	16
#define BPF_SIMD_REG_BITS	512
#define BPF_SIMD_REG_BYTES	(BPF_SIMD_REG_BITS / 8)

#define BPF_SIMD_LANE_32		(BPF_SIMD_REG_BITS / 32)
#define BPF_SIMD_LANE_64		(BPF_SIMD_REG_BITS / 64)

/*
 * Virtual ISA capabilities, not physical CPU features.
 */
enum bpf_simd_capability {
	BPF_SIMD_CAP_BASE	= (1ULL << 0),
	BPF_SIMD_CAP_MADD52	= (1ULL << 1),
};

/*
 * Interpretation of an instruction operand.
 *
 * NONE preserves the existing treatment of unused fields.
 * It does not currently require the encoded value to be zero.
 */
enum bpf_simd_operand_role {
	BPF_SIMD_OPERAND_NONE = 0,

	BPF_SIMD_OPERAND_VREG_READ,
	BPF_SIMD_OPERAND_VREG_WRITE,
	BPF_SIMD_OPERAND_VREG_READ_WRITE,

	BPF_SIMD_OPERAND_SCALAR_READ,
	BPF_SIMD_OPERAND_MEM_PTR,

	BPF_SIMD_OPERAND_IMM8,
	BPF_SIMD_OPERAND_MEM_OFFSET,
};

/*
 * Abstract memory effects.
 */
enum bpf_simd_mem_effect {
	BPF_SIMD_MEM_NONE = 0,
	BPF_SIMD_MEM_READ,
	BPF_SIMD_MEM_WRITE,
};

/*
 * Architecture-independent instruction metadata.
 *
 * lane_bits == 0 denotes an operation on the entire
 * vector bitstring rather than individual arithmetic lanes.
 */
struct bpf_simd_insn_desc {
	const char *name;

	u64 required_caps;

	u8 dst_role;
	u8 src_role;
	u8 off_role;

	u8 mem_effect;
	u8 mem_size;

	u8 lane_bits;
};

/*
 * Separate scalar and vector register namespaces.
 *
 * Memory pointer operands are scalar register reads.
 */
struct bpf_simd_reg_access {
	u16 vector_read;
	u16 vector_write;
	u16 scalar_read;
};

/*
 * Recognize the SIMD instruction family.
 *
 * This preserves the existing class/opcode recognition.
 * Canonical encoding validation is handled separately.
 */
static inline bool bpf_is_simd_insn(const struct bpf_insn *insn)
{
	return BPF_CLASS(insn->code) == BPF_ALU64 &&
	       BPF_OP(insn->code) == BPF_SIMD;
}

const struct bpf_simd_insn_desc *
bpf_simd_get_desc(s32 sub_op);

int bpf_simd_get_reg_access(const struct bpf_insn *insn,
			   struct bpf_simd_reg_access *access);

u64 bpf_jit_simd_capabilities(void);

struct bpf_prog;

bool bpf_prog_has_simd(const struct bpf_prog *prog);

#endif
