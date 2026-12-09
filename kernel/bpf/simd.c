/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/bpf.h>
#include <linux/bpf_simd.h>
#include <linux/bitops.h>
#include <linux/errno.h>

#define SIMD_ALU_DESC(_name, _caps, _dst, _src, _off, _lane) \
	{							\
		.name		= (_name),			\
		.required_caps	= (_caps),			\
		.dst_role	= (_dst),			\
		.src_role	= (_src),			\
		.off_role	= (_off),			\
		.mem_effect	= BPF_SIMD_MEM_NONE,		\
		.mem_size	= 0,				\
		.lane_bits	= (_lane),			\
	}

#define SIMD_MEM_DESC(_name, _dst, _src, _effect)		\
	{							\
		.name		= (_name),			\
		.required_caps	= BPF_SIMD_CAP_BASE,		\
		.dst_role	= (_dst),			\
		.src_role	= (_src),			\
		.off_role	= BPF_SIMD_OPERAND_MEM_OFFSET,	\
		.mem_effect	= (_effect),			\
		.mem_size	= BPF_SIMD_REG_BYTES,		\
		.lane_bits	= 0,				\
	}

/*
 * Architecture-independent BPF SIMD instruction metadata.
 *
 * Array indices are stable UAPI sub-opcodes.
 * Index zero and any unassigned entries are invalid.
 */
static const struct bpf_simd_insn_desc bpf_simd_descs[__BPF_SIMD_OP_MAX] = {

/* Core: arithmetic operations. */
	[BPF_SIMD_OP_ADD32] =
		SIMD_ALU_DESC("add32",
			BPF_SIMD_CAP_BASE,
			BPF_SIMD_OPERAND_VREG_READ_WRITE,
			BPF_SIMD_OPERAND_VREG_READ,
			BPF_SIMD_OPERAND_NONE,
			32),

	[BPF_SIMD_OP_ADD64] =
		SIMD_ALU_DESC("add64",
			BPF_SIMD_CAP_BASE,
			BPF_SIMD_OPERAND_VREG_READ_WRITE,
			BPF_SIMD_OPERAND_VREG_READ,
			BPF_SIMD_OPERAND_NONE,
			64),

	[BPF_SIMD_OP_MUL64] =
		SIMD_ALU_DESC("mul64",
			BPF_SIMD_CAP_BASE,
			BPF_SIMD_OPERAND_VREG_READ_WRITE,
			BPF_SIMD_OPERAND_VREG_READ,
			BPF_SIMD_OPERAND_NONE,
			64),

	[BPF_SIMD_OP_MUL64_3] =
		SIMD_ALU_DESC("mul64_3",
			BPF_SIMD_CAP_BASE,
			BPF_SIMD_OPERAND_VREG_WRITE,
			BPF_SIMD_OPERAND_VREG_READ,
			BPF_SIMD_OPERAND_VREG_READ,
			64),

	/* Core: bitwise operations. */

	[BPF_SIMD_OP_XOR] =
		SIMD_ALU_DESC("xor",
			BPF_SIMD_CAP_BASE,
			BPF_SIMD_OPERAND_VREG_READ_WRITE,
			BPF_SIMD_OPERAND_VREG_READ,
			BPF_SIMD_OPERAND_NONE,
			0),

	[BPF_SIMD_OP_AND] =
		SIMD_ALU_DESC("and",
			BPF_SIMD_CAP_BASE,
			BPF_SIMD_OPERAND_VREG_READ_WRITE,
			BPF_SIMD_OPERAND_VREG_READ,
			BPF_SIMD_OPERAND_NONE,
			0),

	/* Core: bit manipulation and permutation. */

	[BPF_SIMD_OP_ROL64] =
		SIMD_ALU_DESC("rol64",
			BPF_SIMD_CAP_BASE,
			BPF_SIMD_OPERAND_VREG_WRITE,
			BPF_SIMD_OPERAND_VREG_READ,
			BPF_SIMD_OPERAND_IMM8,
			64),

	[BPF_SIMD_OP_SHUFFLE32_GROUP4] =
		SIMD_ALU_DESC("shuffle32_group4",
			BPF_SIMD_CAP_BASE,
			BPF_SIMD_OPERAND_VREG_WRITE,
			BPF_SIMD_OPERAND_VREG_READ,
			BPF_SIMD_OPERAND_IMM8,
			32),

	/* Core: data movement. */

	[BPF_SIMD_OP_MOV] =
		SIMD_ALU_DESC("mov",
			BPF_SIMD_CAP_BASE,
			BPF_SIMD_OPERAND_VREG_WRITE,
			BPF_SIMD_OPERAND_VREG_READ,
			BPF_SIMD_OPERAND_NONE,
			0),

	[BPF_SIMD_OP_BROADCAST32] =
		SIMD_ALU_DESC("broadcast32",
			BPF_SIMD_CAP_BASE,
			BPF_SIMD_OPERAND_VREG_WRITE,
			BPF_SIMD_OPERAND_SCALAR_READ,
			BPF_SIMD_OPERAND_NONE,
			32),

	[BPF_SIMD_OP_BROADCAST64] =
		SIMD_ALU_DESC("broadcast64",
			BPF_SIMD_CAP_BASE,
			BPF_SIMD_OPERAND_VREG_WRITE,
			BPF_SIMD_OPERAND_SCALAR_READ,
			BPF_SIMD_OPERAND_NONE,
			64),

	/* Core: memory operations. */

	[BPF_SIMD_OP_LOAD] =
		SIMD_MEM_DESC("load",
			BPF_SIMD_OPERAND_VREG_WRITE,
			BPF_SIMD_OPERAND_MEM_PTR,
			BPF_SIMD_MEM_READ),

	[BPF_SIMD_OP_STORE] =
		SIMD_MEM_DESC("store",
			BPF_SIMD_OPERAND_MEM_PTR,
			BPF_SIMD_OPERAND_VREG_READ,
			BPF_SIMD_MEM_WRITE),

	/* Optional extension: specialized arithmetic. */

	[BPF_SIMD_OP_MADD52_LO] =
		SIMD_ALU_DESC("madd52_lo",
			BPF_SIMD_CAP_BASE | BPF_SIMD_CAP_MADD52,
			BPF_SIMD_OPERAND_VREG_READ_WRITE,
			BPF_SIMD_OPERAND_VREG_READ,
			BPF_SIMD_OPERAND_VREG_READ,
			64),
};

const struct bpf_simd_insn_desc * bpf_simd_get_desc(s32 sub_op){
	if (sub_op <= BPF_SIMD_OP_INVALID || sub_op >=  __BPF_SIMD_OP_MAX)
		return NULL;
	if (!bpf_simd_descs[sub_op].name)
		return NULL;

	return &bpf_simd_descs[sub_op];
}

#undef SIMD_ALU_DESC
#undef SIMD_MEM_DESC

/*
 * Validate an operand and account for its register accesses.
 */
static int bpf_simd_account_operand(u8 role, s32 value,
				  struct bpf_simd_reg_access *access)
{
	switch (role) {
	case BPF_SIMD_OPERAND_VREG_READ:
	case BPF_SIMD_OPERAND_VREG_WRITE:
	case BPF_SIMD_OPERAND_VREG_READ_WRITE:
		if (value < 0 || value >= BPF_SIMD_REG_COUNT)
			return -EINVAL;

		if (role == BPF_SIMD_OPERAND_VREG_READ ||
		    role == BPF_SIMD_OPERAND_VREG_READ_WRITE)
			access->vector_read |= BIT(value);

		if (role == BPF_SIMD_OPERAND_VREG_WRITE ||
		    role == BPF_SIMD_OPERAND_VREG_READ_WRITE)
			access->vector_write |= BIT(value);

		return 0;

	case BPF_SIMD_OPERAND_SCALAR_READ:
		if (value < 0 || value >= BPF_REG_10)
			return -EINVAL;

		access->scalar_read |= BIT(value);
		return 0;

	case BPF_SIMD_OPERAND_MEM_PTR:
		if (value < 0 || value >= MAX_BPF_REG)
			return -EINVAL;

		access->scalar_read |= BIT(value);
		return 0;

	case BPF_SIMD_OPERAND_NONE:
	case BPF_SIMD_OPERAND_IMM8:
	case BPF_SIMD_OPERAND_MEM_OFFSET:
		return 0;

	default:
		return -EINVAL;
	}
}

/*
 * Derive register accesses from instruction metadata.
 *
 * Publish the result only after validating every operand.
 */
int bpf_simd_get_reg_access(const struct bpf_insn *insn,
			   struct bpf_simd_reg_access *access)
{
	const struct bpf_simd_insn_desc *desc;
	struct bpf_simd_reg_access tmp = {};
	int err;

	/*
	 * SIMD operands are described by the sub-opcode metadata.
	 * The BPF_SRC bit is reserved and must be zero.
	 */
	if (insn->code != (BPF_ALU64 | BPF_SIMD | BPF_K))
		return -EINVAL;

	desc = bpf_simd_get_desc(insn->imm);
	if (!desc)
		return -EINVAL;

	err = bpf_simd_account_operand(desc->dst_role,
				       insn->dst_reg, &tmp);
	if (err)
		return err;

	err = bpf_simd_account_operand(desc->src_role,
				       insn->src_reg, &tmp);
	if (err)
		return err;

	err = bpf_simd_account_operand(desc->off_role,
				       insn->off, &tmp);
	if (err)
		return err;

	*access = tmp;
	return 0;
}
