/* SPDX-License-Identifier: GPL-2.0-only */

#include <kunit/test.h>
#include <linux/bpf.h>
#include <linux/bpf_simd.h>
#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/limits.h>

static void simd_desc_lookup_test(struct kunit *test)
{
	const struct bpf_simd_insn_desc *desc;
	int i;

	for (i = 1; i <= 13; i++) {
		desc = bpf_simd_get_desc(i);

		KUNIT_ASSERT_NOT_NULL(test, desc);
		KUNIT_EXPECT_NOT_NULL(test, desc->name);
	}
}

static void simd_desc_invalid_opcode_test(struct kunit *test)
{
	const s32 invalid[] = {
		-1,
		0,
		14,
		15,
		255,
		256,
		257,
		INT_MIN,
		INT_MAX,
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(invalid); i++)
		KUNIT_EXPECT_NULL(test,
			bpf_simd_get_desc(invalid[i]));
}

static void simd_desc_capability_test(struct kunit *test)
{
	const struct bpf_simd_insn_desc *desc;
	u64 expected;
	int i;

	for (i = 1; i <= 13; i++) {
		desc = bpf_simd_get_desc(i);
		KUNIT_ASSERT_NOT_NULL(test, desc);

		expected = BPF_SIMD_CAP_BASE;

		if (i == BPF_SIMD_OP_MADD52_LO)
			expected |= BPF_SIMD_CAP_MADD52;

		KUNIT_EXPECT_EQ(test,
				desc->required_caps, expected);
	}
}

static void simd_desc_memory_test(struct kunit *test)
{
	const struct bpf_simd_insn_desc *desc;
	int i;

	for (i = 1; i <= 13; i++) {
		desc = bpf_simd_get_desc(i);
		KUNIT_ASSERT_NOT_NULL(test, desc);

		switch (i) {
		case BPF_SIMD_OP_LOAD:
			KUNIT_EXPECT_EQ(test, desc->mem_effect,
					(u8)BPF_SIMD_MEM_READ);
			KUNIT_EXPECT_EQ(test, desc->mem_size,
					(u8)64);
			break;

		case BPF_SIMD_OP_STORE:
			KUNIT_EXPECT_EQ(test, desc->mem_effect,
					(u8)BPF_SIMD_MEM_WRITE);
			KUNIT_EXPECT_EQ(test, desc->mem_size,
					(u8)64);
			break;

		default:
			KUNIT_EXPECT_EQ(test, desc->mem_effect,
					(u8)BPF_SIMD_MEM_NONE);
			KUNIT_EXPECT_EQ(test, desc->mem_size,
					(u8)0);
			break;
		}
	}
}

static void simd_desc_masks_test(struct kunit *test)
{
	static const struct {
		s32 op;
		u16 vr;
		u16 vw;
		u16 sr;
	} cases[] = {
		{ BPF_SIMD_OP_ADD32,           0xA, 0x8, 0x0 },
		{ BPF_SIMD_OP_MUL64,           0xA, 0x8, 0x0 },
		{ BPF_SIMD_OP_SHUFFLE32_GROUP4, 0x2, 0x8, 0x0 },
		{ BPF_SIMD_OP_XOR,             0xA, 0x8, 0x0 },
		{ BPF_SIMD_OP_LOAD,            0x0, 0x8, 0x2 },
		{ BPF_SIMD_OP_STORE,           0x2, 0x0, 0x8 },
		{ BPF_SIMD_OP_ROL64,           0x2, 0x8, 0x0 },
		{ BPF_SIMD_OP_MADD52_LO,       0xE, 0x8, 0x0 },
		{ BPF_SIMD_OP_ADD64,           0xA, 0x8, 0x0 },
		{ BPF_SIMD_OP_BROADCAST32,     0x0, 0x8, 0x2 },
		{ BPF_SIMD_OP_BROADCAST64,     0x0, 0x8, 0x2 },
		{ BPF_SIMD_OP_MOV,             0x2, 0x8, 0x0 },
		{ BPF_SIMD_OP_MUL64_3,         0x6, 0x8, 0x0 },
		{ BPF_SIMD_OP_AND,             0xA, 0x8, 0x0 },
	};

	struct bpf_simd_reg_access access;
	struct bpf_insn insn = {
		.code = BPF_ALU64 | BPF_SIMD,
		.dst_reg = 3,
		.src_reg = 1,
		.off = 2,
	};
	int err;
	int i;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		insn.imm = cases[i].op;

		err = bpf_simd_get_reg_access(&insn, &access);

		KUNIT_ASSERT_EQ(test, err, 0);

		KUNIT_EXPECT_EQ(test, access.vector_read,
				cases[i].vr);
		KUNIT_EXPECT_EQ(test, access.vector_write,
				cases[i].vw);
		KUNIT_EXPECT_EQ(test, access.scalar_read,
				cases[i].sr);
	}
}

static void simd_desc_register_boundary_test(struct kunit *test)
{
	struct bpf_simd_reg_access access;
	struct bpf_insn insn = {
		.code = BPF_ALU64 | BPF_SIMD,
		.dst_reg = 15,
		.src_reg = 0,
		.off = 15,
		.imm = BPF_SIMD_OP_MUL64_3,
	};

	KUNIT_ASSERT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), 0);

	KUNIT_EXPECT_EQ(test, access.vector_read,
			(u16)0x8001);
	KUNIT_EXPECT_EQ(test, access.vector_write,
			(u16)0x8000);

	insn.off = -1;

	KUNIT_EXPECT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), -EINVAL);

	insn.off = 16;

	KUNIT_EXPECT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), -EINVAL);
}

static void simd_desc_scalar_boundary_test(struct kunit *test)
{
	struct bpf_simd_reg_access access;
	struct bpf_insn insn = {
		.code = BPF_ALU64 | BPF_SIMD,
		.dst_reg = 15,
		.src_reg = 9,
		.imm = BPF_SIMD_OP_BROADCAST32,
	};

	/* R9 is a valid scalar broadcast source. */
	KUNIT_ASSERT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), 0);

	KUNIT_EXPECT_EQ(test, access.scalar_read,
			(u16)0x0200);

	/* R10 cannot be used as a scalar broadcast source. */
	insn.src_reg = 10;

	KUNIT_EXPECT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), -EINVAL);

	/* R10 can be used as a memory pointer. */
	insn.imm = BPF_SIMD_OP_LOAD;

	KUNIT_ASSERT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), 0);

	KUNIT_EXPECT_EQ(test, access.scalar_read,
			(u16)0x0400);

	/* R11 and V15 are not valid scalar pointer indices. */
	insn.src_reg = 11;

	KUNIT_EXPECT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), -EINVAL);

	insn.src_reg = 15;

	KUNIT_EXPECT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), -EINVAL);

	/* Check the STORE pointer operand as well. */
	insn.imm = BPF_SIMD_OP_STORE;
	insn.dst_reg = 10;

	KUNIT_ASSERT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), 0);

	KUNIT_EXPECT_EQ(test, access.scalar_read,
			(u16)0x0400);
	KUNIT_EXPECT_EQ(test, access.vector_read,
			(u16)0x8000);

	insn.dst_reg = 11;

	KUNIT_EXPECT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), -EINVAL);
}

static void simd_desc_aliasing_test(struct kunit *test)
{
	struct bpf_simd_reg_access access;
	struct bpf_insn insn = {
		.code = BPF_ALU64 | BPF_SIMD,
		.dst_reg = 3,
		.src_reg = 3,
		.off = 3,
		.imm = BPF_SIMD_OP_MUL64_3,
	};

	KUNIT_ASSERT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), 0);

	KUNIT_EXPECT_EQ(test, access.vector_read,
			(u16)0x0008);

	KUNIT_EXPECT_EQ(test, access.vector_write,
			(u16)0x0008);

	KUNIT_EXPECT_EQ(test, access.scalar_read,
			(u16)0);
}

static void simd_desc_error_output_test(struct kunit *test)
{
	struct bpf_simd_reg_access access = {
		.vector_read  = 0xAAAA,
		.vector_write = 0xBBBB,
		.scalar_read  = 0xCCCC,
	};

	struct bpf_insn insn = {
		.code = BPF_ALU64 | BPF_SIMD,
		.dst_reg = 3,
		.src_reg = 1,
		.off = -1,
		.imm = BPF_SIMD_OP_MUL64_3,
	};

	KUNIT_EXPECT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), -EINVAL);

	KUNIT_EXPECT_EQ(test, access.vector_read,
			(u16)0xAAAA);

	KUNIT_EXPECT_EQ(test, access.vector_write,
			(u16)0xBBBB);

	KUNIT_EXPECT_EQ(test, access.scalar_read,
			(u16)0xCCCC);
}

static void simd_desc_non_simd_test(struct kunit *test)
{
	struct bpf_simd_reg_access access = {};
	struct bpf_insn insn = {
		.code = BPF_ALU64 | BPF_ADD | BPF_X,
		.dst_reg = 3,
		.src_reg = 1,
		.imm = BPF_SIMD_OP_ADD32,
	};

	KUNIT_EXPECT_FALSE(test, bpf_is_simd_insn(&insn));

	KUNIT_EXPECT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), -EINVAL);
}

static void simd_desc_truncation_test(struct kunit *test)
{
	struct bpf_simd_reg_access access = {};
	struct bpf_insn insn = {
		.code = BPF_ALU64 | BPF_SIMD,
		.dst_reg = 3,
		.src_reg = 1,
		.imm = 257,
	};

	/*
	 * 257 would alias ADD32 if truncated to u8.
	 * The full signed 32-bit sub-opcode must be rejected.
	 */
	KUNIT_EXPECT_EQ(test,
		bpf_simd_get_reg_access(&insn, &access), -EINVAL);
}

static struct kunit_case bpf_simd_test_cases[] = {
	KUNIT_CASE(simd_desc_lookup_test),
	KUNIT_CASE(simd_desc_invalid_opcode_test),
	KUNIT_CASE(simd_desc_capability_test),
	KUNIT_CASE(simd_desc_memory_test),
	KUNIT_CASE(simd_desc_masks_test),
	KUNIT_CASE(simd_desc_register_boundary_test),
	KUNIT_CASE(simd_desc_scalar_boundary_test),
	KUNIT_CASE(simd_desc_aliasing_test),
	KUNIT_CASE(simd_desc_error_output_test),
	KUNIT_CASE(simd_desc_non_simd_test),
	KUNIT_CASE(simd_desc_truncation_test),
	{}
};

static struct kunit_suite bpf_simd_test_suite = {
	.name = "bpf-simd-descriptor",
	.test_cases = bpf_simd_test_cases,
};

kunit_test_suite(bpf_simd_test_suite);
