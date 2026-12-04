/* SPDX-License-Identifier: GPL-2.0 */

#include <linux/bpf_simd_context.h>
#include <linux/fpu.h>
#include <linux/export.h>
#include <linux/bug.h>

DEFINE_PER_CPU(struct bpf_simd_context, bpf_simd_ctx);
EXPORT_PER_CPU_SYMBOL_GPL(bpf_simd_ctx);

bool bpf_simd_scope_enter(const struct napi_struct *napi)
{
	struct bpf_simd_context *ctx;

	if (!napi || !bpf_simd_context_eligible())
		return false;

	ctx = this_cpu_ptr(&bpf_simd_ctx);

	if (unlikely(ctx->scope || ctx->active ||
		     ctx->executing))
		return false;

	ctx->scope = napi;
	ctx->active = false;
	ctx->executing = false;

	return true;
}

bool bpf_simd_exec_enter_slow(void)
{
	struct bpf_simd_context *ctx;

	if (!bpf_simd_context_eligible())
		return false;

	ctx = this_cpu_ptr(&bpf_simd_ctx);

	if (!ctx->scope || ctx->active || ctx->executing)
		return false;

	/* Never acquire FPU ownership recursively. */
	if (!irq_fpu_usable())
		return false;

	kernel_fpu_begin();

	ctx->active = true;
	ctx->executing = true;

	return true;
}
EXPORT_SYMBOL_GPL(bpf_simd_exec_enter_slow);

#ifdef CONFIG_BPF_SIMD_PER_INVOCATION
void bpf_simd_exec_exit_per_invocation(void)
{
	struct bpf_simd_context *ctx;

	ctx = this_cpu_ptr(&bpf_simd_ctx);

	if (WARN_ON_ONCE(!ctx->scope ||
			 !ctx->active ||
			 !ctx->executing))
		return;

	ctx->executing = false;
	ctx->active = false;

	kernel_fpu_end();
}
EXPORT_SYMBOL_GPL(bpf_simd_exec_exit_per_invocation);
#endif


void bpf_simd_scope_exit(const struct napi_struct *napi)
{
	struct bpf_simd_context *ctx;
	bool active;

	if (WARN_ON_ONCE(!bpf_simd_context_eligible()))
		return;

	ctx = this_cpu_ptr(&bpf_simd_ctx);

	if (WARN_ON_ONCE(ctx->scope != napi))
		return;

	WARN_ON_ONCE(ctx->executing);

	active = ctx->active;

	ctx->scope = NULL;
	ctx->active = false;
	ctx->executing = false;

	if (active)
		kernel_fpu_end();
}
