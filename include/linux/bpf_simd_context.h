/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_BPF_SIMD_CONTEXT_H
#define _LINUX_BPF_SIMD_CONTEXT_H

#include <linux/types.h>
#include <linux/percpu.h>
#include <linux/preempt.h>
#include <linux/irqflags.h>

struct napi_struct;

#ifdef CONFIG_BPF_SIMD_CONTEXT

struct bpf_simd_context {
	const struct napi_struct *scope;
	bool active;
	bool executing;
};

DECLARE_PER_CPU(struct bpf_simd_context, bpf_simd_ctx);

bool bpf_simd_scope_enter(const struct napi_struct *napi);
void bpf_simd_scope_exit(const struct napi_struct *napi);

bool bpf_simd_exec_enter_slow(void);

static __always_inline bool bpf_simd_context_eligible(void)
{
	return in_serving_softirq() &&
	       !in_hardirq() &&
	       !in_nmi() &&
	       !irqs_disabled();
}

static __always_inline bool bpf_simd_exec_enter(void)
{
	struct bpf_simd_context *ctx;

	if (unlikely(!bpf_simd_context_eligible()))
		return false;

	ctx = this_cpu_ptr(&bpf_simd_ctx);

	if (unlikely(!ctx->scope || ctx->executing))
		return false;

	if (unlikely(!ctx->active))
		return bpf_simd_exec_enter_slow();

	ctx->executing = true;
	return true;
}

#ifdef CONFIG_BPF_SIMD_PER_INVOCATION
void bpf_simd_exec_exit_per_invocation(void);
#endif

static __always_inline void bpf_simd_exec_exit(void)
{
#ifdef CONFIG_BPF_SIMD_PER_INVOCATION
	bpf_simd_exec_exit_per_invocation();
#else
	this_cpu_ptr(&bpf_simd_ctx)->executing = false;
#endif
}

#else

static inline bool
bpf_simd_scope_enter(const struct napi_struct *napi)
{
	return false;
}

static inline void
bpf_simd_scope_exit(const struct napi_struct *napi)
{
}

static inline bool bpf_simd_exec_enter(void)
{
	return false;
}

static inline void bpf_simd_exec_exit(void)
{
}

#endif /* CONFIG_BPF_SIMD_CONTEXT */

#endif /* _LINUX_BPF_SIMD_CONTEXT_H */
