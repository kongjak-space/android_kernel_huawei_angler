/* Copyright (c) 2011-2015 PLUMgrid, http://plumgrid.com
 * Copyright (c) 2016 Facebook
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of version 2 of the GNU General Public
 * License as published by the Free Software Foundation.
 */
#include <linux/bpf.h>
#include <linux/filter.h>
#include "trace.h"

static const struct bpf_func_proto *tracing_func_proto(enum bpf_func_id id)
{
	switch (id) {
	case BPF_FUNC_map_lookup_elem:
		return &bpf_map_lookup_elem_proto;
	case BPF_FUNC_map_update_elem:
		return &bpf_map_update_elem_proto;
	case BPF_FUNC_map_delete_elem:
		return &bpf_map_delete_elem_proto;
	case BPF_FUNC_ktime_get_ns:
		return &bpf_ktime_get_ns_proto;
	case BPF_FUNC_get_smp_processor_id:
		return &bpf_get_smp_processor_id_proto;
	case BPF_FUNC_get_current_pid_tgid:
		return &bpf_get_current_pid_tgid_proto;
	case BPF_FUNC_get_current_uid_gid:
		return &bpf_get_current_uid_gid_proto;
	default:
		return NULL;
	}
}

static bool tp_prog_is_valid_access(int off, int size, enum bpf_access_type type,
				    enum bpf_reg_type *reg_type)
{
	/* Generated perf trace records expose only their fixed fields. The
	 * individual event's upper bound is enforced again when attaching.
	 */
	return type == BPF_READ && off >= (int)sizeof(struct trace_entry) &&
	       off <= PERF_MAX_TRACE_SIZE - size && IS_ALIGNED(off, size);
}

static struct bpf_verifier_ops tracepoint_prog_ops = {
	.get_func_proto = tracing_func_proto,
	.is_valid_access = tp_prog_is_valid_access,
};

static struct bpf_prog_type_list tracepoint_tl = {
	.type = BPF_PROG_TYPE_TRACEPOINT,
	.ops = &tracepoint_prog_ops,
};

static int __init register_tracepoint_prog_ops(void)
{
	bpf_register_prog_type(&tracepoint_tl);
	return 0;
}
late_initcall(register_tracepoint_prog_ops);

#define BPF_TRACE_MAX_PROGS 64

/* Both perf attachment and trace event teardown serialize on event_mutex. */
int perf_event_attach_bpf_prog(struct perf_event *event, struct bpf_prog *prog)
{
	struct ftrace_event_call *call = event->tp_event;
	struct bpf_prog_array *old_array, *new_array;
	int ret = -EEXIST;

	mutex_lock(&event_mutex);
	if (event->trace_prog)
		goto unlock;

	old_array = rcu_dereference_protected(call->prog_array,
					      lockdep_is_held(&event_mutex));
	ret = bpf_prog_array_copy(old_array, NULL, prog, BPF_TRACE_MAX_PROGS,
				  &new_array);
	if (ret)
		goto unlock;

	event->trace_prog = prog;
	rcu_assign_pointer(call->prog_array, new_array);
	bpf_prog_array_free(old_array);

unlock:
	mutex_unlock(&event_mutex);
	return ret;
}

void perf_event_detach_bpf_prog(struct perf_event *event)
{
	struct bpf_prog_array *old_array, *new_array;
	struct ftrace_event_call *call = event->tp_event;
	struct bpf_prog *prog = event->trace_prog;

	if (!prog)
		return;

	old_array = rcu_dereference_protected(call->prog_array,
					      lockdep_is_held(&event_mutex));
	if (bpf_prog_array_copy(old_array, prog, NULL, 0, &new_array)) {
		bpf_prog_array_delete_safe(old_array, prog);
	} else {
		rcu_assign_pointer(call->prog_array, new_array);
		bpf_prog_array_free(old_array);
	}

	event->trace_prog = NULL;
	bpf_prog_put(prog);
}

bool notrace perf_trace_bpf_filter(struct ftrace_event_call *call,
				  void *entry, int rctx)
{
	struct bpf_prog_array *array;
	struct bpf_prog **slot, *prog;
	bool keep = true;

	/* The map helpers on this kernel cannot take their locks in NMI. */
	if (in_nmi())
		return true;

	/* Tracepoint sched-RCU pins this CPU; updates must also be IRQ-safe. */
	if (unlikely(this_cpu_inc_return(bpf_prog_active) != 1)) {
		keep = false;
		goto out;
	}

	rcu_read_lock();
	array = rcu_dereference(call->prog_array);
	if (array)
		for (slot = array->progs; (prog = READ_ONCE(*slot)); slot++)
			keep &= !!BPF_PROG_RUN(prog, entry);
	rcu_read_unlock();
out:
	this_cpu_dec(bpf_prog_active);
	if (!keep)
		perf_swevent_put_recursion_context(rctx);
	return keep;
}
EXPORT_SYMBOL_GPL(perf_trace_bpf_filter);
