/* Copyright (c) 2011-2015 PLUMgrid, http://plumgrid.com
 * Copyright (c) 2016 Facebook
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of version 2 of the GNU General Public
 * License as published by the Free Software Foundation.
 */
#include <linux/bpf.h>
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
