/* drivers/cpufreq/cpufreq_times.c
 *
 * Copyright (C) 2018 Google, Inc.
 *
 * This software is licensed under the terms of the GNU General Public
 * License version 2, as published by the Free Software Foundation, and
 * may be copied, distributed, and modified under those terms.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 */

#ifndef _LINUX_CPUFREQ_TIMES_H
#define _LINUX_CPUFREQ_TIMES_H

#include <linux/cpufreq.h>
#include <linux/uidgid.h>

struct pid;
struct pid_namespace;
struct seq_file;
struct task_struct;

#ifdef CONFIG_CPU_FREQ_TIMES
int cpufreq_task_times_alloc(struct task_struct *p);
void cpufreq_task_times_exit(struct task_struct *p);
int proc_time_in_state_show(struct seq_file *m, struct pid_namespace *ns,
			    struct pid *pid, struct task_struct *p);
void cpufreq_acct_update_time(struct task_struct *p, u64 delta_ns);
int cpufreq_times_create_policy(struct cpufreq_policy *policy);
void cpufreq_times_record_transition(unsigned int cpu, unsigned int freq);
void cpufreq_times_remove_policy(struct cpufreq_policy *policy);
int cpufreq_times_register_uid(kuid_t uid);
void cpufreq_times_free_uid(kuid_t uid);
void cpufreq_task_times_remove_uids(uid_t first, uid_t last);
#else
static inline int cpufreq_task_times_alloc(struct task_struct *p) { return 0; }
static inline void cpufreq_task_times_exit(struct task_struct *p) {}
static inline void cpufreq_acct_update_time(struct task_struct *p, u64 ns) {}
static inline int cpufreq_times_create_policy(struct cpufreq_policy *policy)
{
	return 0;
}
static inline void cpufreq_times_record_transition(unsigned int cpu,
						   unsigned int freq) {}
static inline void cpufreq_times_remove_policy(struct cpufreq_policy *p) {}
static inline int cpufreq_times_register_uid(kuid_t uid) { return 0; }
static inline void cpufreq_times_free_uid(kuid_t uid) {}
static inline void cpufreq_task_times_remove_uids(uid_t first, uid_t last) {}
#endif /* CONFIG_CPU_FREQ_TIMES */
#endif /* _LINUX_CPUFREQ_TIMES_H */
