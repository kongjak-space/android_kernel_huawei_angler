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

#include <linux/cpu.h>
#include <linux/cpufreq.h>
#include <linux/cpufreq_times.h>
#include <linux/jiffies.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/threads.h>

static DEFINE_SPINLOCK(task_time_in_state_lock); /* task->time_in_state */

/**
 * struct cpu_freqs - per-cpu frequency information
 * @offset: start of these freqs' stats in task time_in_state array
 * @max_state: number of entries in freq_table
 * @last_index: index in freq_table of last frequency switched to
 * @freq_table: list of available frequencies
 */
struct cpu_freqs {
	unsigned int cpu;
	unsigned int offset;
	unsigned int max_state;
	int last_index;
	unsigned int freq_table[0];
};

static struct cpu_freqs *all_freqs[NR_CPUS];

static unsigned int next_offset;

/* Lock order: tasklist_lock, then task_time_in_state_lock. */
static int resize_times(u64 **times, unsigned int *count, unsigned int size)
{
	u64 *new;

	if (*count >= size)
		return 0;
	new = kcalloc(size, sizeof(*new), GFP_ATOMIC);
	if (!new)
		return -ENOMEM;
	if (*count)
		memcpy(new, *times, *count * sizeof(*new));
	kfree(*times);
	*times = new;
	*count = size;
	return 0;
}

/* Called with tasklist_lock held, before publishing the new task. */
int cpufreq_task_times_alloc(struct task_struct *p)
{
	unsigned long flags;
	int ret;

	spin_lock_irqsave(&task_time_in_state_lock, flags);
	ret = resize_times(&p->time_in_state, &p->freq_max_state, next_offset);
	spin_unlock_irqrestore(&task_time_in_state_lock, flags);
	return ret;
}

void cpufreq_task_times_exit(struct task_struct *p)
{
	kfree(p->time_in_state);
}

int proc_time_in_state_show(struct seq_file *m, struct pid_namespace *ns,
	struct pid *pid, struct task_struct *p)
{
	unsigned int cpu, i;
	u64 cputime;
	unsigned long flags;
	struct cpu_freqs *freqs;

	spin_lock_irqsave(&task_time_in_state_lock, flags);
	for_each_possible_cpu(cpu) {
		freqs = all_freqs[cpu];
		if (!freqs || cpu != freqs->cpu)
			continue;

		seq_printf(m, "cpu%u\n", cpu);
		if (m->count == m->size)
			goto out;
		for (i = 0; i < freqs->max_state; i++) {
			if (freqs->freq_table[i] == CPUFREQ_ENTRY_INVALID)
				continue;
			cputime = 0;
			if (freqs->offset + i < p->freq_max_state)
				cputime = p->time_in_state[freqs->offset + i];
			seq_printf(m, "%u %llu\n", freqs->freq_table[i],
				   (unsigned long long)nsec_to_clock_t(cputime));
			if (m->count == m->size)
				goto out;
		}
	}
out:
	spin_unlock_irqrestore(&task_time_in_state_lock, flags);
	return 0;
}

void cpufreq_acct_update_time(struct task_struct *p, u64 delta_ns)
{
	unsigned long flags;
	unsigned int state;
	struct cpu_freqs *freqs;

	if (!delta_ns || is_idle_task(p))
		return;

	spin_lock_irqsave(&task_time_in_state_lock, flags);
	freqs = all_freqs[task_cpu(p)];
	if (freqs && freqs->last_index >= 0) {
		state = freqs->offset + freqs->last_index;
		if (state < p->freq_max_state)
			p->time_in_state[state] += delta_ns;
	}
	spin_unlock_irqrestore(&task_time_in_state_lock, flags);
}

static int cpufreq_times_get_index(struct cpu_freqs *freqs, unsigned int freq)
{
	unsigned int i;

	for (i = 0; i < freqs->max_state; i++)
		if (freqs->freq_table[i] == freq)
			return i;
	return -1;
}

int cpufreq_times_create_policy(struct cpufreq_policy *policy)
{
	unsigned int cpu, i, count = 0, size;
	struct cpufreq_frequency_table *table;
	struct cpu_freqs *freqs, *pos;
	struct task_struct *g, *p;
	cpumask_t related_cpus;
	unsigned long flags;
	int ret = 0;

	table = cpufreq_frequency_get_table(policy->cpu);
	if (!table)
		return -EINVAL;
	for (i = 0; table[i].frequency != CPUFREQ_TABLE_END; i++)
		if (table[i].frequency != CPUFREQ_ENTRY_INVALID)
			count++;
	if (!count)
		return -EINVAL;
	freqs = kzalloc(sizeof(*freqs) + sizeof(freqs->freq_table[0]) * count,
			GFP_KERNEL);
	if (!freqs)
		return -ENOMEM;
	for (i = 0; table[i].frequency != CPUFREQ_TABLE_END; i++)
		if (table[i].frequency != CPUFREQ_ENTRY_INVALID &&
		    cpufreq_times_get_index(freqs, table[i].frequency) < 0)
			freqs->freq_table[freqs->max_state++] = table[i].frequency;

	cpumask_and(&related_cpus, policy->related_cpus, cpu_possible_mask);
	if (!cpumask_test_cpu(policy->cpu, &related_cpus)) {
		kfree(freqs);
		return -EINVAL;
	}
	freqs->cpu = cpumask_first(&related_cpus);

	write_lock_irqsave(&tasklist_lock, flags);
	spin_lock(&task_time_in_state_lock);
	pos = all_freqs[policy->cpu];
	if (pos) {
		/* Hotplug must not renumber previously accumulated counters. */
		if (pos->max_state != freqs->max_state ||
		    memcmp(pos->freq_table, freqs->freq_table,
			   pos->max_state * sizeof(*pos->freq_table))) {
			ret = -EINVAL;
			goto out;
		}
		for_each_possible_cpu(cpu) {
			if ((all_freqs[cpu] == pos) !=
			    cpumask_test_cpu(cpu, &related_cpus)) {
				ret = -EINVAL;
				goto out;
			}
		}
		pos->last_index = cpufreq_times_get_index(pos, policy->cur);
		goto out;
	}
	if (freqs->max_state > UINT_MAX - next_offset) {
		ret = -EOVERFLOW;
		goto out;
	}
	for_each_cpu(cpu, &related_cpus) {
		if (all_freqs[cpu]) {
			ret = -EINVAL;
			goto out;
		}
	}

	freqs->offset = next_offset;
	size = next_offset + freqs->max_state;
	do_each_thread(g, p) {
		ret = resize_times(&p->time_in_state, &p->freq_max_state, size);
		if (ret)
			goto out;
	} while_each_thread(g, p);

	freqs->last_index = cpufreq_times_get_index(freqs, policy->cur);
	next_offset = size;
	for_each_cpu(cpu, &related_cpus)
		all_freqs[cpu] = freqs;
	freqs = NULL;
out:
	spin_unlock(&task_time_in_state_lock);
	write_unlock_irqrestore(&tasklist_lock, flags);
	kfree(freqs);
	return ret;
}

void cpufreq_times_record_transition(unsigned int cpu, unsigned int freq)
{
	struct cpu_freqs *freqs;
	unsigned long flags;

	spin_lock_irqsave(&task_time_in_state_lock, flags);
	freqs = all_freqs[cpu];
	if (freqs)
		freqs->last_index = cpufreq_times_get_index(freqs, freq);
	spin_unlock_irqrestore(&task_time_in_state_lock, flags);
}

void cpufreq_times_remove_policy(struct cpufreq_policy *policy)
{
	unsigned long flags;

	spin_lock_irqsave(&task_time_in_state_lock, flags);
	if (all_freqs[policy->cpu])
		all_freqs[policy->cpu]->last_index = -1;
	spin_unlock_irqrestore(&task_time_in_state_lock, flags);
}
