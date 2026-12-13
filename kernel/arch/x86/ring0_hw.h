/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVMAI_RING0_HW_H
#define KVMAI_RING0_HW_H

#include <linux/types.h>
#include <linux/seq_file.h>
#include "uapi/gate_uapi.h"

struct kvmai_session;

void kvmai_percpu_eval_inc(void);
void kvmai_percpu_eval_add(u64 delta);
void kvmai_percpu_eval_reset(void);

void kvmai_query_ring0_hw(struct kvmai_session *s, struct dg_ring0_hw_info *hw);
void kvmai_format_ring0_hw(struct seq_file *m);

#endif /* KVMAI_RING0_HW_H */
