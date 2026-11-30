/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Registration of the EnergyTracer tracepoints (qos_et.h). Only
 * registration here: with rte_trace_point_register.h included, a tracepoint
 * call records its field layout instead of emitting an event.
 */
#include <rte_trace_point_register.h>

#include "qos_et.h"

RTE_TRACE_POINT_REGISTER(qos_et_trace_rx, qos.et.rx)
RTE_TRACE_POINT_REGISTER(qos_et_trace_wt, qos.et.wt)
RTE_TRACE_POINT_REGISTER(qos_et_trace_mark, qos.et.mark)
