#!/usr/bin/env python3
# sched1024.py -- the n = 1024 instance of the exact lane-bound analysis (pythonref/sched.py),
# used by gen_ntt1024.py (emission), model_ntt1024.py (replay) and gen_falcon_vectors.py.
#
#   python3 pythonref/sched1024.py            prints the three schedules
#   python3 pythonref/sched1024.py --search   reruns the reduction placement search (minutes)
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sched import BLIM, LANE, QINV, R, Infeasible, Sched, barrett_max, ceil_q, q, redc_max  # noqa: E402, F401

S = Sched(1024)
N = S.N
NINV = S.NINV
FW, INV, FWM, INVM = S.FW, S.INV, S.FWM, S.INVM
CN, DN = S.CN, S.DN
ZETA, ZETAM = S.ZETA, S.ZETAM
N7INV = S.NAINV
CNR, DNR, CPL = S.CNR, S.DNR, S.CPL
FW_ALIGNED, INV_LAYERS, PROD_INV_LAYERS = S.FW_ALIGNED, S.INV_LAYERS, S.PROD_INV_LAYERS
NTT_BARS, INTT_PRE, INTT_RED, PROD_PRE, PROD_RED = S.NTT_BARS, S.INTT_PRE, S.INTT_RED, S.PROD_PRE, S.PROD_RED
apply, analyze = S.apply, S.analyze
spec_ntt, spec_intt, spec_product, schedules, reduction_cost = S.spec_ntt, S.spec_intt, S.spec_product, S.schedules, S.reduction_cost

if __name__ == "__main__":
    S.main(sys.argv)
