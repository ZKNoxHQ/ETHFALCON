#!/usr/bin/env python3
# sched512.py -- the n = 512 instance of the exact lane-bound analysis (pythonref/sched.py),
# used by gen_ntt8.py (emission) and model_ntt8.py (replay).
#
#   python3 pythonref/sched512.py            prints the schedules
#   python3 pythonref/sched512.py --search   reruns the reduction placement search
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sched import BLIM, LANE, QINV, R, Infeasible, Sched, barrett_max, ceil_q, q, redc_max  # noqa: E402, F401

S = Sched(512)
N = S.N
FW, INV, FWM, INVM = S.FW, S.INV, S.FWM, S.INVM
ZETA, ZETAM = S.ZETA, S.ZETAM
N6INV = NAINV = S.NAINV
NINV = S.NINV
CNR, DNR, CPL = S.CNR, S.DNR, S.CPL
PROD_PRE, PROD_RED = S.PROD_PRE, S.PROD_RED
apply, analyze, spec_product, schedules = S.apply, S.analyze, S.spec_product, S.schedules

if __name__ == "__main__":
    S.main(sys.argv)
