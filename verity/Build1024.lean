-- SPDX-License-Identifier: MIT
-- Copyright (C) 2026 - ZKNOX
import Check1024

/-! lean --run Build1024.lean <directory>: emits the two arithmetic kernels,
    compares them with the Verity word functions and writes forward1024.hex,
    inverse1024.hex, words1024.yul and report1024.txt. -/
def main (args : List String) : IO Unit := Check1024.main args
