/- SPDX-License-Identifier: MIT
   The pins. The jump destinations that the theorems ask of the world are the valid ones of the EVM (the check of Falcon1024/Jd.lean), and the
   code of each kernel is the one that the contract asks for: its length and its Keccak-256 are the constants of
   src/ZKNOX_falcon1024_verity_kernels.sol. -/
import Falcon1024v.V.Final
import Falcon1024.Jd
import Falcon1024v.HashH
import Falcon1024v.HashF
import Falcon1024v.HashI
set_option autoImplicit false
set_option maxRecDepth 100000

namespace Falcon1024v
open Falcon1024 (jumpsOK)
open Falcon512.KH (keccak256)

theorem jd_verifier : jumpsOK V.N V.size V.J = true := by decide +kernel
theorem jd_point : jumpsOK H.helperN H.helperLen H.sJds = true := by decide +kernel
theorem jd_forward : jumpsOK F.N F.size F.J = true := by decide +kernel
theorem jd_inverse : jumpsOK I.N I.size I.J = true := by decide +kernel

/-- The hash that `verify` and the constructor compare with that of the account h2p is that of the code of the hash-to-point kernel. -/
theorem pin_point : V.HASH = keccak256 ((List.range H.helperLen).map H.helperByte) ∧ H.helperLen = 14308 := ⟨KH.H.hash_code.symm, rfl⟩

/-- The constructor creates the forward kernel only from bytes of this length and with this hash. -/
theorem pin_forward : keccak256 ((List.range F.size).map (MLDSA.KS.H4.natCode F.N F.size)) = 0xb53cdc2fbcffaf7ef9be9f8d520f7bcefadac3064811410678316d772c38ee7c ∧ F.size = 20577 :=
  ⟨KH.F.hash_code, rfl⟩

/-- The same for the inverse kernel. -/
theorem pin_inverse : keccak256 ((List.range I.size).map (MLDSA.KS.H4.natCode I.N I.size)) = 0x8d25718ce024b722e403d7272ea3f513a42223e09fa05d55b8a169d7f02ad092 ∧ I.size = 20136 :=
  ⟨KH.I.hash_code, rfl⟩

end Falcon1024v
