/- SPDX-License-Identifier: MIT
   What the two helpers of Falcon have in common around the 800 bytes of a state. -/
import H4.Link
import MLDSA.KS.Helper.Perm
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4
open MLDSA.KS.Host (keccakF keccakF_lt encState encState_length encState_lt)

theorem cd_of {E : Env3} {K : List Nat} (h : Cd E K) : E.toEnv.cd = Q.cdOfL K := by
  funext x
  have := h.byte x
  show _ = UInt8.ofNat _
  rw [← this]; exact (UInt8.ofNat_toNat).symm

/-- The account at `a` answers the permutation of Keccak to the 800 bytes of a state. -/
def PermAt (E : Env3) (a : Nat) : Prop := ∀ S : Nat → Nat, (∀ i, S i < 2^64) → E.toEnv.call a (encState S) = some (encState (keccakF S))

/-- The first byte of the calldata is the high byte of its first word. -/
theorem cd0 (cd : Nat → UInt8) : wshr 248 (cdword cd 0) = (cd 0).toNat := by
  have h := H4.wordAt_testBit (fun a => (cd a).toNat) (fun x => UInt8.toNat_lt _) 0
  have hb : (cd 0).toNat < 2^8 := UInt8.toNat_lt _
  apply Nat.eq_of_testBit_eq
  intro q
  rw [wshr, if_pos (by decide), ← Nat.shiftRight_eq_div_pow, Nat.testBit_shiftRight]
  by_cases hq : q < 8
  · have := h (248 + q) (by omega)
    show (wordAt _ 0).testBit _ = _
    rw [this, show 0 + 31 - (248 + q) / 8 = 0 by omega, show (248 + q) % 8 = q by omega]
  · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hb (Nat.pow_le_pow_right (by decide) (by omega))),
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (Dec.cdword_lt cd 0) (Nat.pow_le_pow_right (by decide) (by omega)))]

theorem cd0_enc (S : Nat → Nat) (cd : Nat → UInt8) (hS : ∀ i, S i < 2^64) (h : cd = Q.cdOfL (encState S)) : wshr 248 (cdword cd 0) = 0 := by
  rw [cd0, h]
  show (UInt8.ofNat ((encState S).getD 0 0)).toNat = 0
  rw [Host.encState_getD S 0 (by decide)]
  have : S (0 / 32) / 256 ^ (31 - 0 % 32) = 0 := Nat.div_eq_of_lt (Nat.lt_of_lt_of_le (hS _) (by decide))
  unfold Dec.bt
  rw [if_pos (by decide), this]; rfl

end Falcon4x
