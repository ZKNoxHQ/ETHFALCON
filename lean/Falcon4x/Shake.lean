/- SPDX-License-Identifier: MIT
   The stream of the specification is SHAKE256 of the base model of ETHDILITHIUM (FIPS 202), and a form on lists of it
   for the kernel and for the tests. -/
import Falcon4x.Xof
import H4.Spec
import MLDSA.KS.Host.ShakeLink
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.H4 MLDSA.KS.Host

theorem pw_comm (n : Nat) (S : H4.State) : pw n (keccakF S) = keccakF (pw n S) := by
  induction n with
  | zero => rfl
  | succ n ih => show keccakF (pw n (keccakF S)) = _; rw [ih]; rfl

theorem blocks_len (n : Nat) (S : Nat → Nat) : (Host.blocks keccakF n S).length = 136 * n := by
  induction n generalizing S with
  | zero => rfl
  | succ n ih => show (squeeze (keccakF S) 136 ++ blocks keccakF n (keccakF S)).length = _; rw [List.length_append, ih, Host.squeeze_length]; omega

theorem blocks_get : ∀ (n : Nat) (S : Nat → Nat) (x : Nat), x < 136 * n →
    (Host.blocks keccakF n S).getD x 0 = pw (x / 136 + 1) S (x % 136 / 8) / 256 ^ (x % 136 % 8) % 256
  | 0, _, _, h => by omega
  | n + 1, S, x, h => by
    show (squeeze (keccakF S) 136 ++ blocks keccakF n (keccakF S)).getD x 0 = _
    by_cases c : x < 136
    · rw [List.getD_eq_getElem?_getD, List.getElem?_append_left (by rw [Host.squeeze_length]; exact c), ← List.getD_eq_getElem?_getD, Host.squeeze_getD _ _ _ c,
        Nat.div_eq_of_lt c, Nat.mod_eq_of_lt c]
      rfl
    · rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (by rw [Host.squeeze_length]; omega), ← List.getD_eq_getElem?_getD, Host.squeeze_length,
        blocks_get n _ _ (by omega), show (x - 136) % 136 = x % 136 by omega, show x / 136 = (x - 136) / 136 + 1 by omega]
      show pw _ (keccakF S) _ / _ % _ = _
      rw [pw_comm]
      rfl

/-- **Byte x of the stream is byte x of SHAKE256.** -/
theorem xof_shake256 (T : List UInt8) (n x : Nat) (h : x < 136 * (n + 1)) :
    Spec.xof (T.map UInt8.toNat) x = ((shake256 T (136 * (n + 1))).map UInt8.toNat).getD x 0 := by
  rw [shake256_tape]
  show _ = (squeeze (absorb keccakF (T.map UInt8.toNat)) 136 ++ blocks keccakF n (absorb keccakF (T.map UInt8.toNat))).getD x 0
  by_cases c : x < 136
  · rw [List.getD_eq_getElem?_getD, List.getElem?_append_left (by rw [Host.squeeze_length]; exact c), ← List.getD_eq_getElem?_getD, Host.squeeze_getD _ _ _ c]
    unfold Spec.xof
    rw [Nat.div_eq_of_lt c, Nat.mod_eq_of_lt c]
    rfl
  · rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (by rw [Host.squeeze_length]; omega), ← List.getD_eq_getElem?_getD, Host.squeeze_length,
      blocks_get n _ _ (by omega), show (x - 136) % 136 = x % 136 by omega, show (x - 136) / 136 + 1 = x / 136 by omega]
    rfl

/-- The first 136 (n + 1) bytes of the stream, on lists. -/
def xofL (n : Nat) (T : List Nat) : List Nat := tapeL keccakL (fun T => shakeL keccakL T 136) n T

theorem xofL_tape (n : Nat) (T : List Nat) : xofL n T = tapeN shakeK keccakF n T := by
  rw [show shakeK = fun T => shakeL keccakL T 136 from funext fun T => shakeP_list keccakL T 136]
  exact (tapeN_list keccakL _ n T).symm

theorem xofL_eq (T : List Nat) (n x : Nat) (h : x < 136 * (n + 1)) : Spec.xof T x = (xofL n T).getD x 0 := by
  rw [xofL_tape]
  show _ = (squeeze (absorb keccakF T) 136 ++ blocks keccakF n (absorb keccakF T)).getD x 0
  by_cases c : x < 136
  · rw [List.getD_eq_getElem?_getD, List.getElem?_append_left (by rw [Host.squeeze_length]; exact c), ← List.getD_eq_getElem?_getD, Host.squeeze_getD _ _ _ c]
    unfold Spec.xof
    rw [Nat.div_eq_of_lt c, Nat.mod_eq_of_lt c]
    rfl
  · rw [List.getD_eq_getElem?_getD, List.getElem?_append_right (by rw [Host.squeeze_length]; omega), ← List.getD_eq_getElem?_getD, Host.squeeze_length,
      blocks_get n _ _ (by omega), show (x - 136) % 136 = x % 136 by omega, show (x - 136) / 136 + 1 = x / 136 by omega]
    rfl

end Falcon4x
