/- SPDX-License-Identifier: MIT
   The memory once the four arguments are copied. -/
import Falcon1024.FrH
import Falcon1024.NormA
import Falcon1024.AbsP
set_option autoImplicit false

namespace Falcon1024
open MLDSA.KS.Q (rm_getD rm_length rm_ext wm_in wm_out)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The memory with s2 (Z) and the key (K); O: what is copied from beyond the calldata. -/
def memA (m : Nat → Nat) (O Z K : List Nat) : Nat → Nat :=
  writeMem (writeMem (writeMem (mstore (mstore (writeMem (mstore (mstore (mstore m 64 128) 64 2208) 128 64) 160 O) 64 4288) 2208 64) 2240 O) 160 Z) 2240 K
/-- Then the salt. -/
def memB (m : Nat → Nat) (S : List Nat) : Nat → Nat := mstore (writeMem (mstore (mstore m 64 4384) 4288 40) 4320 S) 4360 0
/-- Then the message. -/
def memC (m : Nat → Nat) (H : List Nat) (B : Nat) : Nat → Nat := mstore (writeMem (mstore (mstore m 64 B) 4384 H.length) 4416 H) (4416 + H.length) 0

theorem w_otherW (m : Nat → Nat) (d a : Nat) (l : List Nat) (h : a + 32 ≤ d ∨ d + l.length ≤ a) : wordAt (writeMem m d l) a = wordAt m a :=
  Rec.wordAt_congr _ _ _ fun j _ => wm_out m d l _ (by omega)

section
variable {m : Nat → Nat} (hm : ∀ x, m x < 256) {O Z K S H : List Nat} {B : Nat} (lO : O.length = 2048) (lZ : Z.length = 2048) (lK : K.length = 2048) (lS : S.length = 40)
  (bO : ∀ v ∈ O, v < 256) (bZ : ∀ v ∈ Z, v < 256) (bK : ∀ v ∈ K, v < 256) (bS : ∀ v ∈ S, v < 256) (bH : ∀ v ∈ H, v < 256)

include lO in
theorem read1 : wordAt (writeMem (mstore (mstore (mstore m 64 128) 64 2208) 128 64) 160 O) 64 = 2208 := by
  rw [w_otherW _ _ _ _ (by omega), w_other _ _ _ _ (by decide), w_same _ _ _ (by decide)]

include lO lZ lK in
theorem memA_words : wordAt (memA m O Z K) 64 = 4288 ∧ wordAt (memA m O Z K) 128 = 64 ∧ wordAt (memA m O Z K) 2208 = 64 := by
  unfold memA
  refine ⟨?_, ?_, ?_⟩
  · rw [w_otherW _ _ _ _ (by omega), w_otherW _ _ _ _ (by omega), w_otherW _ _ _ _ (by omega), w_other _ _ _ _ (by decide), w_same _ _ _ (by decide)]
  · rw [w_otherW _ _ _ _ (by omega), w_otherW _ _ _ _ (by omega), w_otherW _ _ _ _ (by omega), w_other _ _ _ _ (by decide), w_other _ _ _ _ (by decide), w_otherW _ _ _ _ (by omega), w_same _ _ _ (by decide)]
  · rw [w_otherW _ _ _ _ (by omega), w_otherW _ _ _ _ (by omega), w_otherW _ _ _ _ (by omega), w_same _ _ _ (by decide)]

include lK in
theorem memA_Z (lZ : Z.length = 2048) (i : Nat) (hi : i < 2048) : memA m O Z K (160 + i) = Z.getD i 0 := by
  unfold memA
  rw [wm_out _ _ _ _ (by omega), wm_in _ _ _ _ (by omega) (by omega), Nat.add_sub_cancel_left]
include lK in
theorem memA_K (i : Nat) (hi : i < 2048) : memA m O Z K (2240 + i) = K.getD i 0 := by
  unfold memA
  rw [wm_in _ _ _ _ (by omega) (by omega), Nat.add_sub_cancel_left]
include hm bO bZ bK in
theorem memA_byte : ∀ x, memA m O Z K x < 256 :=
  wm_byte (wm_byte (wm_byte (mstore_byte (mstore_byte (wm_byte (mstore_byte (mstore_byte (mstore_byte hm _ _) _ _) _ _) _ _ bO) _ _) _ _) _ _ bO) _ _ bZ) _ _ bK

include lS in
theorem memB_64 : wordAt (memB m S) 64 = 4384 := by
  unfold memB
  rw [w_other _ _ _ _ (by decide), w_otherW _ _ _ _ (by omega), w_other _ _ _ _ (by decide), w_same _ _ _ (by decide)]
include lS in
theorem memB_l : wordAt (memB m S) 4288 = 40 := by
  unfold memB
  rw [w_other _ _ _ _ (by decide), w_otherW _ _ _ _ (by omega), w_same _ _ _ (by decide)]
include lS in
theorem memB_S (i : Nat) (hi : i < 40) : memB m S (4320 + i) = S.getD i 0 := by
  unfold memB
  rw [mstore_other _ _ _ _ (by omega), wm_in _ _ _ _ (by omega) (by omega), Nat.add_sub_cancel_left]
include lS in
theorem memB_low (x : Nat) (h : 96 ≤ x) (h' : x < 4288) : memB m S x = m x := by
  unfold memB
  rw [mstore_other _ _ _ _ (by omega), wm_out _ _ _ _ (by omega), mstore_other _ _ _ _ (by omega), mstore_other _ _ _ _ (by omega)]
include hm bS in
theorem memB_byte : ∀ x, memB m S x < 256 := mstore_byte (wm_byte (mstore_byte (mstore_byte hm _ _) _ _) _ _ bS) _ _

theorem memC_64 (hB : B < 2^256) : wordAt (memC m H B) 64 = B := by
  unfold memC
  rw [w_other _ _ _ _ (by omega), w_otherW _ _ _ _ (by omega), w_other _ _ _ _ (by decide), w_same _ _ _ hB]
theorem memC_l (hH : H.length < 2^256) : wordAt (memC m H B) 4384 = H.length := by
  unfold memC
  rw [w_other _ _ _ _ (by omega), w_otherW _ _ _ _ (by omega), w_same _ _ _ hH]
theorem memC_H (i : Nat) (hi : i < H.length) : memC m H B (4416 + i) = H.getD i 0 := by
  unfold memC
  rw [mstore_other _ _ _ _ (by omega), wm_in _ _ _ _ (by omega) (by omega), Nat.add_sub_cancel_left]
theorem memC_low (x : Nat) (h : 96 ≤ x) (h' : x < 4384) : memC m H B x = m x := by
  unfold memC
  rw [mstore_other _ _ _ _ (by omega), wm_out _ _ _ _ (by omega), mstore_other _ _ _ _ (by omega), mstore_other _ _ _ _ (by omega)]
include hm bH in
theorem memC_byte : ∀ x, memC m H B x < 256 := mstore_byte (wm_byte (mstore_byte (mstore_byte hm _ _) _ _) _ _ bH) _ _

/-- The three copies. -/
def memF (m : Nat → Nat) (O Z K S H : List Nat) (B : Nat) : Nat → Nat := memC (memB (memA m O Z K) S) H B

include hm lO lZ lK lS bO bZ bK bS bH in
theorem memF_ok (hB : B < 2^40) (hB' : 4416 + H.length ≤ B) : Mem0 (memF m O Z K S H B) B ∧ MsgM (memF m O Z K S H B) S H ∧
    (∀ i, i < 2048 → memF m O Z K S H B (160 + i) = Z.getD i 0) ∧ (∀ i, i < 2048 → memF m O Z K S H B (2240 + i) = K.getD i 0) := by
  have low : ∀ x, 96 ≤ x → x < 4288 → memF m O Z K S H B x = memA m O Z K x := fun x h h' => (memC_low x h (by omega)).trans (memB_low lS x h h')
  obtain ⟨-, w1, w2⟩ := memA_words (m := m) lO lZ lK
  refine ⟨⟨?_, ?_, memC_64 (by omega), memC_byte (memB_byte (memA_byte hm bO bZ bK) bS) bH, by omega, hB⟩, ⟨?_, memC_l (by omega), lS, ?_, fun j hj => memC_H j hj⟩, ?_, ?_⟩
  · exact (Rec.wordAt_congr _ _ _ fun j hj => low _ (by omega) (by omega)).trans w1
  · exact (Rec.wordAt_congr _ _ _ fun j hj => low _ (by omega) (by omega)).trans w2
  · exact (Rec.wordAt_congr _ _ _ fun j hj => memC_low _ (by omega) (by omega)).trans (memB_l lS)
  · intro j hj; exact (memC_low _ (by omega) (by omega)).trans (memB_S lS j hj)
  · intro i hi; exact (low _ (by omega) (by omega)).trans (memA_Z lK lZ i hi)
  · intro i hi; exact (low _ (by omega) (by omega)).trans (memA_K lK i hi)
end

end Falcon1024
