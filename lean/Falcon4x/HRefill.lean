/- SPDX-License-Identifier: MIT
   One more block of the output: 1 || the four states, or 2 || a state in clean lanes. The helper permutes the state by a
   call to itself with the 800 bytes, and returns the new state in clean lanes, then its block. -/
import Falcon4x.HMain
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Host

theorem rm_take (m : Nat → Nat) (a n k : Nat) (h : k ≤ n) : (readMem m a n).take k = readMem m a k := by
  unfold readMem; rw [← List.map_take, List.take_range, Nat.min_eq_left h]

/-- 936 bytes: the state in clean lanes, then its block, ready for the sampler. -/
structure Ref (S : H4.State) (out : List Nat) : Prop where
  len : out.length = 936
  lt : ∀ v ∈ out, v < 256
  st : out.take 800 = encState S
  bl : ∀ y, y < 136 → out.getD (800 + (135 - Nat.xor y 1)) 0 = (squeeze S 136).getD y 0

/-- The memory holds the state in clean lanes at 2048. -/
def Clean (m : Nat → Nat) (S : H4.State) : Prop := ∀ x, x < 800 → m (2048 + x) = (encState S).getD x 0

theorem clean_word (m : Nat → Nat) (S : H4.State) (hS : ∀ i, S i < 2^64) (h : Clean m S) (i : Nat) (hi : i < 25) : wordAt m (2048 + 32 * i) = S i := by
  refine Rec.wordAt_bytes m _ _ (Nat.lt_of_lt_of_le (hS i) (by decide)) fun j hj => ?_
  rw [Nat.add_assoc, h _ (by omega), encState_getD S _ (by omega), show (32 * i + j) % 32 = j by omega, show (32 * i + j) / 32 = i by omega]

theorem word_clean (m : Nat → Nat) (hm : ∀ x, m x < 256) (S : H4.State) (h : ∀ i, i < 25 → wordAt m (2048 + 32 * i) = S i) : Clean m S := by
  intro x hx
  rw [encState_getD S _ hx, ← h (x / 32) (by omega), Rec.bt_wordAt m _ _ hm (by omega)]
  congr 1; omega

theorem clW_bit (cd : Nat → UInt8) (m : Nat → Nat) (hm : ∀ x, m x < 256) (S : H4.State) (hF : ∀ i, i < 25 → wordAt m (2048 + 32 * i) = S i) (off q : Nat)
    (y : Nat) (hy : y < 136) (hq : off + 31 - q / 8 = 135 - Nat.xor y 1) (hq2 : Nat.xor (135 - (135 - Nat.xor y 1)) 1 = y) :
    xorS cd m (clW off q) = ((squeeze S 136).getD y 0).testBit (q % 8) := by
  unfold clW
  rw [hq, hq2, H4.squeeze_bit _ _ _ _ hy (by omega), xorS_one, srcV_memW _ _ hm _ _ (by omega), hF _ (by omega)]

section
variable {E : Env3} {I : Img} {B : List Blk} {J K : List Nat} {P : HP} {again again1 re1 sqc re2 : Nat} (V : HOk E I B J K P again again1 re1 sqc re2)
include V

/-- From `squeeze` on. -/
theorem squeeze_run (hp : PermAt E E.self) (S : H4.State) (hS : ∀ i, S i < 2^64) (m : Nat → Nat) (hm : ∀ x, m x < 256) (hc : Clean m S)
    (T : List Nat) (rds : Nat) (buf : List Nat) : ∃ out, RunEnd E ⟨P.squeeze, T, m, rds⟩ buf (.ret out) ∧ Ref (keccakF S) out := by
  have rd : readMem m 2048 800 = encState S := rm_of_getD m 2048 800 _ (encState_length S) hc
  have R1 := call_run V.w V.img V.nf (encState (keccakF S)) (encState_length _) m (by rw [rd]; exact hp S hS) T rds buf
  have l1 : ∀ x, writeMem m 2048 (encState (keccakF S)) x < 256 := by
    intro x
    unfold writeMem
    split
    · rename_i h
      have h2 : x - 2048 < 800 := by rw [encState_length] at h; omega
      rw [encState_getD _ _ h2]; unfold Dec.bt; split
      · exact Nat.mod_lt _ (by decide)
      · decide
    · exact hm x
  have c1 : Clean (writeMem m 2048 (encState (keccakF S))) (keccakF S) := fun x hx => writeMem_in _ _ _ _ (by rw [encState_length]; exact hx)
  generalize writeMem m 2048 (encState (keccakF S)) = m1 at *
  have hK : ∀ i, keccakF S i < 2^64 := keccakF_lt S
  have w1 := clean_word m1 _ hK c1
  generalize encState (keccakF S) = b1 at *
  obtain ⟨m2, R2, l2, g2, _, f2⟩ := seg_sound E B J V.has _ V.kQ0 (by intro p hp; cases hp) m1 l1 T 800 b1
  have f2 : ∀ x, x < 2848 ∨ 2880 ≤ x → m2 x = m1 x := by
    intro x h; apply f2; intro r hr
    rw [List.mem_singleton.mp hr]; exact h
  have w2 : ∀ i, i < 25 → wordAt m2 (2048 + 32 * i) = keccakF S i := by
    intro i hi
    rw [← w1 i hi]
    exact Rec.wordAt_congr _ _ _ fun j hj => f2 _ (by omega)
  obtain ⟨m3, R3, l3, k3, g3, _, f3⟩ := segCl_sound E B J V.has _ _ V.kQ1 (by intro p hp; cases hp) m2 l2 (by
    intro a ha
    obtain ⟨i, hi, rfl⟩ := List.mem_map.mp ha
    rw [w2 i (List.mem_range.mp hi)]; exact hK i) T 800 b1
  have f3 : ∀ x, 2848 ≤ x → x < 2856 ∨ 2984 ≤ x → m3 x = m2 x := by
    intro x h1 h; apply f3; intro r hr
    simp only [sgQ1, List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with rfl | rfl
    · exact Or.inr h1
    · exact h
  have c3 : Clean m3 (keccakF S) := word_clean m3 l3 _ fun i hi => by
    rw [← w2 i hi]; exact k3 _ (List.mem_map.mpr ⟨i, List.mem_range.mpr hi, rfl⟩)
  refine ⟨_, run_end R1 (run_end R2 (run_end R3 (fin2_run V.w V.img V.nf V.e2 m3 T 800 b1))), Q.rm_length _ _ _, ?_, ?_, ?_⟩
  · intro v hv
    obtain ⟨x, _, rfl⟩ := List.mem_map.mp hv
    exact l3 _
  · rw [← rm_of_getD m3 2048 800 _ (encState_length _) c3]
    exact rm_take m3 2048 936 800 (by decide)
  · intro y hy
    obtain ⟨y1, y2⟩ := yx y hy
    rw [Q.rm_getD _ _ _ _ (by omega)]
    by_cases h8 : 135 - Nat.xor y 1 < 8
    · rw [← Nat.add_assoc, f3 _ (by omega) (by omega)]
      refine byte_ext m2 l2 2848 _ _ (by omega) (sq_lt _ _ _) fun q hq => ?_
      refine (g2 _ List.mem_cons_self _ (by omega)).trans ?_
      show xorS _ _ (if 8 * (31 - (135 - Nat.xor y 1)) + q < 192 then [] else clW 0 _) = _
      rw [if_neg (by omega), clW_bit E.toEnv.cd m1 l1 _ w1 0 _ y hy (by omega) y1, show (8 * (31 - (135 - Nat.xor y 1)) + q) % 8 = q by omega]
    · have hn : ∃ n, n < 4 ∧ 104 - 32 * (n % 4) ≤ 135 - Nat.xor y 1 ∧ 135 - Nat.xor y 1 < 104 - 32 * (n % 4) + 32 :=
        ⟨3 - (135 - Nat.xor y 1 - 8) / 32, by omega, by omega, by omega⟩
      obtain ⟨n, n1, n3, n4⟩ := hn
      have g := g3 ⟨2848 + (104 - 32 * (n % 4)), clW (104 - 32 * (n % 4))⟩ (List.mem_map.mpr ⟨n, List.mem_range.mpr n1, rfl⟩)
      generalize 104 - 32 * (n % 4) = o at *
      rw [show 2048 + (800 + (135 - Nat.xor y 1)) = 2848 + o + (135 - Nat.xor y 1 - o) by omega]
      refine byte_ext m3 l3 _ _ _ (by omega) (sq_lt _ _ _) fun q hq => ?_
      refine (g _ (by omega)).trans ?_
      show xorS _ _ (clW o _) = _
      rw [clW_bit E.toEnv.cd m2 l2 _ w2 o _ y hy (by omega) y1, show (8 * (31 - (135 - Nat.xor y 1 - o)) + q) % 8 = q by omega]

/-- **1 || the four states**: the next block of state 3. -/
theorem ref1_run (hp : PermAt E E.self) (X : List Nat) (hl : X.length = 800) (F : Nat → H4.State) (hF : ∀ i, F 3 i < 2^64)
    (hX : St4 (fun x => X.getD x 0) 0 F) (hD : Cd E (1 :: X)) (m0 : Nat → Nat) (hm0 : ∀ x, m0 x < 256) (rds : Nat) (buf : List Nat) :
    ∃ out, RunEnd E ⟨0, [], m0, rds⟩ buf (.ret out) ∧ Ref (keccakF (F 3)) out := by
  have hz : E.cdsize = 801 := by rw [hD.size, List.length_cons, hl]
  have h0 : wshr 248 (cdword E.toEnv.cd 0) = 1 := by rw [cd0, hD.byte]; rfl
  have R1 := t1_run V.w V.img V.nf hz h0 m0 [] rds buf
  obtain ⟨m1, R2, l1, g1, _, _⟩ := seg_sound E B J V.has _ V.kS (by intro p hp; cases hp) m0 hm0 [] rds buf
  have w1 : ∀ i, i < 25 → wordAt m1 (2048 + 32 * i) = F 3 i := by
    intro i hi
    have g := g1 _ (List.mem_map.mpr ⟨i, List.mem_range.mpr hi, rfl⟩)
    have cw : cdword E.toEnv.cd (1 + 32 * i) = wordAt (fun x => X.getD x 0) (0 + 32 * i) := by
      show wordAt (fun a => (E.toEnv.cd a).toNat) _ = _
      rw [wordAt_eq, wordAt_eq]
      apply wordN_shift
      intro j hj
      show (E.toEnv.cd _).toNat = _
      rw [hD.byte, show 1 + 32 * i + j = (0 + 32 * i + j) + 1 by omega, List.getD_cons_succ]
    apply Nat.eq_of_testBit_eq
    intro p
    by_cases h256 : p < 256
    · refine (g p h256).trans ?_
      show xorS _ _ (if p < 64 then _ else _) = _
      split
      · rename_i h64
        rw [xorS_one, srcV_cdW _ _ _ _ (by omega), cw, ← hX i hi 3 (by decide), X4.lane4_bit _ _ _ h64]
      · rw [xorS_nil, Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (hF i) (Nat.pow_le_pow_right (by decide) (by omega)))]
    · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (hF i) (Nat.pow_le_pow_right (by decide) (by omega))),
        Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (Rec.wordAt_lt m1 _ l1) (Nat.pow_le_pow_right (by decide) (by omega)))]
  obtain ⟨out, R3, O⟩ := squeeze_run V hp (F 3) hF m1 l1 (word_clean m1 l1 _ w1) (K ++ []) rds buf
  exact ⟨out, run_end R1 (run_end (run_jumpdest E P.state3 _ rfl [] m0 rds buf V.jd2) (run_end R2 R3)), O⟩

/-- **2 || a state in clean lanes**: its next block. -/
theorem ref2_run (hp : PermAt E E.self) (S : H4.State) (hS : ∀ i, S i < 2^64) (hD : Cd E (2 :: encState S)) (m0 : Nat → Nat) (hm0 : ∀ x, m0 x < 256)
    (rds : Nat) (buf : List Nat) : ∃ out, RunEnd E ⟨0, [], m0, rds⟩ buf (.ret out) ∧ Ref (keccakF S) out := by
  have hz : E.cdsize = 801 := by rw [hD.size, List.length_cons, encState_length]
  have h0 : wshr 248 (cdword E.toEnv.cd 0) = 2 := by rw [cd0, hD.byte]; rfl
  have R1 := t2_run V.w V.img V.nf hz h0 m0 [] rds buf
  have e : ((List.range 800).map fun i => (E.toEnv.cd (1 + i)).toNat) = encState S := by
    unfold encState
    apply List.map_congr_left
    intro x hx
    rw [hD.byte, Nat.add_comm 1 x, List.getD_cons_succ]; exact encState_getD S x (List.mem_range.mp hx)
  rw [e] at R1
  have l1 : ∀ x, writeMem m0 2048 (encState S) x < 256 := by
    intro x
    unfold writeMem
    split
    · rename_i h
      have h2 : x - 2048 < 800 := by rw [encState_length] at h; omega
      rw [encState_getD _ _ h2]; unfold Dec.bt; split
      · exact Nat.mod_lt _ (by decide)
      · decide
    · exact hm0 x
  obtain ⟨out, R3, O⟩ := squeeze_run V hp S hS _ l1 (fun x hx => writeMem_in _ _ _ _ (by rw [encState_length]; exact hx)) [] rds buf
  exact ⟨out, run_end R1 R3, O⟩
end

end Falcon4x
