/- SPDX-License-Identifier: MIT
   The words of the sampler: the first c lanes t of the word of candidates are reduced and the fields of s1 are added (as in Falcon4x/SampD.lean);
   the sixteen fields of s1 from any position; sixteen candidates from four lanes of the state. -/
import Falcon1024.NormS
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

theorem word_a {w g c v20 v21 v22 v23 v24 v25 v26 v27 v28 v29 v30 v31 v32 v33 v34 v35 v36 v37 v38 v39 v40 v41 v42 v43 v44 v45 : Nat}
    (hw : w < 2^256) (hc : c ≤ 16) (ht : ∀ j, j < c → d16 w j < Q5) (hg : ∀ j, j < c → d16 g j ≤ 24578)
    (h20 : v20 = wand w 0x7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff)
    (h21 : v21 = wadd v20 0x6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd)
    (h22 : v22 = wand v21 w)
    (h23 : v23 = wshr 15 v22)
    (h24 : v24 = wand v23 0x1000100010001000100010001000100010001000100010001000100010001)
    (h25 : v25 = wmul v24 36867)
    (h26 : v26 = wsub w v25)
    (h27 : v27 = wadd v26 g)
    (h28 : v28 = wshr 12 v27)
    (h29 : v29 = wand v28 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f)
    (h30 : v30 = wadd v29 0x1000100010001000100010001000100010001000100010001000100010001)
    (h31 : v31 = wmul v30 11)
    (h32 : v32 = wshr 5 v31)
    (h33 : v33 = wand v32 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f)
    (h34 : v34 = wmul v33 12289)
    (h35 : v35 = wsub v27 v34)
    (h36 : v36 = wshl 4 c)
    (h37 : v37 = wshl v36 1)
    (h38 : v38 = wadd v37 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
    (h39 : v39 = wadd v35 0x67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff)
    (h40 : v40 = wshr 15 v39)
    (h41 : v41 = wand v40 0x1000100010001000100010001000100010001000100010001000100010001)
    (h42 : v42 = wmul v41 12289)
    (h43 : v43 = wsub v35 v42)
    (h44 : v44 = wadd v43 0x1800180018001800180018001800180018001800180018001800180018001800)
    (h45 : v45 = wand v44 v38) :
    ∀ j, d16 v45 j = if j < c then (d16 w j + d16 g j + 6144) % 12289 else 0 := by
  rw [show 0x7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff7fff = R16 0x7fff by decide] at h20
  rw [show 0x6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd6ffd = R16 0x6ffd by decide] at h21
  rw [show 0x1000100010001000100010001000100010001000100010001000100010001 = R16 1 by decide] at h24 h30 h41
  rw [show 0xf000f000f000f000f000f000f000f000f000f000f000f000f000f000f000f = R16 15 by decide] at h29 h33
  rw [show 0x67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff67ff = R16 0x67ff by decide] at h39
  rw [show 0x1800180018001800180018001800180018001800180018001800180018001800 = R16 0x1800 by decide] at h44
  rw [show 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff = 2^256 - 1 by decide] at h38
  -- t minus 3q if it can
  let e : Nat → Nat := fun j => if 36867 ≤ d16 w j then 1 else 0
  have l24 : ∀ j, j < c → d16 v24 j = e j := by
    intro j hj
    have a := ge_lane w 0x6ffd j hw (by decide) (by omega)
    rw [h24, h23, d16_shr _ _ _ _ (by decide) (by decide) (by omega), h22, h21, h20, a]
    show (if _ then 1 else 0) &&& 1 = if _ then 1 else 0
    split <;> split <;> first | rfl | omega
  let x : Nat → Nat := fun j => d16 w j - 36867 * e j + d16 g j
  have x5 : ∀ j, j < c → x j < 61445 ∧ x j % 12289 = (d16 w j + d16 g j) % 12289 ∧ (x j : Int) = d16 w j - 36867 * e j + d16 g j := by
    intro j hj
    have a := ht j hj; have b := hg j hj
    unfold Q5 at a
    show d16 w j - 36867 * (if _ then 1 else 0) + d16 g j < _ ∧ (d16 w j - 36867 * (if _ then 1 else 0) + d16 g j) % _ = _ ∧
      ((d16 w j - 36867 * (if _ then 1 else 0) + d16 g j : Nat) : Int) = d16 w j - 36867 * ((if _ then 1 else 0 : Nat) : Int) + d16 g j
    split <;> omega
  have r24 : RI c v24 fun j => (e j : Int) := (RI.lanes v24 c).congr fun j hj => by rw [l24 j hj]
  have r27 : RI c v27 fun j => (x j : Int) := by
    rw [h27, h26, h25]
    refine (RI.add hc (RI.sub hc (RI.lanes w c) (RI.mul 36867 hc r24)) (RI.lanes g c)).congr fun j hj => ?_
    rw [(x5 j hj).2.2]; rfl
  have l27 : ∀ j, j < c → d16 v27 j = x j := by
    intro j hj
    have := r27.ext (fun j hj => by have := (x5 j hj).1; omega) j hj
    omega
  -- the quotient
  have l29 : ∀ j, j < c → d16 v29 j = x j / 4096 := by
    intro j hj
    have := (x5 j hj).1
    rw [h29, h28, d16_shr _ _ _ _ (by decide) (by decide) (by omega), l27 j hj, and15]; omega
  have r31 : RI c v31 fun j => ((11 * (x j / 4096 + 1) : Nat) : Int) := by
    rw [h31, h30]
    refine (RI.mul 11 hc (RI.add hc (RI.lanes v29 c) (RI.r16 (m := 1) (by decide) hc))).congr fun j hj => ?_
    rw [l29 j hj]; omega
  have l31 : ∀ j, j < c → d16 v31 j = 11 * (x j / 4096 + 1) := by
    intro j hj
    have := r31.ext (fun j hj => by have := (x5 j hj).1; omega) j hj
    omega
  let u : Nat → Nat := fun j => 11 * (x j / 4096 + 1) / 32
  have R := fun j hj => red_ok (x j) (x5 j hj).1
  have r33 : RI c v33 fun j => (u j : Int) := (RI.lanes v33 c).congr fun j hj => by
    have := (R j hj).2.2.1
    rw [h33, h32, d16_shr _ _ _ _ (by decide) (by decide) (by omega), l31 j hj, and15, Nat.mod_eq_of_lt (by omega)]
  have r35 : RI c v35 fun j => (x j : Int) - 12289 * u j := by
    rw [h35, h34]
    exact (RI.sub hc r27 (RI.mul 12289 hc r33)).congr fun j hj => rfl
  let f : Nat → Nat := fun j => if 12289 ≤ x j + 6144 - 12289 * u j then 1 else 0
  have l41 : ∀ j, j < c → d16 v41 j = f j := by
    intro j hj
    have r39 : RI c v39 fun j => (x j : Int) - 12289 * u j + 0x67ff := by
      rw [h39]; exact RI.add hc r35 (RI.r16 (m := 0x67ff) (by decide) hc)
    have q := r39.ext (fun j hj => by have := (R j hj).1; have := (R j hj).2.1; dsimp only [u] at *; omega) j hj
    have a := (R j hj).1; have b := (R j hj).2.1
    rw [h41, h40, d16_shr _ _ _ _ (by decide) (by decide) (by omega), and1 _ (by have := d16_lt v39 j; omega)]
    show _ = if _ then 1 else 0
    dsimp only [u] at q a b ⊢
    split <;> omega
  let v : Nat → Nat := fun j => (d16 w j + d16 g j + 6144) % 12289
  have r44 : RI c v44 fun j => (v j : Int) := by
    have r41 : RI c v41 fun j => (f j : Int) := (RI.lanes v41 c).congr fun j hj => by rw [l41 j hj]
    rw [h44, h43, h42]
    refine (RI.add hc (RI.sub hc r35 (RI.mul 12289 hc r41)) (RI.r16 (m := 0x1800) (by decide) hc)).congr fun j hj => ?_
    have a := (R j hj).1; have b := (R j hj).2.2.2; have d := (x5 j hj).2.1
    dsimp only [v, u, f] at a b ⊢
    split at b <;> rename_i s <;> simp only [s, ite_true, ite_false] <;> omega
  have l44 : ∀ j, j < c → d16 v44 j = v j := by
    intro j hj
    have := r44.ext (fun j hj => by dsimp only [v]; omega) j hj
    omega
  -- the word that is kept
  have m38 : v38 = 2^(16 * c) - 1 := by rw [h38, h37, h36]; exact low_mask c hc
  have l45 : ∀ j, d16 v45 j = if j < c then v j else 0 := by
    intro j
    have e : v45 = v44 % 2^(16 * c) := by rw [h45, m38]; exact Nat.and_two_pow_sub_one_eq_mod _ _
    split
    · rename_i hj; rw [e, d16_mod _ _ _ hj, l44 j hj]
    · rw [e]
      unfold d16
      rw [Nat.div_eq_of_lt]
      exact Nat.lt_of_lt_of_le (Nat.mod_lt _ (Nat.pow_pos (by decide))) (Nat.pow_le_pow_right (by decide) (by omega))
  exact l45

theorem m00ff (i : Nat) (h : i < 256) : (0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff : Nat).testBit i = decide (i % 16 < 8) :=
  (by decide +kernel : ∀ i, i < 256 → (0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff : Nat).testBit i = decide (i % 16 < 8)) i h
theorem mff00 (i : Nat) (h : i < 256) : (0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00 : Nat).testBit i = decide (8 ≤ i % 16) :=
  (by decide +kernel : ∀ i, i < 256 → (0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00 : Nat).testBit i = decide (8 ≤ i % 16)) i h
theorem m7f00 (i : Nat) (h : i < 256) : (0x7f007f007f007f007f007f007f007f007f007f007f007f007f007f007f007f00 : Nat).testBit i = decide (8 ≤ i % 16 ∧ i % 16 < 15) :=
  (by decide +kernel : ∀ i, i < 256 → (0x7f007f007f007f007f007f007f007f007f007f007f007f007f007f007f007f00 : Nat).testBit i = decide (8 ≤ i % 16 ∧ i % 16 < 15)) i h
theorem m7fff (i : Nat) (h : i < 256) : (R16 0x7fff).testBit i = decide (i % 16 < 15) :=
  (by decide +kernel : ∀ i, i < 256 → (R16 0x7fff).testBit i = decide (i % 16 < 15)) i h

theorem shl_bit (s x i : Nat) (hs : s < 256) (hi : i < 256) : (wshl s x).testBit i = (decide (s ≤ i) && x.testBit (i - s)) := by
  rw [shl_eq s x hs, Nat.testBit_mod_two_pow, Nat.mul_comm, Nat.testBit_two_pow_mul, decide_eq_true hi, Bool.true_and]
theorem shr_bit (s x i : Nat) (hs : s < 256) : (wshr s x).testBit i = x.testBit (i + s) := by
  rw [shr_eq s x hs, Nat.testBit_div_two_pow]
theorem or_bit (x y i : Nat) : (wor x y).testBit i = (x.testBit i || y.testBit i) := Nat.testBit_or ..
theorem hi_bit {x : Nat} (h : x < 2^256) (i : Nat) (hi : 256 ≤ i) : x.testBit i = false :=
  Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le h (Nat.pow_le_pow_right (by decide) hi))

theorem eq_bit {x y : Nat} (hx : x < 2^256) (hy : y < 2^256) (h : ∀ i, i < 256 → x.testBit i = y.testBit i) : x = y := by
  apply Nat.eq_of_testBit_eq
  intro i
  rcases Nat.lt_or_ge i 256 with k | k
  · exact h i k
  · rw [hi_bit hx i k, hi_bit hy i k]

/-- Candidate j of a lane: its bytes 2 j and 2 j + 1, the first on top. -/
def lcand (a j : Nat) : Nat := 256 * (a / 256^(2*j) % 256) + a / 256^(2*j+1) % 256

theorem lcand_bit (a j i : Nat) (hi : i < 16) : (lcand a j).testBit i = if i < 8 then a.testBit (16*j+8+i) else a.testBit (16*j+i-8) := by
  unfold lcand
  rw [show ∀ x, 256 * x = 2^8 * x from fun _ => rfl, Nat.testBit_two_pow_mul_add _ (show _ < 2^8 from Nat.mod_lt _ (by decide))]
  have p : ∀ k, (256:Nat)^k = 2^(8*k) := fun k => by rw [Nat.pow_mul]
  rw [show 256 = 2^8 by rfl]
  rw [show ((2:Nat)^8)^(2*j) = 2^(8*(2*j)) from p _, show ((2:Nat)^8)^(2*j+1) = 2^(8*(2*j+1)) from p _]
  split
  · rename_i h
    rw [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow, decide_eq_true h, Bool.true_and]; congr 1; omega
  · rename_i h
    rw [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow, decide_eq_true (by omega : i - 8 < 8), Bool.true_and]; congr 1; omega

theorem lcand_lt (a j : Nat) : lcand a j < 2^16 := by unfold lcand; omega

/-- The word of the sixteen candidates of four lanes. -/
theorem cand_word {a0 a1 a2 a3 v15 v18 v19 v22 v24 v25 v26 v27 v28 v29 v30 v31 v32 : Nat} (l0 : a0 < 2^64) (l1 : a1 < 2^64) (l2 : a2 < 2^64) (l3 : a3 < 2^64)
    (h15 : v15 = wshl 192 a3) (h18 : v18 = wshl 128 a2) (h19 : v19 = wor v18 v15) (h22 : v22 = wshl 64 a1) (h24 : v24 = wor a0 v22) (h25 : v25 = wor v24 v19)
    (h26 : v26 = wshl 8 v25) (h27 : v27 = wshr 8 v25) (h28 : v28 = wand v27 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff) (h29 : v29 = wand v26 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00) (h30 : v30 = wor v28 v29)
    (h31 : v31 = wand v26 0x7f007f007f007f007f007f007f007f007f007f007f007f007f007f007f007f00) (h32 : v32 = wor v31 v28) :
    v32 = wand v30 (R16 0x7fff) ∧ v30 < 2^256 ∧ ∀ j, j < 16 → d16 v30 j = lcand ([a0, a1, a2, a3].getD (j / 4) 0) (j % 4) := by
  have q : ∀ {x : Nat}, x < 2^64 → ∀ i, 64 ≤ i → x.testBit i = false := fun h i hi =>
    Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le h (Nat.pow_le_pow_right (by decide) hi))
  have b25 : ∀ i, i < 256 → v25.testBit i = ([a0, a1, a2, a3].getD (i / 64) 0).testBit (i % 64) := by
    intro i hi
    rw [h25, h24, h22, h19, h18, h15, or_bit, or_bit, or_bit, shl_bit _ _ _ (by decide) hi, shl_bit _ _ _ (by decide) hi, shl_bit _ _ _ (by decide) hi]
    rcases (by omega : i / 64 = 0 ∨ i / 64 = 1 ∨ i / 64 = 2 ∨ i / 64 = 3) with h | h | h | h <;> rw [h]
    · rw [decide_eq_false (by omega : ¬ 64 ≤ i), decide_eq_false (by omega : ¬ 128 ≤ i), decide_eq_false (by omega : ¬ 192 ≤ i), show i % 64 = i by omega]; simp
    · rw [q l0 i (by omega), decide_eq_true (by omega : 64 ≤ i), decide_eq_false (by omega : ¬ 128 ≤ i), decide_eq_false (by omega : ¬ 192 ≤ i), show i % 64 = i - 64 by omega]; simp
    · rw [q l0 i (by omega), q l1 (i - 64) (by omega), decide_eq_true (by omega : 128 ≤ i), decide_eq_false (by omega : ¬ 192 ≤ i), show i % 64 = i - 128 by omega]; simp
    · rw [q l0 i (by omega), q l1 (i - 64) (by omega), q l2 (i - 128) (by omega), decide_eq_true (by omega : 192 ≤ i), show i % 64 = i - 192 by omega]; simp
  have c (x : Nat) (h : x < 2^64) : x < 2^256 := Nat.lt_trans h (by decide)
  have w15 : v15 < 2^256 := h15 ▸ wshl_lt _ _
  have w18 : v18 < 2^256 := h18 ▸ wshl_lt _ _
  have w22 : v22 < 2^256 := h22 ▸ wshl_lt _ _
  have w19 : v19 < 2^256 := h19 ▸ wor_lt _ _ w18 w15
  have w24 : v24 < 2^256 := h24 ▸ wor_lt _ _ (c _ l0) w22
  have w25 : v25 < 2^256 := h25 ▸ wor_lt _ _ w24 w19
  have w26 : v26 < 2^256 := h26 ▸ wshl_lt _ _
  have w27 : v27 < 2^256 := h27 ▸ Nat.lt_of_le_of_lt (wshr_le _ _) w25
  have w28 : v28 < 2^256 := h28 ▸ wand_lt _ _ w27
  have w29 : v29 < 2^256 := h29 ▸ wand_lt _ _ w26
  have w31 : v31 < 2^256 := h31 ▸ wand_lt _ _ w26
  have w30 : v30 < 2^256 := h30 ▸ wor_lt _ _ w28 w29
  have w32 : v32 < 2^256 := h32 ▸ wor_lt _ _ w31 w28
  refine ⟨?_, w30, ?_⟩
  · refine eq_bit w32 (wand_lt _ _ w30) fun i hi => ?_
    rw [h32, h31, h30, h29, wand_bit, or_bit, or_bit, wand_bit, wand_bit, mff00 i hi, m7f00 i hi, m7fff i hi, h28, wand_bit, m00ff i hi]
    generalize v27.testBit i = x; generalize v26.testBit i = y
    by_cases h1 : i % 16 < 8
    · simp [h1, show ¬ 8 ≤ i % 16 by omega, show i % 16 < 15 by omega]
    · by_cases h2 : i % 16 < 15 <;> simp [h1, h2, show 8 ≤ i % 16 by omega]
  · intro j hj
    refine d16_ext _ _ _ (lcand_lt _ _) fun i hi => ?_
    have hk : 16 * j + i < 256 := by omega
    rw [h30, h29, h28, or_bit, wand_bit, wand_bit, m00ff _ hk, mff00 _ hk, h27, h26, shr_bit _ _ _ (by decide), shl_bit _ _ _ (by decide) hk, lcand_bit _ _ _ hi]
    rw [show (16 * j + i) % 16 = i by omega]
    by_cases h : i < 8
    · rw [if_pos h, decide_eq_true h, decide_eq_false (by omega : ¬ 8 ≤ i), b25 _ (by omega), show (16 * j + i + 8) / 64 = j / 4 by omega,
        show (16 * j + i + 8) % 64 = 16 * (j % 4) + 8 + i by omega]; simp
    · rw [if_neg h, decide_eq_false h, decide_eq_true (by omega : 8 ≤ i), decide_eq_true (by omega : 8 ≤ 16 * j + i), b25 (16 * j + i - 8) (by omega), show (16 * j + i - 8) / 64 = j / 4 by omega,
        show (16 * j + i - 8) % 64 = 16 * (j % 4) + i - 8 by omega]; simp

/-- Sixteen fields from any position in two words. -/
theorem two_words {x y k g : Nat} (hx : x < 2^256) (hk : k < 16) (hg : g = wor (wshr (16 * k) x) (wshl (256 - 16 * k) y)) :
    ∀ j, j < 16 → d16 g j = if k + j < 16 then d16 x (k + j) else d16 y (k + j - 16) := by
  intro j hj
  have e : ∀ u i, i < 16 → (d16 u (k + j)).testBit i = u.testBit (16 * (k + j) + i) := fun u i hi => (d16_bit _ _ _ hi).symm ▸ rfl
  refine d16_ext _ _ _ (by split <;> exact d16_lt _ _) fun i hi => ?_
  rw [hg, or_bit, shr_bit _ _ _ (by omega)]
  split
  · rename_i h
    rw [d16_bit _ _ _ hi, show 16 * j + i + 16 * k = 16 * (k + j) + i by omega]
    have : (wshl (256 - 16 * k) y).testBit (16 * j + i) = false := by
      by_cases h0 : k = 0
      · subst h0
        rw [show wshl (256 - 16 * 0) y = 0 from ite_eq_right (by decide)]; simp
      · rw [shl_bit _ _ _ (by omega) (by omega), decide_eq_false (by omega)]; rfl
    rw [this, Bool.or_false]
  · rename_i h
    rw [d16_bit _ _ _ hi, hi_bit hx _ (by omega), shl_bit _ _ _ (by omega) (by omega), decide_eq_true (by omega), Bool.false_or, Bool.true_and]
    congr 1; omega

end Falcon1024
