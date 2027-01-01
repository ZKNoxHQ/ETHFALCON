/- SPDX-License-Identifier: MIT
   The sampler of the hash-to-point kernel, one whole group: the accepted candidates, in order, go to the stream, which
   fills the memory downwards from byte 1535: coefficient j is the big-endian pair at 1534 - 2 j. -/
import Falcon512.H.SmpG
set_option autoImplicit false

namespace Falcon512.H
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim
open Falcon1024 (Evt bdS_all pw_and pw_add pw_shr pw_xor pw_sub wadd_comm wxor_comm ffb_lit k8_R)

theorem getD_take (L : List Nat) (n j : Nat) (h : j < n) : (L.take n).getD j 0 = L.getD j 0 := by
  simp [List.getD, h]

theorem Rej.trunc {w b : Nat} {L : List Nat} (R : Rej w b L) (n : Nat) (h : ∀ j, n ≤ j → j < L.length → L.getD j 0 < Q5) : Rej w b (L.take n) := by
  have hl : (L.take n).length = min n L.length := List.length_take ..
  refine ⟨by have := R.len; omega, R.hw, fun j hj => ?_, fun i => ?_⟩
  · rw [getD_take _ _ _ (by omega)]; exact R.lane j (by omega)
  · rw [R.mark]
    apply decide_eq_decide.mpr
    by_cases h1 : i / 16 < n
    · rw [getD_take _ _ _ h1, hl]; constructor <;> rintro ⟨a, b, c⟩ <;> exact ⟨a, by omega, c⟩
    · constructor
      · rintro ⟨a, b, c⟩; have := h _ (by omega) b; omega
      · rintro ⟨a, b, c⟩; omega

/-- The flags of this kernel are those of `Rej`, fifteen bits lower. -/
theorem flag_low {f b : Nat} (hb : b < 2^256) (h0 : b ≠ 0) (e : b = 2^15 * f) :
    f ≠ 0 ∧ wand f (wsub 0 f) = wshr 15 (wand b (wsub 0 b)) ∧ wand b (wsub 0 b) = 2^15 * wand f (wsub 0 f) := by
  have hf : f ≠ 0 := by rintro rfl; exact h0 (by rw [e])
  have hf' : f < 2^256 := by omega
  obtain ⟨k, k1, k2, k3, k4⟩ := low_bit b hb h0
  obtain ⟨l, l1, l2, l3, l4⟩ := low_bit f hf' hf
  have t : ∀ i, b.testBit (i + 15) = f.testBit i := by intro i; rw [e, Nat.testBit_two_pow_mul]; simp
  have hk : k = l + 15 := by
    have a : ¬ l + 15 < k := fun h => by have := k3 _ h; rw [t, l2] at this; cases this
    have b' : ¬ k < l + 15 := fun h => by
      by_cases q : 15 ≤ k
      · have := l3 (k - 15) (by omega); rw [← t, show k - 15 + 15 = k by omega, k2] at this; cases this
      · rw [e, Nat.testBit_two_pow_mul] at k2; simp [show ¬ 15 ≤ k by omega] at k2
    omega
  have p : (2 : Nat)^k = 2^15 * 2^l := by rw [hk, Nat.pow_add, Nat.mul_comm]
  refine ⟨hf, ?_, ?_⟩
  · rw [k4, l4, p]; show _ = _ / 2^15; rw [Nat.mul_div_cancel_left _ (by decide)]
  · rw [k4, l4, p]

theorem step512 {w b f : Nat} {L : List Nat} (R : Rej w b L) (hb : b < 2^256) (h0 : b ≠ 0) (e : b = 2^15 * f) :
    ∃ L' b', L'.length + 1 = L.length ∧ L'.filter (· < Q5) = L.filter (· < Q5) ∧ b' < 2^256 ∧ b' = 2^15 * nxb f ∧ Rej (nxw w f) b' L' := by
  obtain ⟨hf, f1, f2⟩ := flag_low hb h0 e
  obtain ⟨L', l1, l2, R'⟩ := R.step hb h0
  refine ⟨L', wshr 16 (wxor b (wand b (wsub 0 b))), l1, l2, ?_, ?_, ?_⟩
  · exact Nat.lt_of_le_of_lt (wshr_le 16 _) (Nat.xor_lt_two_pow hb (wand_lt _ _ hb))
  · have a : wxor b (wand b (wsub 0 b)) = 2^15 * wxor (wand f (wsub 0 f)) f := by
      rw [f2, e]; show _ ^^^ _ = 2^15 * (_ ^^^ _)
      generalize wand f (wsub 0 f) = z
      apply Nat.eq_of_testBit_eq; intro i
      rw [Nat.testBit_xor, Nat.testBit_two_pow_mul, Nat.testBit_two_pow_mul, Nat.testBit_two_pow_mul, Nat.testBit_xor]
      cases decide (i ≥ 15) <;> cases z.testBit (i - 15) <;> cases f.testBit (i - 15) <;> rfl
    have mk : ∀ i, i % 16 ≠ 15 → (wxor b (wand b (wsub 0 b))).testBit i = false := by
      intro i h
      have : b.testBit i = false := by rw [R.mark]; exact decide_eq_false fun q => h q.1
      show (b ^^^ (b &&& _)).testBit i = false
      rw [Nat.testBit_xor, Nat.testBit_and, this]; rfl
    unfold nxb
    rw [a] at mk ⊢
    generalize wxor (wand f (wsub 0 f)) f = y at mk ⊢
    show 2^15 * y / 2^16 = 2^15 * (y / 2^16)
    apply Nat.eq_of_testBit_eq; intro i
    have z : (2^15 * (y / 2^16)).testBit i = (decide (i ≥ 15) && y.testBit (i - 15 + 16)) := by rw [Nat.testBit_two_pow_mul, Nat.testBit_div_two_pow]
    rw [z, Nat.testBit_div_two_pow]
    by_cases h : 15 ≤ i
    · rw [Nat.testBit_two_pow_mul, show i + 16 - 15 = i - 15 + 16 by omega]; simp [h, show 15 ≤ i + 16 by omega]
    · rw [mk _ (by omega)]; simp [h]
  · have hz : wadd (wshr 15 (wand b (wsub 0 b))) (2^256 - 1) = wsub (wand f (wsub 0 f)) 1 := by
      rw [← f1]
      obtain ⟨l, l1, l2, l3, l4⟩ := low_bit f (by omega) hf
      have p : 0 < (2 : Nat)^l := Nat.pow_pos (by decide)
      have p' : (2 : Nat)^l < 2^256 := Nat.pow_lt_pow_right (by decide) l1
      rw [l4, Falcon1024.sub_eq (by omega) p', Falcon1024.add_eq]; omega
    rw [hz] at R'
    exact R'

/-- The stream in memory. -/
def Str (m : Nat → Nat) (L : List Nat) : Prop := ∀ j, j < L.length → 256 * m (1534 - 2 * j) + m (1535 - 2 * j) = L.getD j 0

theorem mstore_at (m : Nat → Nat) (a v x : Nat) : mstore m a v x = if a ≤ x ∧ x < a + 32 then v / 256^(a + 31 - x) % 256 else m x := rfl

theorem Str.store {m : Nat → Nat} {A L : List Nat} {w sp : Nat} (S : Str m A) (hsp : sp = 1504 - 2 * A.length) (hA : A.length ≤ 575) (hL : L.length ≤ 16)
    (h : ∀ j, j < L.length → d16 w j = L.getD j 0) : Str (mstore m sp w) (A ++ L) := by
  intro j hj
  rw [List.length_append] at hj
  rw [mstore_at, mstore_at]
  by_cases hk : j < A.length
  · rw [if_neg (by omega), if_neg (by omega), S j hk, List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_append_left hk]
  · obtain ⟨k, rfl⟩ := Nat.exists_eq_add_of_le (Nat.le_of_not_lt hk)
    rw [if_pos (by omega), if_pos (by omega), show sp + 31 - (1534 - 2 * (A.length + k)) = 2 * k + 1 by omega,
      show sp + 31 - (1535 - 2 * (A.length + k)) = 2 * k by omega]
    have e : (A ++ L).getD (A.length + k) 0 = L.getD k 0 := by
      rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_append_right (by omega), Nat.add_sub_cancel_left]
    rw [e, ← h k (by omega)]
    show _ = w / 2^(16 * k) % 2^16
    rw [Nat.pow_succ, ← Nat.div_div_eq_div_mul, show (256 : Nat)^(2 * k) = 2^(16 * k) by rw [show (256 : Nat) = 2^8 by rfl, ← Nat.pow_mul]; congr 1; omega]
    omega

section
variable {E : Env3} (hE : HCode E sJds) {T : List Nat} {m : Nat → Nat} {r : Nat} {b : List Nat}
include hE

/-- The loop, from a word with at least one field to reject. -/
theorem loop_run512 {g sp : Nat} (hg : g < 5) (hsp : 32 ≤ sp) (hsp' : sp < 2^64) : ∀ (n : Nat) (L : List Nat) (w f c : Nat), L.length = n → Rej w c L → c < 2^256 → c ≠ 0 → c = 2^15 * f →
    ∃ w', Rej w' 0 (L.filter (· < Q5)) ∧ Run E ⟨12281 + 228 * g, f :: (2^256 - 2 * n) :: w :: sp :: T, m, r⟩ b
      ⟨12325 + 228 * g, (sp - 2 * (L.filter (· < Q5)).length) :: T, mstore m sp w', r⟩ b
  | 0, L, w, f, c, hl, R, hc, h0, e => by obtain ⟨L', _, l1, -⟩ := step512 R hc h0 e; omega
  | n + 1, L, w, f, c, hl, R, hc, h0, e => by
    obtain ⟨L', c', l1, l2, hc', e', R'⟩ := step512 R hc h0 e
    have hn := R.len
    by_cases h : nxb f = 0
    · have z : c' = 0 := by rw [e', h]
      subst z
      have d := R'.done
      rw [l2] at d
      refine ⟨_, by rw [d]; exact R', ?_⟩
      have q := seg_exit hE (T := T) (m := m) (r := r) (b := b) (c := 2^256 - 2 * (n + 1)) (w := w) (sp := sp) hg h
      rw [show wadd (wadd 2 (2^256 - 2 * (n + 1))) sp = sp - 2 * (L.filter (· < Q5)).length by
        rw [d, show L'.length = n by omega, Falcon1024.add_eq, Falcon1024.add_eq]; omega] at q
      exact q
    · have q := seg_loop hE (T := T) (m := m) (r := r) (b := b) (c := 2^256 - 2 * (n + 1)) (w := w) (sp := sp) hg h
      have hn0 : n ≠ 0 := by
        rintro rfl
        refine h (by
          have : c' = 0 := by
            by_cases z : c' = 0
            · exact z
            · obtain ⟨_, _, y, -⟩ := step512 R' hc' z e'; omega
          omega)
      rw [show wadd 2 (2^256 - 2 * (n + 1)) = 2^256 - 2 * n by rw [Falcon1024.add_eq]; omega] at q
      obtain ⟨w', q1, q2⟩ := loop_run512 hg hsp hsp' n L' (nxw w f) (nxb f) c' (by omega) R' hc' (by intro z; rw [z] at e'; omega) e'
      rw [l2] at q1 q2
      exact ⟨w', q1, run_trans q q2⟩

omit hE in
theorem rj_eq {w : Nat} : rj w = wand (wand (wadd (wand w (R16 0x7fff)) (R16 0xffb)) w) (R16 0x8000) := rfl

omit hE in
theorem group_rej {w F : Nat} (hF : F ≤ 16) (hw : w < 2^256) {L : List Nat} (hL : L.length = F) (hl : ∀ k, k < 16 → d16 w k = if k < F then L.getD k 0 else 0) :
    Rej w (rj w) L := by
  have R0 := Rej.start hw
  rw [← rj_eq] at R0
  generalize rj w = x at R0 ⊢
  have := Rej.trunc R0 F (fun j h1 h2 => by
    have h2 : j < 16 := by simpa using h2
    rw [show ((List.range 16).map (d16 w)).getD j 0 = d16 w j by simp [List.getD, h2], hl j h2, if_neg (by omega)]; decide)
  rwa [show ((List.range 16).map (d16 w)).take F = L by
    refine List.ext_getElem (by simp; omega) fun i h1 h2 => ?_
    have h3 : i < 16 := by omega
    simp only [List.getElem_take, List.getElem_map, List.getElem_range]
    rw [hl i h3, if_pos (by omega)]; simp [List.getD, h2]] at this

omit hE in
theorem flag_eq {w x : Nat} {L : List Nat} (R : Rej w x L) : x = 2^15 * wshr 15 x := by
  show _ = 2^15 * (x / 2^15)
  apply Nat.eq_of_testBit_eq; intro i
  rw [Nat.testBit_two_pow_mul, Nat.testBit_div_two_pow]
  by_cases h : 15 ≤ i
  · simp [h]
  · simp only [ge_iff_le, h, decide_false, Bool.false_and]; rw [R.mark]; exact decide_eq_false fun q => by omega

omit hE in
theorem group_fin {w sp : Nat} {A B : List Nat} (S : Str m A) (hsp : sp = 1504 - 2 * A.length) (hA : A.length ≤ 575) (R : Rej w 0 B) :
    Str (mstore m sp w) (A ++ B) ∧ (∀ x, x < 352 → mstore m sp w x = m x) ∧ ∀ x, m x < 256 → mstore m sp w x < 256 := by
  refine ⟨S.store hsp hA R.len R.lane, fun x hx => ?_, fun x hx => ?_⟩
  · rw [mstore_at, if_neg (by omega)]
  · rw [mstore_at]; split
    · exact Nat.mod_lt _ (by decide)
    · exact hx

theorem group_fast {g w sp : Nat} (hg : g < 5) {L : List Nat} (hL : L.length = fld g) (R : Rej w (rj w) L) (h0 : rj w = 0) (h1 : 32 ≤ sp) (h2 : sp < 2^64) :
    ∃ w', Rej w' 0 (L.filter (· < Q5)) ∧ Run E ⟨12152 + 228 * g, [w, sp] ++ T, m, r⟩ b ⟨12325 + 228 * g, (sp - 2 * (L.filter (· < Q5)).length) :: T, mstore m sp w', r⟩ b := by
  have q := seg_fast hE (T := T) (m := m) (r := r) (b := b) (sp := sp) hg h0
  rw [h0] at R
  have d := R.done
  have := R.len
  rw [Falcon1024.sub_eq (by omega) (by omega), ← hL] at q
  rw [d]
  exact ⟨w, R, q⟩

theorem group_slow {g w sp : Nat} (hg : g < 5) {L : List Nat} (hL : L.length = fld g) (hw : w < 2^256) (R : Rej w (rj w) L) (h0 : rj w ≠ 0) (h1 : 32 ≤ sp) (h2 : sp < 2^64) :
    ∃ w', Rej w' 0 (L.filter (· < Q5)) ∧ Run E ⟨12152 + 228 * g, [w, sp] ++ T, m, r⟩ b ⟨12325 + 228 * g, (sp - 2 * (L.filter (· < Q5)).length) :: T, mstore m sp w', r⟩ b := by
  have q := seg_slow hE (T := T) (m := m) (r := r) (b := b) (sp := sp) hg h0
  have hx := rj_lt hw
  generalize rj w = x at *
  rw [← hL] at q
  obtain ⟨w', q1, q2⟩ := loop_run512 hE (T := T) (m := m) (r := r) (b := b) hg h1 h2 _ L w _ _ rfl R hx h0 (flag_eq R)
  exact ⟨w', q1, run_trans q q2⟩

/-- A group. -/
theorem group_run {g w sp : Nat} (hg : g < 5) (hw : w < 2^256) {L : List Nat} (hL : L.length = fld g) (hl : ∀ k, k < 16 → d16 w k = if k < fld g then L.getD k 0 else 0)
    {A : List Nat} (S : Str m A) (hsp : sp = 1504 - 2 * A.length) (hA : A.length ≤ 575) :
    ∃ m', Run E ⟨12152 + 228 * g, w :: sp :: T, m, r⟩ b ⟨12325 + 228 * g, (1504 - 2 * (A ++ L.filter (· < Q5)).length) :: T, m', r⟩ b ∧
      Str m' (A ++ L.filter (· < Q5)) ∧ (∀ x, x < 352 → m' x = m x) ∧ ∀ x, m x < 256 → m' x < 256 := by
  have R := group_rej (F := fld g) (by unfold fld; split <;> decide) hw hL hl
  have key : ∃ w', Rej w' 0 (L.filter (· < Q5)) ∧ Run E ⟨12152 + 228 * g, [w, sp] ++ T, m, r⟩ b ⟨12325 + 228 * g, (sp - 2 * (L.filter (· < Q5)).length) :: T, mstore m sp w', r⟩ b := by
    by_cases h0 : rj w = 0
    · exact group_fast hE hg hL R h0 (by omega) (by omega)
    · exact group_slow hE hg hL hw R h0 (by omega) (by omega)
  obtain ⟨w', R', q⟩ := key
  rw [show sp - 2 * (L.filter (· < Q5)).length = 1504 - 2 * (A ++ L.filter (· < Q5)).length by rw [List.length_append]; omega] at q
  exact ⟨_, q, group_fin S hsp hA R'⟩
end

end Falcon512.H
