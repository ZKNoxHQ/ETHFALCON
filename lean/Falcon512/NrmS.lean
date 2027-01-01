/- SPDX-License-Identifier: MIT
   Soundness of the checks of Falcon512/Chk.lean: the squared norms, the range checks, the decision. -/
import Falcon512.FrmS
set_option autoImplicit false

namespace Falcon512
open Falcon4x MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS (wadd wmul wsub wshr wshl wand wor wmulmod)
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)

theorem rsum_le (f : Nat → Nat) (b : Nat) : ∀ n, (∀ i, i < n → f i ≤ b) → rsum f n ≤ n * b
  | 0, _ => by simp [rsum]
  | n + 1, h => by
    have := rsum_le f b n fun i hi => h i (by omega)
    have := h n (by omega)
    simp only [rsum, Nat.succ_mul]; omega

theorem isC0_val {ρ : Va} {v : V} (h : isC0 v = true) : v.val ρ = 0 := by
  unfold isC0 at h
  split at h
  · rfl
  · cases h

theorem qs_le (B y : Nat) (hB : B ≤ 12288) (l : ∀ j, j < 8 → dg y j ≤ B) : qs B y ≤ 8 * 2^28 := by
  refine rsum_le _ _ 8 fun i hi => ?_
  have a := l i hi
  exact Nat.le_trans (Nat.mul_le_mul a (Nat.sub_le B _)) (Nat.le_trans (Nat.mul_le_mul hB hB) (by decide))

section
variable {E : Env3} {ρ : Va} {t : Tt} {b : Fo}

theorem swP_ok (H : OpT E ρ t) {s m : Nat} {v f : V} (h : swP t s m v = some f) : v.val ρ = swF s m (f.val ρ) := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold swP at h
  split at h
  · rename_i u r h1
    split at h
    · rename_i u1 h2
      split at h
      · rename_i u2 h3
        split at h
        · rename_i x r' h4
          split at h
          · rename_i r'' h5
            cases c : (veq r r' && veq r r'')
            · rw [c] at h; cases h
            rw [c, Bool.cond_true] at h
            cases h
            rw [Bool.and_eq_true] at c
            have c1 := veq_sound c.1
            have c2 := veq_sound c.2
            subst c1 c2
            have e1 : v.val ρ = u.val ρ ^^^ f.val ρ := ar_ok tk h1 (by simp)
            have e2 : u.val ρ = wmul (2^s + 1) (u1.val ρ) := byC_ok tk h2
            have e3 : u1.val ρ = wand m (u2.val ρ) := byC_ok tk h3
            have e4 : u2.val ρ = x.val ρ ^^^ f.val ρ := ar_ok tk h4 (by simp)
            have e5 : x.val ρ = wshr s (f.val ρ) := byC_ok tk h5
            unfold swF
            rw [e1, e2, e3, e4, e5]
          · cases h
        · cases h
      · cases h
    · cases h
  · cases h

theorem reP_ok (H : OpT E ρ t) {v f : V} (h : reP t v = some f) : v.val ρ = reflF (f.val ρ) := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold reP at h
  split at h
  · rename_i v1 h1
    split at h
    · rename_i v2 h2
      split at h
      · rename_i a g m h3
        cases c : (Nat.beq a (2^128) && Nat.beq m ALL)
        · rw [c] at h; cases h
        rw [c, Bool.cond_true] at h
        cases h
        rw [Bool.and_eq_true] at c
        have c1 := Nat.eq_of_beq_eq_true c.1
        have c2 := Nat.eq_of_beq_eq_true c.2
        have e3 : v2.val ρ = wmulmod a (f.val ρ) m := ar_ok tk h3 (by simp)
        unfold reflF
        rw [swP_ok H h1, swP_ok H h2, e3, c1, c2]
      · cases h
    · cases h
  · cases h

theorem pkP_ok (H : OpT E ρ t) {c : Nat} {v : V} {y1 y2 : Nat} (h : pkP t c v y1 y2 = true) : v.val ρ = wsub c (ρ.n y1 ||| wshl 16 (ρ.n y2)) := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold pkP at h
  split at h
  · rename_i o h1
    split at h
    · rename_i a s h2
      rw [Bool.and_eq_true] at h
      obtain ⟨h3, h4⟩ := h
      split at h4
      · rename_i z h5
        have h3 := veq_sound h3
        have h4 := veq_sound h4
        subst h3 h4
        have e1 : v.val ρ = wsub c (o.val ρ) := byC_ok tk h1
        have e2 : o.val ρ = ρ.n y1 ||| s.val ρ := ar_ok tk h2 (by simp)
        have e3 : s.val ρ = wshl 16 (ρ.n y2) := byC_ok tk h5
        rw [e1, e2, e3]
      · cases h4
    · cases h
  · cases h

theorem doP_ok (H : OpT E ρ t) {c : Nat} {v : V} {y1 y2 : Nat} (h : doP t c v y1 y2 = true) : v.val ρ = dotF c (ρ.n y1) (ρ.n y2) := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold doP at h
  split at h
  · rename_i z h1
    split at h
    · rename_i m1 m2 h2
      split at h
      · rename_i a1 z1 a2 z2 h3 h4
        split at h
        · rename_i r1 a2' h5 h6
          split at h
          · rename_i r2 h7
            simp only [Bool.and_eq_true] at h
            obtain ⟨⟨⟨g1, g2⟩, g3⟩, g4⟩ := h
            split at g4
            · rename_i f hf
              have g1 := veq_sound g1
              have g2 := veq_sound g2
              have g3 := veq_sound g3
              subst g1 g2 g3
              have e1 : v.val ρ = wshr 224 (z.val ρ) := byC_ok tk h1
              have e2 : z.val ρ = wadd (m1.val ρ) (m2.val ρ) := ar_ok tk h2 (by simp)
              have e3 : m1.val ρ = wmul (a1.val ρ) (ρ.n y1) := ar_ok tk h3 (by simp)
              have e4 : m2.val ρ = wmul (a2.val ρ) (ρ.n y2) := ar_ok tk h4 (by simp)
              have e5 : a1.val ρ = wand M16 (r1.val ρ) := byC_ok tk h5
              have e6 : a2.val ρ = wand M16 (a2'.val ρ) := byC_ok tk h6
              have e7 : a2'.val ρ = wshr 16 (r1.val ρ) := byC_ok tk h7
              unfold dotF
              rw [e1, e2, e3, e4, e5, e6, e7, reP_ok H hf, pkP_ok H g4]
            · cases g4
          · cases h
        · cases h
      · cases h
    · cases h
  · cases h

theorem nrC_ok (H : OpT E ρ t) (hv : ∀ i, ρ.n i < 2^256) {B : Nat} (hB : B ≤ 12288) {os : List Nat} (hl : ∀ w, w < 64 → ∀ j, j < 8 → dg (ρ.n (os.getD w 0)) j ≤ B) :
    ∀ (n : Nat) (v : V), n ≤ 32 → nrC t (rep (B * 65537)) os n v = true →
      v.val ρ = rsum (fun w => qs B (ρ.n (os.getD w 0)) + qs B (ρ.n (os.getD (w + 32) 0))) n
  | 0, v, _, h => isC0_val h
  | n + 1, v, hn, h => by
    have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
    have b1 : ∀ w, w < 64 → qs B (ρ.n (os.getD w 0)) ≤ 8 * 2^28 := fun w hw => qs_le B _ hB (hl w hw)
    have b2 := rsum_le (fun w => qs B (ρ.n (os.getD w 0)) + qs B (ρ.n (os.getD (w + 32) 0))) (2^33) n fun w hw => by
      have := b1 w (by omega); have := b1 (w + 32) (by omega); omega
    have b3 := b1 n (by omega)
    have b4 := b1 (n + 32) (by omega)
    have k : ∀ a c : V, v.val ρ = wadd (a.val ρ) (c.val ρ) ∨ v.val ρ = wadd (c.val ρ) (a.val ρ) → doP t (rep (B * 65537)) a (os.getD n 0) (os.getD (n + 32) 0) = true → nrC t (rep (B * 65537)) os n c = true →
        v.val ρ = rsum (fun w => qs B (ρ.n (os.getD w 0)) + qs B (ρ.n (os.getD (w + 32) 0))) (n + 1) := by
      intro a c e h1 h2
      have e1 := doP_ok H h1
      rw [dotF_ok B _ _ hB (hv _) (hv _) (hl _ (by omega)) (hl _ (by omega))] at e1
      have e2 := nrC_ok H hv hB hl n c (by omega) h2
      have w : ∀ x y : Nat, wadd x y = (x + y) % 2^256 := fun _ _ => rfl
      rw [w, w, e1, e2] at e
      simp only [rsum]
      generalize rsum (fun w => qs B (ρ.n (os.getD w 0)) + qs B (ρ.n (os.getD (w + 32) 0))) n = S at *
      have : n * 2^33 ≤ 32 * 2^33 := Nat.mul_le_mul_right _ (by omega)
      omega
    unfold nrC at h
    split at h
    · rename_i x y hx
      have e : v.val ρ = wadd (x.val ρ) (y.val ρ) := ar_ok tk hx (by simp)
      rw [Bool.or_eq_true, Bool.and_eq_true, Bool.and_eq_true] at h
      rcases h with ⟨h1, h2⟩ | ⟨h1, h2⟩
      · exact k x y (Or.inl e) h1 h2
      · exact k y x (Or.inr e) h1 h2
    · cases h

/-- The squared norm. -/
theorem chkN_ok (H : OpT E ρ t) (B : FoOK ρ b) (hv : ∀ i, ρ.n i < 2^256) (C : Cg) (h : chkN C t b = true)
    (hl : ∀ w, w < 64 → ∀ j, j < 8 → dg (ρ.n (C.os.getD w 0)) j ≤ 12288) :
    (∀ w, w < 64 → ∀ j, j < 8 → dg (ρ.n (C.sv.getD w 0)) j = sC E.toEnv.cd (8 * w + j)) ∧
    ρ.n C.nrm + rsum (fun w => qs 12288 (ρ.n (C.os.getD w 0)) + qs 12288 (ρ.n (C.os.getD (w + 32) 0))) 32 +
      rsum (fun w => qs 4096 (ρ.n (C.sv.getD w 0)) + qs 4096 (ρ.n (C.sv.getD (w + 32) 0))) 32 = 512 * 37748736 + 512 * 4194304 := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold chkN at h
  rw [Bool.and_eq_true] at h
  obtain ⟨h, hs⟩ := h
  have hs : ∀ w, w < 64 → ∀ j, j < 8 → dg (ρ.n (C.sv.getD w 0)) j = sC E.toEnv.cd (8 * w + j) := fun w hw =>
    lan8_ok (v := .v _) (F := sC E.toEnv.cd) (fun _ _ _ h => sIdC_ok H B h) (List.all_eq_true.mp hs w (List.mem_range.mpr hw))
  refine ⟨hs, ?_⟩
  have hsl : ∀ w, w < 64 → ∀ j, j < 8 → dg (ρ.n (C.sv.getD w 0)) j ≤ 4096 := fun w hw j hj => by
    rw [hs w hw j hj]; exact Nat.le_of_lt (Nat.lt_of_lt_of_le (sF_lt _ _ _) (by decide))
  have b1 := rsum_le (fun w => qs 12288 (ρ.n (C.os.getD w 0)) + qs 12288 (ρ.n (C.os.getD (w + 32) 0))) (2^33) 32 fun w hw => by
      have := qs_le 12288 _ (by omega) (hl w (by omega)); have := qs_le 12288 _ (by omega) (hl (w + 32) (by omega)); omega
  have b2 := rsum_le (fun w => qs 4096 (ρ.n (C.sv.getD w 0)) + qs 4096 (ρ.n (C.sv.getD (w + 32) 0))) (2^33) 32 fun w hw => by
      have := qs_le 4096 _ (by omega) (hsl w (by omega)); have := qs_le 4096 _ (by omega) (hsl (w + 32) (by omega)); omega
  split at h
  · rename_i x s h1
    rw [Bool.and_eq_true] at h
    obtain ⟨h2, h⟩ := h
    split at h
    · rename_i x1 h3
      split at h
      · rename_i s1 h4
        have e1 : ρ.n C.nrm = wsub (x.val ρ) (s.val ρ) := ar_ok tk h1 (by simp)
        have e2 : x.val ρ = wadd (512 * 37748736) (x1.val ρ) := byC_ok tk h3
        have e3 : x1.val ρ = wsub (512 * 4194304) (s1.val ρ) := byC_ok tk h4
        have e4 := nrC_ok H hv (B := 12288) (by decide) hl 32 s (by decide) h2
        have e5 := nrC_ok H hv (B := 4096) (by decide) hsl 32 s1 (by decide) h
        have w : ∀ x y : Nat, wadd x y = (x + y) % 2^256 := fun _ _ => rfl
        have w' : ∀ x y : Nat, wsub x y = (x + (2^256 - y % 2^256)) % 2^256 := fun _ _ => rfl
        -- each term is at most B^2 / 4
        have q : ∀ B y : Nat, (∀ j, j < 8 → dg y j ≤ B) → 4 * qs B y ≤ 8 * (B * B) := by
          intro B y l
          have k : ∀ n, n ≤ 8 → 4 * rsum (fun j => dg y j * (B - dg y j)) n ≤ n * (B * B) := by
            intro n
            induction n with
            | zero => intro _; simp [rsum]
            | succ n ih =>
              intro hn
              have := ih (by omega)
              have g : 4 * (dg y n * (B - dg y n)) ≤ B * B := by
                obtain ⟨c, hc⟩ : ∃ c, B = dg y n + c := ⟨B - dg y n, by have := l n (by omega); omega⟩
                rw [show B - dg y n = c by omega, hc]
                generalize dg y n = a
                have : 0 ≤ ((a : Int) - c) * ((a : Int) - c) := by
                  rcases Int.le_total 0 ((a : Int) - c) with h | h
                  · exact Int.mul_nonneg h h
                  · exact Int.mul_nonneg_of_nonpos_of_nonpos h h
                have e : ((4 * (a * c) : Nat) : Int) + ((a : Int) - c) * ((a : Int) - c) = (((a + c) * (a + c) : Nat) : Int) := by
                  simp only [Int.natCast_mul, Int.natCast_add]; grind
                omega
              simp only [rsum, Nat.succ_mul]; omega
          exact k 8 (Nat.le_refl _)
        have c1 := rsum_le (fun w => qs 12288 (ρ.n (C.os.getD w 0)) + qs 12288 (ρ.n (C.os.getD (w + 32) 0))) (16 * 37748736) 32 fun w hw => by
          have := q 12288 _ (hl w (by omega)); have := q 12288 _ (hl (w + 32) (by omega)); omega
        have c2 := rsum_le (fun w => qs 4096 (ρ.n (C.sv.getD w 0)) + qs 4096 (ρ.n (C.sv.getD (w + 32) 0))) (16 * 4194304) 32 fun w hw => by
          have := q 4096 _ (hsl w (by omega)); have := q 4096 _ (hsl (w + 32) (by omega)); omega
        rw [e1, e2, e3, e4, e5, w, w', w']
        generalize rsum (fun w => qs 12288 (ρ.n (C.os.getD w 0)) + qs 12288 (ρ.n (C.os.getD (w + 32) 0))) 32 = X at *
        generalize rsum (fun w => qs 4096 (ρ.n (C.sv.getD w 0)) + qs 4096 (ρ.n (C.sv.getD (w + 32) 0))) 32 = Y at *
        clear e1 e2 e3 e4 e5 h1 h2 h3 h4 h hl hsl hs w w' q b1 b2
        omega
      · cases h
    · cases h
  · cases h

/-! The ranges. -/

theorem d16_P8 (l : Nat → Nat) (h : ∀ j, j < 8 → l j < 2^32) {m : Nat} (hm : m < 16) : d16 (P 8 l) m = l (m / 2) / 2^(16 * (m % 2)) % 2^16 := by
  have g := dg_P 8 _ h (m / 2) (by omega)
  rw [← g]
  unfold dg d16
  apply Nat.eq_of_testBit_eq; intro i
  simp only [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow]
  by_cases hi : i < 16
  · rw [show i + 16 * (m % 2) + 32 * (m / 2) = i + 16 * m by omega]
    simp [hi, show i + 16 * (m % 2) < 32 by omega]
  · simp [hi]

theorem chn_ok (H : OpT E ρ t) {mk : Nat} {lf : Nat → V → Bool} {Q : Nat → Prop} {N : Nat} (hl : ∀ n v, n < N → lf n v = true → v.val ρ < 2^256 → (mk &&& v.val ρ = 0 ↔ Q n)) :
    ∀ (n : Nat) (v : V), n ≤ N → chn t lf n v = true → (mk &&& v.val ρ = 0 ↔ ∀ i, i < n → Q i)
  | 0, v, _, h => by rw [isC0_val h]; simp
  | n + 1, v, hn, h => by
    have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
    have k : ∀ a c : V, a.val ρ < 2^256 → (v.val ρ = a.val ρ ||| c.val ρ ∨ v.val ρ = c.val ρ ||| a.val ρ) → lf n a = true → chn t lf n c = true →
        (mk &&& v.val ρ = 0 ↔ ∀ i, i < n + 1 → Q i) := by
      intro a c la e h1 h2
      have e : v.val ρ = a.val ρ ||| c.val ρ := by rcases e with e | e; exact e; rw [e, Nat.or_comm]
      rw [e, Nat.and_or_distrib_left, or_zero, hl n a (by omega) h1 la, chn_ok H hl n c (by omega) h2]
      constructor
      · rintro ⟨x, y⟩ i hi
        by_cases c : i = n
        · subst c; exact x
        · exact y i (by omega)
      · intro h; exact ⟨h n (by omega), fun i hi => h i (by omega)⟩
    unfold chn at h
    split at h
    · rename_i x y hx
      have e : v.val ρ = x.val ρ ||| y.val ρ := ar_ok tk hx (by simp)
      rw [Bool.or_eq_true, Bool.and_eq_true, Bool.and_eq_true] at h
      rcases h with ⟨h1, h2⟩ | ⟨h1, h2⟩
      · exact k x y (ar_lt H hx x (by simp)) (Or.inl e) h1 h2
      · exact k y x (ar_lt H hx y (by simp)) (Or.inr e) h1 h2
    · cases h

theorem S4096_P : S4096 = P16 16 fun _ => 4096 := by decide
theorem K14Q_P : K14Q = P16 16 fun _ => 4095 := by decide
theorem BIT14_P : BIT14 = P16 16 fun _ => 16384 := by decide

theorem sleaf (H : OpT E ρ t) (hv : ∀ i, ρ.n i < 2^256) {v : V} {y1 y2 : Nat} {f1 f2 : Nat → Nat} (h : pkP t S4096 v y1 y2 = true) (vl : v.val ρ < 2^256)
    (h1 : ∀ j, j < 8 → dg (ρ.n y1) j = f1 j ∧ f1 j < 2^12) (h2 : ∀ j, j < 8 → dg (ρ.n y2) j = f2 j ∧ f2 j < 2^12) :
    S4096 &&& v.val ρ = 0 ↔ ∀ j, j < 8 → f1 j ≠ 0 ∧ f2 j ≠ 0 := by
  rw [S4096_P, mask_iff _ _ (by decide) vl, pkP_ok H h]
  have e := pack 4096 (ρ.n y1) (ρ.n y2) (by decide) (hv _) (hv _) (fun j hj => by have := h1 j hj; omega) (fun j hj => by have := h2 j hj; omega)
  have e : wsub S4096 (ρ.n y1 ||| wshl 16 (ρ.n y2)) = P 8 fun j => (4096 - dg (ρ.n y1) j) + 2^16 * (4096 - dg (ρ.n y2) j) := e
  rw [e]
  have k : ∀ m, m < 16 → d16 (P 8 fun j => (4096 - dg (ρ.n y1) j) + 2^16 * (4096 - dg (ρ.n y2) j)) m = if m % 2 = 0 then 4096 - f1 (m / 2) else 4096 - f2 (m / 2) := by
    intro m hm
    rw [d16_P8 _ (fun j _ => by omega) hm]
    have a := h1 (m / 2) (by omega); have b := h2 (m / 2) (by omega)
    rw [a.1, b.1]
    rcases Nat.mod_two_eq_zero_or_one m with c | c <;> rw [c] <;> simp <;> omega
  constructor
  · intro g j hj
    have g1 := g (2 * j) (by omega)
    have g2 := g (2 * j + 1) (by omega)
    rw [k _ (by omega), if_pos (by omega), show 2 * j / 2 = j by omega] at g1
    rw [k _ (by omega), if_neg (by omega), show (2 * j + 1) / 2 = j by omega] at g2
    exact ⟨(s2_bit _ (h1 j hj).2).mp g1, (s2_bit _ (h2 j hj).2).mp g2⟩
  · intro g m hm
    rw [k m hm]
    split
    · exact (s2_bit _ (h1 _ (by omega)).2).mpr (g _ (by omega)).1
    · exact (s2_bit _ (h2 _ (by omega)).2).mpr (g _ (by omega)).2

theorem add_fff (w : Nat) (hw : w < 2^256) (h : ∀ j, j < 16 → d16 w j < 2^14) (j : Nat) (hj : j < 16) :
    d16 ((P16 16 (fun _ => 4095) + w) % 2^256) j = 4095 + d16 w j := by
  have e : P16 16 (fun _ => 4095) + w = P16 16 fun j => 4095 + d16 w j := by
    conv => lhs; rw [← P_d16 16 w hw]
    rw [P16_add]
  have l : ∀ j, j < 16 → 4095 + d16 w j < 2^16 := fun j hj => by have := h j hj; omega
  rw [e, Nat.mod_eq_of_lt (P16_lt 16 _ l)]
  exact d16_P 16 _ l j hj

theorem bit14 (k : Nat) (hk : k < 2^14) : 16384 &&& (4095 + k) = 0 ↔ k ≤ 12288 := by
  have e : (16384 &&& (4095 + k)) = if 2^14 ≤ 4095 + k then 2^14 else 0 := by
    apply Nat.eq_of_testBit_eq; intro i
    rw [show (16384 : Nat) = 2^14 by decide, Nat.testBit_and, Nat.testBit_two_pow]
    by_cases hi : 14 = i
    · subst hi
      rw [Nat.testBit_eq_decide_div_mod_eq]
      by_cases c : 2^14 ≤ 4095 + k
      · rw [if_pos c, Nat.testBit_two_pow_self, show (4095 + k) / 2^14 % 2 = 1 by omega]; rfl
      · rw [if_neg c, show (4095 + k) / 2^14 % 2 = 0 by omega]; simp
    · rw [decide_eq_false hi, Bool.false_and]
      by_cases d : 2^14 ≤ 4095 + k
      · rw [if_pos d, Nat.testBit_two_pow, decide_eq_false hi]
      · rw [if_neg d, Nat.zero_testBit]
  rw [e]; split <;> omega

theorem kleaf (H : OpT E ρ t) (B : FoOK ρ b) {n : Nat} {v : V} (h : lfK t b n v = true) (vl : v.val ρ < 2^256) :
    BIT14 &&& v.val ρ = 0 ↔ ∀ m, m < 16 → kC E.toEnv.cd (16 * n + m) ≤ 12288 := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold lfK at h
  split at h
  · rename_i x hx
    split at h
    · rename_i L hL
      have e : v.val ρ = (K14Q + x.val ρ) % 2^256 := byC_ok tk hx
      have xl : x.val ρ < 2^256 := by
        unfold byC at hx
        split at hx
        · rename_i d y ha
          cases c : Nat.beq K14Q d <;> rw [c] at hx <;> cases hx
          exact ar_lt H ha x (by simp)
        · cases hx
      have k : ∀ m, m < 16 → d16 (x.val ρ) m = kC E.toEnv.cd (16 * n + m) := fun m hm =>
        kcC_ok H (by decide) (B _ _ hL) (List.all_eq_true.mp h m (List.mem_range.mpr hm))
      have kl : ∀ m, m < 16 → d16 (x.val ρ) m < 2^14 := fun m hm => by rw [k m hm]; exact kF_lt _ _ _
      rw [BIT14_P, mask_iff _ _ (by decide) vl]
      have g : ∀ m, m < 16 → (16384 &&& d16 (v.val ρ) m = 0 ↔ kC E.toEnv.cd (16 * n + m) ≤ 12288) := by
        intro m hm
        rw [e, K14Q_P, add_fff _ xl kl m hm, bit14 _ (kl m hm), k m hm]
      exact ⟨fun h m hm => (g m hm).mp (h m hm), fun h m hm => (g m hm).mpr (h m hm)⟩
    · cases h
  · cases h

/-- The word of the flags is 0 when no field of s2 is 0 and every coefficient of the key is below q. -/
theorem chkB_ok (H : OpT E ρ t) (B : FoOK ρ b) (hv : ∀ i, ρ.n i < 2^256) (C : Cg) (h : chkB C t b = true)
    (hs : ∀ w, w < 64 → ∀ j, j < 8 → dg (ρ.n (C.sv.getD w 0)) j = sC E.toEnv.cd (8 * w + j)) :
    ρ.n C.bad = 0 ↔ (∀ i, i < 512 → sC E.toEnv.cd i ≠ 0) ∧ ∀ i, i < 512 → kC E.toEnv.cd i ≤ 12288 := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold chkB at h
  split at h
  · rename_i x y h1
    split at h
    · rename_i x1 y1 h2 h3
      rw [Bool.and_eq_true] at h
      have e1 : ρ.n C.bad = x.val ρ ||| y.val ρ := ar_ok tk h1 (by simp)
      have e2 : x.val ρ = S4096 &&& x1.val ρ := byC_ok tk h2
      have e3 : y.val ρ = BIT14 &&& y1.val ρ := byC_ok tk h3
      have c1 := chn_ok H (mk := S4096) (N := 32) (Q := fun n => ∀ j, j < 8 → sC E.toEnv.cd (8 * n + j) ≠ 0 ∧ sC E.toEnv.cd (8 * (n + 32) + j) ≠ 0)
        (fun n v hn hp vl => sleaf H hv hp vl (fun j hj => ⟨hs n (by omega) j hj, sF_lt _ _ _⟩) (fun j hj => ⟨hs (n + 32) (by omega) j hj, sF_lt _ _ _⟩)) 32 x1 (Nat.le_refl _) h.1
      have c2 := chn_ok H (mk := BIT14) (N := 32) (fun n v hn hp vl => kleaf H B hp vl) 32 y1 (Nat.le_refl _) h.2
      rw [e1, or_zero, e2, e3, c1, c2]
      constructor
      · rintro ⟨a, c⟩
        refine ⟨fun i hi => ?_, fun i hi => ?_⟩
        · by_cases d : i < 256
          · have := (a (i / 8) (by omega) (i % 8) (by omega)).1
            rw [show 8 * (i / 8) + i % 8 = i by omega] at this; exact this
          · have := (a (i / 8 - 32) (by omega) (i % 8) (by omega)).2
            rw [show 8 * (i / 8 - 32 + 32) + i % 8 = i by omega] at this; exact this
        · have := c (i / 16) (by omega) (i % 16) (by omega)
          rw [show 16 * (i / 16) + i % 16 = i by omega] at this; exact this
      · rintro ⟨a, c⟩
        exact ⟨fun n hn j hj => ⟨a _ (by omega), a _ (by omega)⟩, fun n hn m hm => c _ (by omega)⟩
    · cases h
  · cases h

/-- The decision. -/
theorem chkR_ok (H : OpT E ρ t) (C : Cg) (h : chkR C t = true) : ρ.n C.res = if ρ.n C.bad = 0 ∧ ρ.n C.nrm ≤ 34034726 then 1 else 0 := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold chkR at h
  split at h
  · rename_i x y h1
    rw [Bool.and_eq_true] at h
    obtain ⟨h2, h3⟩ := h
    split at h2
    · rename_i z hz
      split at h3
      · rename_i z' hz'
        have h2 := veq_sound h2
        have h3 := veq_sound h3
        subst h2 h3
        have e1 : ρ.n C.res = x.val ρ &&& y.val ρ := ar_ok tk h1 (by simp)
        have e2 : x.val ρ = if ρ.n C.bad = 0 then 1 else 0 := ar_ok tk hz (by simp)
        have e3 : y.val ρ = if ρ.n C.nrm < 34034727 then 1 else 0 := byC_ok tk hz'
        rw [e1, e2, e3]
        by_cases a : ρ.n C.bad = 0 <;> by_cases c : ρ.n C.nrm < 34034727
        · rw [if_pos a, if_pos c, if_pos ⟨a, by omega⟩]; rfl
        · rw [if_pos a, if_neg c, if_neg (by omega)]; rfl
        · rw [if_neg a, if_pos c, if_neg (by omega)]; rfl
        · rw [if_neg a, if_neg c, if_neg (by omega)]; rfl
      · cases h3
    · cases h2
  · cases h

end
end Falcon512
