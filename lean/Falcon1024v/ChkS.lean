/- SPDX-License-Identifier: MIT
   Soundness of the checks of Falcon1024v/Chk.lean on the inputs, the range flags and the squared norms. -/
import Falcon1024v.Chk
import Falcon1024v.PhT
set_option autoImplicit false

namespace Falcon1024v
open Falcon4x MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS (wadd wmul wsub wshr wshl wand wor wmulmod)
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)
open Falcon512 (P_or ALL swP reP pkP doP chn COMP dotF dotF_ok qs rsum_le isC0_val reP_ok doP_ok chn_ok reflF low_ok high_ok)

/-- Field i of 16 bits of the words of the calldata from o on. -/
def fl (cd : Nat → UInt8) (o i : Nat) : Nat := d16 (cdword cd (o + 32 * (i / 16))) (i % 16)
/-- Coefficient i of the hashed point: the words of the hash-to-point kernel are in the reverse order. -/
def hp (cd : Nat → UInt8) (i : Nat) : Nat := d16 (cdword cd (8160 - 32 * (i / 16))) (i % 16)

theorem fl_lt (cd : Nat → UInt8) (o i : Nat) : fl cd o i < 2^16 := d16_lt _ _
theorem hp_lt (cd : Nat → UInt8) (i : Nat) : hp cd i < 2^16 := d16_lt _ _

theorem wshr_eq (s v : Nat) (h : s < 256) : wshr s v = v / 2^s := ite_eq_left h
theorem d16_sh (v s j : Nat) : d16 (v / 2^(16 * s)) j = d16 v (s + j) := by
  unfold d16; rw [Nat.div_div_eq_div_mul, ← Nat.pow_add, show 16 * s + 16 * j = 16 * (s + j) by omega]

section
variable {E : Env3} {ρ : Va} {t : Tt}

theorem cdW_ok (H : OpT E ρ t) {k : Nat} {v : V} (h : cdW t k v = true) : v.val ρ = cdword E.toEnv.cd k := by
  unfold cdW at h
  split at h
  · rename_i k' h1
    have e : v.val ρ = cdword E.toEnv.cd k' := ar_ok (H.tok (fun _ _ => 0) (fun _ _ => 0)) h1 (by simp)
    rw [e, Nat.eq_of_beq_eq_true h]
  · cases h

theorem cd_lt (cd : Nat → UInt8) (k : Nat) : cdword cd k < 2^256 :=
  MLDSA.KS.Rec.wordAt_lt _ _ fun _ => UInt8.toNat_lt _

theorem s14P_ok (H : OpT E ρ t) {v x : V} (h : s14P t v = some x) : v.val ρ = s14 (x.val ρ) := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold s14P at h
  split at h
  · rename_i b a h1
    split at h
    · rename_i b1 a1 h2 h3
      split at h
      · rename_i b2 a2 h4 h5
        split at h
        · rename_i x' y h6 h7
          cases c : veq x' y
          · rw [c] at h; cases h
          rw [c, Bool.cond_true] at h; cases h
          have c := veq_sound c
          subst c
          have e1 : v.val ρ = wor (b.val ρ) (a.val ρ) := ar_ok tk h1 (by simp)
          have e2 : b.val ρ = wand POST2 (b1.val ρ) := byC_ok tk h2
          have e3 : a.val ρ = wand POST1 (a1.val ρ) := byC_ok tk h3
          have e4 : b1.val ρ = wmul K2 (b2.val ρ) := byC_ok tk h4
          have e5 : a1.val ρ = wmul K1 (a2.val ρ) := byC_ok tk h5
          have e6 : b2.val ρ = wand PRE2 (x.val ρ) := byC_ok tk h6
          have e7 : a2.val ρ = wand PRE1 (x.val ρ) := byC_ok tk h7
          rw [e1, e2, e3, e4, e5, e6, e7]; rfl
        · cases h
      · cases h
    · cases h
  · cases h

theorem mvP_ok (H : OpT E ρ t) {m c : Nat} {v x : V} (h : mvP t m c v = some x) : v.val ρ = mv m c (x.val ρ) := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold mvP at h
  split at h
  · rename_i u y h1
    split at h
    · rename_i u1 h2
      split at h
      · rename_i y' h3
        cases q : veq y y'
        · rw [q] at h; cases h
        rw [q, Bool.cond_true] at h; cases h
        have q := veq_sound q
        subst q
        have e1 : v.val ρ = wadd (u.val ρ) (x.val ρ) := ar_ok tk h1 (by simp)
        have e2 : u.val ρ = wmul c (u1.val ρ) := byC_ok tk h2
        have e3 : u1.val ρ = wand m (x.val ρ) := byC_ok tk h3
        rw [e1, e2, e3]; rfl
      · cases h
    · cases h
  · cases h

theorem s16P_ok (H : OpT E ρ t) {v x : V} (h : s16P t v = some x) : v.val ρ = s16 (x.val ρ) := by
  unfold s16P at h
  split at h
  · rename_i a h1
    split at h
    · rename_i b h2
      rw [mvP_ok H h1, mvP_ok H h2, mvP_ok H h]; rfl
    · cases h
  · cases h

theorem swC_ok (H : OpT E ρ t) {w : Nat} {v : V} (h : swC t w v = true) (hf : ∀ i, i < 16 * (w / 2 + 1) → fl E.toEnv.cd 0 i < 2^14) :
    ∀ j, j < 8 → dg (v.val ρ) j = fl E.toEnv.cd 0 (8 * w + j) := by
  unfold swC at h
  split at h
  · rename_i x h1
    have hv := s14P_ok H h1
    have l := cd_lt E.toEnv.cd (32 * (w / 2))
    have f : ∀ j, j < 16 → d16 (cdword E.toEnv.cd (32 * (w / 2))) j = fl E.toEnv.cd 0 (16 * (w / 2) + j) := by
      intro j hj
      unfold fl
      rw [show (16 * (w / 2) + j) / 16 = w / 2 by omega, show (16 * (w / 2) + j) % 16 = j by omega, Nat.zero_add]
    rw [bif_beq] at h
    intro j hj
    split at h
    · rename_i c
      rw [hv, cdW_ok H h, s14_ok _ l (fun j hj => by rw [f j (by omega)]; exact hf _ (by omega)) j hj, f j (by omega), show 16 * (w / 2) + j = 8 * w + j by omega]
    · rename_i c
      split at h
      · rename_i y h2
        have e : x.val ρ = y.val ρ / 2^(16 * 8) := (show _ = wshr 128 (y.val ρ) from byC_ok (H.tok (fun _ _ => 0) (fun _ _ => 0)) h2).trans (wshr_eq _ _ (by decide))
        rw [cdW_ok H h] at e
        rw [hv, e, s14_ok _ (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) l) (fun j hj => by rw [d16_sh, f _ (by omega)]; exact hf _ (by omega)) j hj, d16_sh, f _ (by omega),
          show 16 * (w / 2) + (8 + j) = 8 * w + j by omega]
      · cases h
  · cases h

theorem L128_P : L128 = P16 16 fun j => if j < 8 then 0xffff else 0 := by decide

theorem hwC_ok (H : OpT E ρ t) {w : Nat} {v : V} (h : hwC t w v = true) : ∀ j, j < 8 → dg (v.val ρ) j = hp E.toEnv.cd (8 * w + j) := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold hwC at h
  split at h
  · rename_i x h1
    have hv := s16P_ok H h1
    split at h
    · rename_i y h2
      have hy := cdW_ok H h
      have l := cd_lt E.toEnv.cd (8160 - 32 * (w / 2))
      have f : ∀ j, j < 16 → d16 (cdword E.toEnv.cd (8160 - 32 * (w / 2))) j = hp E.toEnv.cd (16 * (w / 2) + j) := by
        intro j hj
        unfold hp
        rw [show (16 * (w / 2) + j) / 16 = w / 2 by omega, show (16 * (w / 2) + j) % 16 = j by omega]
      rw [bif_beq] at h2
      intro j hj
      split at h2
      · rename_i c
        have e : x.val ρ = L128 &&& y.val ρ := byC_ok tk h2
        rw [hy] at e
        have l' : x.val ρ < 2^128 := by rw [e]; exact Nat.lt_of_le_of_lt Nat.and_le_left (by decide)
        rw [hv, s16_ok _ l' j hj, e, d16_and, L128_P, d16_P 16 _ (fun j _ => by split <;> decide) j (by omega), if_pos hj, Nat.and_comm,
          show (0xffff : Nat) = 2^16 - 1 by decide, Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt (d16_lt _ _), f _ (by omega), show 16 * (w / 2) + j = 8 * w + j by omega]
      · rename_i c
        have e : x.val ρ = y.val ρ / 2^(16 * 8) := (show _ = wshr 128 (y.val ρ) from byC_ok tk h2).trans (wshr_eq _ _ (by decide))
        rw [hy] at e
        have l' : x.val ρ < 2^128 := by rw [e]; omega
        rw [hv, s16_ok _ l' j hj, e, d16_sh, f _ (by omega), show 16 * (w / 2) + (8 + j) = 8 * w + j by omega]
    · cases h
  · cases h

theorem dg_M16 (v j : Nat) (hv : v < 2^256) (hj : j < 8) : dg (wand M16 v) j = d16 v (2 * j) := by
  have e := low_ok (dg v) (fun j _ => dg_lt v j)
  rw [P_dg 8 v hv] at e
  rw [e, dg_P 8 _ (fun _ _ => by omega) j hj, dg_d16]
  have := d16_lt v (2 * j)
  omega

theorem dg_M16s (v j : Nat) (hv : v < 2^256) (hj : j < 8) : dg (wand M16 (wshr 16 v)) j = d16 v (2 * j + 1) := by
  have e := high_ok (dg v) (fun j _ => dg_lt v j)
  rw [P_dg 8 v hv] at e
  rw [e, dg_P 8 _ (fun j _ => by have := dg_lt v j; omega) j hj, dg_d16]
  have := d16_lt v (2 * j)
  omega

theorem kwC_ok (H : OpT E ρ t) {w : Nat} {v : V} (h : kwC t w v = true) : ∀ j, j < 8 → dg (v.val ρ) j = fl E.toEnv.cd 4096 (kix w j) := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold kwC at h
  split at h
  · rename_i x h1
    have hv : v.val ρ = wand M16 (x.val ρ) := byC_ok tk h1
    have l := cd_lt E.toEnv.cd (4096 + 32 * (w / 2))
    have f : ∀ j, j < 16 → d16 (cdword E.toEnv.cd (4096 + 32 * (w / 2))) j = fl E.toEnv.cd 4096 (16 * (w / 2) + j) := by
      intro j hj
      unfold fl
      rw [show (16 * (w / 2) + j) / 16 = w / 2 by omega, show (16 * (w / 2) + j) % 16 = j by omega]
    rw [bif_beq] at h
    intro j hj
    unfold kix
    split at h
    · rename_i c
      rw [hv, cdW_ok H h, dg_M16 _ _ l hj, f _ (by omega), c]; rfl
    · rename_i c
      split at h
      · rename_i y h2
        have e : x.val ρ = wshr 16 (y.val ρ) := byC_ok tk h2
        rw [hv, e, cdW_ok H h, dg_M16s _ _ l hj, f _ (by omega), show w % 2 = 1 by omega]; rfl
      · cases h
  · cases h

/-! The ranges. -/

theorem flC_ok (H : OpT E ρ t) {o i : Nat} (h : flC t o i = true) : ρ.n i = 0 ↔ ∀ k, k < 1024 → fl E.toEnv.cd o k ≤ 12288 := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold flC at h
  split at h
  · rename_i c h1
    have e : ρ.n i = k8000 &&& c.val ρ := byC_ok tk h1
    rw [e, chn_ok H (mk := k8000) (N := 64) (Q := fun n => ∀ m, m < 16 → fl E.toEnv.cd o (16 * n + m) ≤ 12288) (fun n v hn hl _ => by
      unfold lfW at hl
      split at hl
      · rename_i g x h2
        split at hl
        · rename_i x' h3
          rw [Bool.and_eq_true] at hl
          have c := veq_sound hl.1
          subst c
          have e1 : v.val ρ = g.val ρ ||| x.val ρ := ar_ok tk h2 (by simp)
          have e2 : g.val ρ = (k4fff + x.val ρ) % 2^256 := byC_ok tk h3
          rw [e1, e2, cdW_ok H hl.2, Nat.or_comm, Falcon1024.word_bad _ (cd_lt _ _)]
          have f : ∀ j, j < 16 → d16 (cdword E.toEnv.cd (o + 32 * n)) j = fl E.toEnv.cd o (16 * n + j) := by
            intro j hj
            unfold fl
            rw [show (16 * n + j) / 16 = n by omega, show (16 * n + j) % 16 = j by omega]
          exact ⟨fun g j hj => by rw [← f j hj]; exact g j hj, fun g j hj => by rw [f j hj]; exact g j hj⟩
        · cases hl
      · cases hl) 64 c (Nat.le_refl _) h]
    constructor
    · intro g k hk
      have := g (k / 16) (by omega) (k % 16) (by omega)
      rw [show 16 * (k / 16) + k % 16 = k by omega] at this; exact this
    · intro g n hn m hm; exact g _ (by omega)
  · cases h

/-! The squared norms. -/

theorem yP_ok (H : OpT E ρ t) {v x : V} (h : yP t v = some x) : v.val ρ = yF (x.val ρ) := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold yP at h
  split at h
  · rename_i h0 m h1
    split at h
    · rename_i a h2
      split at h
      · rename_i b h3
        split at h
        · rename_i c h4
          split at h
          · rename_i h' h5
            cases q : veq h0 h'
            · rw [q] at h; cases h
            rw [q, Bool.cond_true] at h
            have q := veq_sound q
            subst q
            have e1 : v.val ρ = wsub (h0.val ρ) (m.val ρ) := ar_ok tk h1 (by simp)
            have e2 : m.val ρ = wmul 12289 (a.val ρ) := byC_ok tk h2
            have e3 : a.val ρ = wshr 15 (b.val ρ) := byC_ok tk h3
            have e4 : b.val ρ = wand k8000 (c.val ρ) := byC_ok tk h4
            have e5 : c.val ρ = wadd k4fff (h0.val ρ) := byC_ok tk h5
            have e6 : h0.val ρ = wadd H16 (x.val ρ) := byC_ok tk h
            rw [e1, e2, e3, e4, e5, e6]; rfl
          · cases h
        · cases h
      · cases h
    · cases h
  · cases h

theorem unpack (y : Nat) (hy : y < 2^256) : wand M16 y ||| wshl 16 (wand M16 (wshr 16 y)) = y := by
  have l := low_ok (dg y) (fun j _ => dg_lt y j)
  have h := high_ok (dg y) (fun j _ => dg_lt y j)
  rw [P_dg 8 y hy] at l h
  rw [l, h]
  have k : ∀ j, dg y j / 2^16 < 2^16 := fun j => by have := dg_lt y j; omega
  have e : wshl 16 (P 8 fun j => dg y j / 2^16) = P 8 fun j => 2^16 * (dg y j / 2^16) := by
    have e : wshl 16 (P 8 fun j => dg y j / 2^16) = (P 8 fun j => dg y j / 2^16) * 2^16 % 2^256 := ite_eq_left (by decide)
    rw [e, Nat.mul_comm, P_mul, Nat.mod_eq_of_lt (P_lt 8 _ fun j _ => by have := k j; omega)]
  rw [e, P_or 8 _ _ (fun j _ => by omega) (fun j _ => by have := k j; omega)]
  refine Eq.trans ?_ (P_dg 8 y hy)
  apply P_congr; intro j _
  rw [Nat.or_comm, ← Nat.two_pow_add_eq_or_of_lt (show dg y j % 2^16 < 2^16 by omega)]
  omega

theorem dyP_ok (H : OpT E ρ t) {v y : V} (h : dyP t v = some y) (hy : y.val ρ < 2^256) :
    v.val ρ = dotF COMP (wand M16 (y.val ρ)) (wand M16 (wshr 16 (y.val ρ))) := by
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  unfold dyP at h
  split at h
  · rename_i z h1
    split at h
    · rename_i m1 m2 h2
      split at h
      · rename_i a1 z1 a2 z2 h3 h4
        split at h
        · rename_i r1 a2' y1 z2' h5 h6 h7 h8
          split at h
          · rename_i r2 y2 f h9 h10 hf
            split at h
            · rename_i y' h11
              cases q : (veq r1 r2 && veq y' y1 && veq y' y2)
              · rw [q] at h; cases h
              rw [q, Bool.cond_true] at h
              cases h
              simp only [Bool.and_eq_true] at q
              obtain ⟨⟨g1, g2⟩, g3⟩ := q
              have g1 := veq_sound g1
              have g2 := veq_sound g2
              have g3 := veq_sound g3
              subst g1 g2 g3
              have e1 : v.val ρ = wshr 224 (z.val ρ) := byC_ok tk h1
              have e2 : z.val ρ = wadd (m1.val ρ) (m2.val ρ) := ar_ok tk h2 (by simp)
              have e3 : m1.val ρ = wmul (a1.val ρ) (z1.val ρ) := ar_ok tk h3 (by simp)
              have e4 : m2.val ρ = wmul (a2.val ρ) (z2.val ρ) := ar_ok tk h4 (by simp)
              have e5 : a1.val ρ = wand M16 (r1.val ρ) := byC_ok tk h5
              have e6 : a2.val ρ = wand M16 (a2'.val ρ) := byC_ok tk h6
              have e7 : z1.val ρ = wand M16 (y.val ρ) := byC_ok tk h7
              have e8 : z2.val ρ = wand M16 (z2'.val ρ) := byC_ok tk h8
              have e9 : a2'.val ρ = wshr 16 (r1.val ρ) := byC_ok tk h9
              have e10 : z2'.val ρ = wshr 16 (y.val ρ) := byC_ok tk h10
              have e11 : f.val ρ = wsub COMP (y.val ρ) := byC_ok tk h11
              unfold dotF
              rw [unpack _ hy, e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, reP_ok H hf, e11]
            · cases h
          · cases h
        · cases h
      · cases h
    · cases h
  · cases h

/-- y (2 H - y) for y = (x + H) mod q: H^2 minus the square of the centred x. -/
def tq (x : Nat) : Nat := (x + 6144) % 12289 * (12288 - (x + 6144) % 12289)

theorem tq_le (x : Nat) : tq x ≤ 37748736 := by
  unfold tq
  have h : (x + 6144) % 12289 ≤ 12288 := by omega
  generalize (x + 6144) % 12289 = a at *
  obtain ⟨c, hc⟩ : ∃ c, 12288 = a + c := ⟨12288 - a, by omega⟩
  rw [show 12288 - a = c by omega]
  have : 0 ≤ ((a : Int) - c) * ((a : Int) - c) := by
    rcases Int.le_total 0 ((a : Int) - c) with h | h
    · exact Int.mul_nonneg h h
    · exact Int.mul_nonneg_of_nonpos_of_nonpos h h
  have e : ((4 * (a * c) : Nat) : Int) + ((a : Int) - c) * ((a : Int) - c) = (((a + c) * (a + c) : Nat) : Int) := by
    simp only [Int.natCast_mul, Int.natCast_add]; grind
  rw [← hc] at e
  omega

theorem COMP_rep : COMP = rep (12288 * 65537) := by unfold COMP; rfl

theorem sum2 (u : Nat → Nat) (k : Nat) : rsum (fun j => u (k + 2 * j)) 8 + rsum (fun j => u (k + (2 * j + 1))) 8 = rsum (fun j => u (k + j)) 16 := by
  simp only [rsum, Nat.reduceMul, Nat.reduceAdd, Nat.zero_add]; omega

/-- The sum over the word c of the calldata. -/
def sW (cd : Nat → UInt8) (c : Nat) : Nat := rsum (fun j => tq (fl cd 0 (16 * c + j))) 16
theorem sW_le (cd : Nat → UInt8) (c : Nat) : sW cd c ≤ 16 * 37748736 := rsum_le _ 37748736 16 (fun _ _ => tq_le _)

theorem nstep {v p d S s K n : Nat} (e : v = (p + (2^256 - d % 2^256)) % 2^256) (ih : p + S = K) (hd : d = s) (hs : s ≤ 16 * 37748736) (hS : S ≤ n * (16 * 37748736))
    (hn : n + 1 ≤ 64) (hK : K = 1024 * 37748736) : v + (S + s) = K := by
  have : n * (16 * 37748736) ≤ 63 * (16 * 37748736) := Nat.mul_le_mul_right _ (by omega)
  omega

theorem M16_lt (u : Nat) : wand M16 u < 2^256 := Nat.lt_of_le_of_lt Nat.and_le_left (by decide)

theorem dot_y {y : Nat} (ly : y < 2^256) {g : Nat → Nat} (hy : ∀ j, j < 16 → d16 y j = (g j + 6144) % 12289) :
    dotF COMP (wand M16 y) (wand M16 (wshr 16 y)) = rsum (fun j => tq (g (0 + 2 * j))) 8 + rsum (fun j => tq (g (0 + (2 * j + 1)))) 8 := by
  have b1 : ∀ j, j < 8 → dg (wand M16 y) j = (g (0 + 2 * j) + 6144) % 12289 := fun j hj => by
    rw [dg_M16 _ _ ly hj, hy _ (by omega), Nat.zero_add]
  have b2 : ∀ j, j < 8 → dg (wand M16 (wshr 16 y)) j = (g (0 + (2 * j + 1)) + 6144) % 12289 := fun j hj => by
    rw [dg_M16s _ _ ly hj, hy _ (by omega), Nat.zero_add]
  have l1 := M16_lt y
  have l2 := M16_lt (wshr 16 y)
  generalize wand M16 y = y1 at *
  generalize wand M16 (wshr 16 y) = y2 at *
  rw [COMP_rep, dotF_ok 12288 _ _ (Nat.le_refl _) l1 l2 (fun j hj => by rw [b1 j hj]; omega) (fun j hj => by rw [b2 j hj]; omega)]
  have s1 : qs 12288 y1 = rsum (fun j => tq (g (0 + 2 * j))) 8 := by unfold qs; exact rsum_congr 8 fun j hj => by rw [b1 j hj, tq]
  have s2 : qs 12288 y2 = rsum (fun j => tq (g (0 + (2 * j + 1)))) 8 := by unfold qs; exact rsum_congr 8 fun j hj => by rw [b2 j hj, tq]
  rw [s1, s2]

theorem dot_y16 {y : Nat} (ly : y < 2^256) {g : Nat → Nat} (hy : ∀ j, j < 16 → d16 y j = (g j + 6144) % 12289) :
    dotF COMP (wand M16 y) (wand M16 (wshr 16 y)) = rsum (fun j => tq (g j)) 16 := by
  rw [dot_y ly hy]
  generalize tq = T
  rw [sum2 (fun j => T (g j)) 0]
  exact rsum_congr 16 fun j _ => by rw [Nat.zero_add]

theorem yF_lt (x : Nat) : yF x < 2^256 := by
  unfold yF
  generalize wmul 12289 _ = a
  exact Nat.mod_lt _ (by decide)

theorem dot_yF {x : Nat} {g : Nat → Nat} (f : ∀ j, j < 16 → d16 x j = g j) (hg : ∀ j, j < 16 → g j ≤ 12288) :
    dotF COMP (wand M16 (yF x)) (wand M16 (wshr 16 (yF x))) = rsum (fun j => tq (g j)) 16 := by
  have yf := yF_ok x (fun j hj => by rw [f j hj]; exact hg j hj)
  have l := yF_lt x
  generalize yF x = y at *
  exact dot_y16 l fun j hj => by rw [yf j hj, f j hj]

theorem cd_fl (cd : Nat → UInt8) (n j : Nat) (hj : j < 16) : d16 (cdword cd (32 * n)) j = fl cd 0 (16 * n + j) := by
  unfold fl
  rw [show (16 * n + j) / 16 = n by omega, show (16 * n + j) % 16 = j by omega, Nat.zero_add]

/-- The scalar product of one word of s2. -/
theorem dyval (H : OpT E ρ t) (hf : ∀ i, i < 1024 → fl E.toEnv.cd 0 i ≤ 12288) {n : Nat} (hn : n < 64) {d y x : V} (h4 : dyP t d = some y) (h5 : yP t y = some x)
    (h2 : cdW t (32 * n) x = true) : d.val ρ = sW E.toEnv.cd n := by
  have ey := yP_ok H h5
  rw [cdW_ok H h2] at ey
  have e := dyP_ok H h4 (by rw [ey]; exact yF_lt _)
  rw [ey] at e
  have c := cd_fl E.toEnv.cd n
  have b : ∀ j, j < 16 → fl E.toEnv.cd 0 (16 * n + j) ≤ 12288 := fun j hj => hf _ (by omega)
  rw [e, sW]
  clear e ey h2 h4 h5 hf
  generalize fl E.toEnv.cd 0 = g at *
  generalize cdword E.toEnv.cd (32 * n) = X at *
  exact dot_yF (g := fun j => g (16 * n + j)) c b

theorem nsC_ok (H : OpT E ρ t) (hf : ∀ i, i < 1024 → fl E.toEnv.cd 0 i ≤ 12288) : ∀ (n : Nat) (v : V), n ≤ 64 → nsC t n v = true →
    v.val ρ + rsum (sW E.toEnv.cd) n = NHH
  | 0, v, _, h => by
    unfold nsC at h
    split at h
    · rename_i k
      have e : k = NHH := Nat.eq_of_beq_eq_true h
      subst e
      exact Nat.add_zero _
    · cases h
  | n + 1, v, hn, h => by
    unfold nsC at h
    split at h
    · rename_i p d h1
      rw [Bool.and_eq_true] at h
      obtain ⟨h2, h3⟩ := h
      have ih := nsC_ok H hf n p (by omega) h3
      have e1 : v.val ρ = (p.val ρ + (2^256 - d.val ρ % 2^256)) % 2^256 := ar_ok (H.tok (fun _ _ => 0) (fun _ _ => 0)) h1 (by simp)
      split at h2
      · rename_i y h4
        split at h2
        · rename_i x h5
          exact nstep e1 ih (dyval H hf hn h4 h5 h2) (sW_le _ _) (rsum_le _ _ n fun c _ => sW_le _ _) hn (by unfold NHH; rfl)
        · cases h2
      · cases h2
    · cases h

theorem nrC_ok (H : OpT E ρ t) (hv : ∀ i, ρ.n i < 2^256) {os : List Nat} (hl : ∀ w, w < 128 → ∀ j, j < 8 → dg (ρ.n (os.getD w 0)) j ≤ 12288) :
    ∀ (n : Nat) (v : V), n ≤ 64 → nrC t os n v = true →
      v.val ρ = rsum (fun w => qs 12288 (ρ.n (os.getD w 0)) + qs 12288 (ρ.n (os.getD (w + 64) 0))) n
  | 0, v, _, h => isC0_val h
  | n + 1, v, hn, h => by
    have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
    have b1 : ∀ w, w < 128 → qs 12288 (ρ.n (os.getD w 0)) ≤ 8 * 2^28 := fun w hw => Falcon512.qs_le 12288 _ (Nat.le_refl _) (hl w hw)
    have b2 := rsum_le (fun w => qs 12288 (ρ.n (os.getD w 0)) + qs 12288 (ρ.n (os.getD (w + 64) 0))) (2^33) n fun w hw => by
      have := b1 w (by omega); have := b1 (w + 64) (by omega); omega
    have b3 := b1 n (by omega)
    have b4 := b1 (n + 64) (by omega)
    have k : ∀ a c : V, v.val ρ = wadd (a.val ρ) (c.val ρ) ∨ v.val ρ = wadd (c.val ρ) (a.val ρ) → doP t COMP a (os.getD n 0) (os.getD (n + 64) 0) = true → nrC t os n c = true →
        v.val ρ = rsum (fun w => qs 12288 (ρ.n (os.getD w 0)) + qs 12288 (ρ.n (os.getD (w + 64) 0))) (n + 1) := by
      intro a c e h1 h2
      have e1 := doP_ok H h1
      rw [COMP_rep, dotF_ok 12288 _ _ (Nat.le_refl _) (hv _) (hv _) (hl _ (by omega)) (hl _ (by omega))] at e1
      have e2 := nrC_ok H hv hl n c (by omega) h2
      have w : ∀ x y : Nat, wadd x y = (x + y) % 2^256 := fun _ _ => rfl
      rw [w, w, e1, e2] at e
      simp only [rsum]
      generalize rsum (fun w => qs 12288 (ρ.n (os.getD w 0)) + qs 12288 (ρ.n (os.getD (w + 64) 0))) n = S at *
      have : n * 2^33 ≤ 64 * 2^33 := Nat.mul_le_mul_right _ (by omega)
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

end
end Falcon1024v
