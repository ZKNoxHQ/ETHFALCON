/- SPDX-License-Identifier: MIT
   Soundness of the analysis of `Falcon1024v/Ph.lean`, after Falcon512/PhS.lean. -/
import Falcon1024v.Ph
import Falcon4x.Ring
set_option autoImplicit false

namespace Falcon1024v
open Falcon4x MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS (wadd wmul wsub wshr wshl wand wmulmod)
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)
open Falcon512 (MHI M14 SCALE ALL carry recover wm_all)

theorem mkLp_eq {β : Type} (f : Fm) (lp ln hp hn : Nat) (c : List Nat) (n : Nat) (k : Lp → β) :
    mkLp f lp ln hp hn c n k = k ⟨f, lp, ln, hp, hn, c, n⟩ := by simp only [mkLp, fN_eq]

theorem mkPp_eq {β : Type} (f : Fm) (ap an lp ln hp hn : Nat) (c : List Nat) (n : Nat) (k : Pp → β) :
    mkPp f ap an lp ln hp hn c n k = k ⟨f, ap, an, lp, ln, hp, hn, c, n⟩ := by simp only [mkPp, fN_eq]

/-! Facts. -/

section
variable (xs xp : Nat → Nat → Nat) (ρ : Va)

/-- Lane j of the word i of a family. -/
def Xg : Fm → Nat → Nat → Nat
  | .s, i, j => xs i j
  | .p, i, j => xp i j
  | .t a k, i, j =>
    if i = 0 then T (dg (ρ.n a)) (dg (ρ.n k)) j % 2^16 else if i = 1 then T (dg (ρ.n a)) (dg (ρ.n k)) j / 2^16
    else if i = 2 then T (dg (ρ.n a)) (dg (ρ.n k)) (j + 8) % 2^16 else if i = 3 then T (dg (ρ.n a)) (dg (ρ.n k)) (j + 8) / 2^16 else 0

/-- The combination. -/
def cb (f : Fm) (c : List Nat) (n j : Nat) : Nat := dot c (fun i => Xg xs xp ρ f i j) + n

def LpOK (L : Lp) (v : Nat) : Prop :=
  ∃ l : Nat → Int, (∃ k : Int, (v : Int) = PI 8 l + 2^256 * k) ∧ ∀ j, j < 8 →
    (L.lp : Int) - L.ln ≤ l j ∧ l j ≤ (L.hp : Int) - L.hn ∧ Mq (l j) (cb xs xp ρ L.f L.c L.n j : Nat)

def PpOK (P : Pp) (v : Nat) : Prop :=
  ∃ A R e : Nat → Int, (∃ k : Int, (v : Int) = PI 8 A + 2^256 * k) ∧ ∀ j, j < 8 →
    12289 * A j = 2^32 * R j + e j ∧ -(P.an : Int) ≤ A j ∧ A j ≤ P.ap ∧
    (P.lp : Int) - P.ln ≤ e j ∧ e j ≤ (P.hp : Int) - P.hn ∧ Mq (R j) (cb xs xp ρ P.f P.c P.n j : Nat)

/-- The word is a half of the product of a word of residues and of a word of the key. -/
def HfOK (a k d v : Nat) : Prop :=
  (∀ j, T (dg (ρ.n a)) (dg (ρ.n k)) j ≤ 2416017408) ∧ (∀ j, j < 8 → T (dg (ρ.n a)) (dg (ρ.n k)) j + T (dg (ρ.n a)) (dg (ρ.n k)) (j + 8) ≤ 2416017408) ∧ v = P 8 fun j => T (dg (ρ.n a)) (dg (ρ.n k)) (j + d)

def GOK : G → Nat → Prop
  | .no, _ => True
  | .key, v => ∀ j, j < 8 → dg v j ≤ 12288
  | .lo a k, v => HfOK ρ a k 0 v
  | .hi a k, v => HfOK ρ a k 8 v
  | .lin L, v => LpOK xs xp ρ L v
  | .ph P, v => PpOK xs xp ρ P v

variable {xs xp ρ}

theorem fm_ok {f g r : Fm} {c d : List Nat} (h : fm f g c d = some r) (j : Nat) :
    dot c (fun i => Xg xs xp ρ f i j) = dot c (fun i => Xg xs xp ρ r i j) ∧
    dot d (fun i => Xg xs xp ρ g i j) = dot d (fun i => Xg xs xp ρ r i j) := by
  unfold fm at h
  split at h
  · cases h; exact ⟨rfl, rfl⟩
  · cases h; exact ⟨rfl, rfl⟩
  · cases e : f.eq g
    · rw [e] at h; cases h
    · rw [e] at h; cases h
      rw [Fm.eq_sound e]; exact ⟨rfl, rfl⟩

theorem cb_add {f g r : Fm} {c d : List Nat} (h : fm f g c d = some r) (n m j : Nat) :
    Mq ((cb xs xp ρ f c n j : Nat) + (cb xs xp ρ g d m j : Nat)) (cb xs xp ρ r (cAdd c d id) ((n + m) % 12289) j : Nat) := by
  obtain ⟨f1, f2⟩ := fm_ok (xs := xs) (xp := xp) (ρ := ρ) h j
  obtain ⟨w, hw⟩ := dot_add c d (fun i => Xg xs xp ρ r i j)
  unfold cb
  rw [f1, f2]
  exact ⟨((n + m) / 12289 : Nat) - w, by omega⟩

theorem cb_mul (k : Nat) (f : Fm) (c : List Nat) (n j : Nat) :
    Mq (k * (cb xs xp ρ f c n j : Nat)) (cb xs xp ρ f (cMul k c id) (k * n % 12289) j : Nat) := by
  obtain ⟨w, hw⟩ := dot_mul k c (fun i => Xg xs xp ρ f i j)
  unfold cb
  refine ⟨((k * n) / 12289 : Nat) - w, ?_⟩
  have e : (k : Int) * ((dot c (fun i => Xg xs xp ρ f i j) + n : Nat) : Int) = (k * dot c (fun i => Xg xs xp ρ f i j) : Nat) + (k * n : Nat) := by
    simp only [Int.natCast_mul, Int.natCast_add, Int.mul_add]
  rw [e]; omega

theorem cb_sub {f g r : Fm} {c d : List Nat} (h : fm f g c d = some r) (n m j : Nat) :
    Mq ((cb xs xp ρ f c n j : Nat) - (cb xs xp ρ g d m j : Nat)) (cb xs xp ρ r (cAdd c (cMul 12288 d id) id) ((n + 12288 * m) % 12289) j : Nat) := by
  obtain ⟨f1, f2⟩ := fm_ok (xs := xs) (xp := xp) (ρ := ρ) h j
  obtain ⟨w, hw⟩ := dot_add c (cMul 12288 d id) (fun i => Xg xs xp ρ r i j)
  obtain ⟨u, hu⟩ := dot_mul 12288 d (fun i => Xg xs xp ρ r i j)
  unfold cb
  rw [f1, f2]
  exact ⟨((n + 12288 * m) / 12289 : Nat) - w - u - dot d (fun i => Xg xs xp ρ r i j) - m, by omega⟩

/-! The rules. -/

theorem wadd_PI {a b : Nat} {l m : Nat → Int} {k k' : Int} (e : (a : Int) = PI 8 l + 2^256 * k) (e' : (b : Int) = PI 8 m + 2^256 * k') :
    ((wadd a b : Nat) : Int) = (PI 8 fun j => l j + m j) + 2^256 * (k + k' - ((a + b) / 2^256 : Nat)) := by
  rw [← PI_add]
  have : wadd a b = (a + b) % 2^256 := rfl
  rw [this]; omega

theorem wsub_PI {a b : Nat} {l m : Nat → Int} {k k' : Int} (e : (a : Int) = PI 8 l + 2^256 * k) (e' : (b : Int) = PI 8 m + 2^256 * k') :
    ((wsub a b : Nat) : Int) = (PI 8 fun j => l j - m j) + 2^256 * (k - k' + 1 + (b / 2^256 : Nat) - ((a + (2^256 - b % 2^256)) / 2^256 : Nat)) := by
  rw [← PI_sub]
  have : wsub a b = (a + (2^256 - b % 2^256)) % 2^256 := rfl
  rw [this]; omega

theorem wmul_PI {a : Nat} {l : Nat → Int} {c : Int} (k : Nat) (e : (a : Int) = PI 8 l + 2^256 * c) :
    ((wmul k a : Nat) : Int) = (PI 8 fun j => k * l j) + 2^256 * (k * c - ((k * a) / 2^256 : Nat)) := by
  rw [← PI_mul]
  have : wmul k a = (k * a) % 2^256 := rfl
  have e2 : ((k * a : Nat) : Int) = k * PI 8 l + 2^256 * (k * c) := by rw [Int.natCast_mul, e]; grind
  rw [this]; omega

theorem lAdd_ok {L M : Lp} {a b : Nat} (hx : LpOK xs xp ρ L a) (hy : LpOK xs xp ρ M b) : GOK xs xp ρ (lAdd L M) (wadd a b) := by
  unfold lAdd
  split
  · rename_i f hf
    rw [cAdd_eq, mkLp_eq]
    obtain ⟨l, ⟨k, e⟩, hl⟩ := hx
    obtain ⟨m, ⟨k', e'⟩, hm⟩ := hy
    refine ⟨fun j => l j + m j, ⟨_, wadd_PI e e'⟩, fun j hj => ?_⟩
    obtain ⟨h1, h2, h3⟩ := hl j hj
    obtain ⟨h1', h2', h3'⟩ := hm j hj
    exact ⟨by simp only; omega, by simp only; omega, (h3.add h3').trans (cb_add hf _ _ j)⟩
  · trivial

theorem lSub_ok {L M : Lp} {a b : Nat} (hx : LpOK xs xp ρ L a) (hy : LpOK xs xp ρ M b) : GOK xs xp ρ (lSub L M) (wsub a b) := by
  unfold lSub
  split
  · rename_i f hf
    rw [cMul_eq, cAdd_eq, mkLp_eq]
    obtain ⟨l, ⟨k, e⟩, hl⟩ := hx
    obtain ⟨m, ⟨k', e'⟩, hm⟩ := hy
    refine ⟨fun j => l j - m j, ⟨_, wsub_PI e e'⟩, fun j hj => ?_⟩
    obtain ⟨h1, h2, h3⟩ := hl j hj
    obtain ⟨h1', h2', h3'⟩ := hm j hj
    refine ⟨by simp only; omega, by simp only; omega, Mq.trans ?_ (cb_sub hf _ _ j)⟩
    have := h3.add h3'.neg
    rw [← Int.sub_eq_add_neg, ← Int.sub_eq_add_neg] at this
    exact this
  · trivial

theorem pAdd_ok {L M : Pp} {a b : Nat} (hx : PpOK xs xp ρ L a) (hy : PpOK xs xp ρ M b) : GOK xs xp ρ (pAdd L M) (wadd a b) := by
  unfold pAdd
  split
  · rename_i f hf
    rw [cAdd_eq, mkPp_eq]
    obtain ⟨l, r, s, ⟨k, e⟩, hl⟩ := hx
    obtain ⟨m, r', s', ⟨k', e'⟩, hm⟩ := hy
    refine ⟨fun j => l j + m j, fun j => r j + r' j, fun j => s j + s' j, ⟨_, wadd_PI e e'⟩, fun j hj => ?_⟩
    obtain ⟨h1, h2, h3, h4, h5, h6⟩ := hl j hj
    obtain ⟨h1', h2', h3', h4', h5', h6'⟩ := hm j hj
    simp only
    exact ⟨by omega, by omega, by omega, by omega, by omega, (h6.add h6').trans (cb_add hf _ _ j)⟩
  · trivial

theorem pSub_ok {L M : Pp} {a b : Nat} (hx : PpOK xs xp ρ L a) (hy : PpOK xs xp ρ M b) : GOK xs xp ρ (pSub L M) (wsub a b) := by
  unfold pSub
  split
  · rename_i f hf
    rw [cMul_eq, cAdd_eq, mkPp_eq]
    obtain ⟨l, r, s, ⟨k, e⟩, hl⟩ := hx
    obtain ⟨m, r', s', ⟨k', e'⟩, hm⟩ := hy
    refine ⟨fun j => l j - m j, fun j => r j - r' j, fun j => s j - s' j, ⟨_, wsub_PI e e'⟩, fun j hj => ?_⟩
    obtain ⟨h1, h2, h3, h4, h5, h6⟩ := hl j hj
    obtain ⟨h1', h2', h3', h4', h5', h6'⟩ := hm j hj
    simp only
    refine ⟨by omega, by omega, by omega, by omega, by omega, Mq.trans ?_ (cb_sub hf _ _ j)⟩
    have := h6.add h6'.neg
    rw [← Int.sub_eq_add_neg, ← Int.sub_eq_add_neg] at this
    exact this
  · trivial

theorem pMul_ok (k : Nat) {L : Lp} {a : Nat} (hx : LpOK xs xp ρ L a) : GOK xs xp ρ (pMul k L) (wmul k a) := by
  unfold pMul
  rw [fN_eq, fN_eq, cMul_eq, mkPp_eq]
  obtain ⟨l, ⟨c, e⟩, hl⟩ := hx
  have hd := Nat.div_add_mod (12289 * k) (2^32)
  generalize 12289 * k / 2^32 = w at *
  generalize 12289 * k % 2^32 = d at *
  refine ⟨fun j => k * l j, fun j => w * l j, fun j => d * l j, ⟨_, wmul_PI k e⟩, fun j hj => ?_⟩
  obtain ⟨h1, h2, h3⟩ := hl j hj
  have a1 := Int.mul_le_mul_of_nonneg_left h1 (Int.natCast_nonneg d)
  have a2 := Int.mul_le_mul_of_nonneg_left h2 (Int.natCast_nonneg d)
  have b1 := Int.mul_le_mul_of_nonneg_left (show -((L.ln - L.lp : Nat) : Int) ≤ l j by omega) (Int.natCast_nonneg k)
  have b2 := Int.mul_le_mul_of_nonneg_left (show l j ≤ ((L.hp - L.hn : Nat) : Int) by omega) (Int.natCast_nonneg k)
  have hd : (12289 : Int) * k = 2^32 * w + d := by omega
  simp only [Int.natCast_mul] at *
  refine ⟨?_, ?_, b2, ?_, ?_, ((Mq.rfl' _).mul h3).trans (cb_mul w _ _ _ j)⟩
  · rw [← Int.mul_assoc, hd, Int.add_mul, Int.mul_assoc]
  · rw [Int.mul_neg] at b1; exact b1
  · rw [Int.mul_sub] at a1; exact a1
  · rw [Int.mul_sub] at a2; exact a2

theorem pCst_ok (k : Nat) {P : Pp} {a : Nat} (hx : PpOK xs xp ρ P a) : GOK xs xp ρ (pCst k P) (wadd k a) := by
  unfold pCst
  rw [fN_eq, bif_beq]
  split
  · rename_i h
    rw [fN_eq, fN_eq, mkPp_eq]
    obtain ⟨l, r, s, ⟨c, e⟩, hl⟩ := hx
    generalize k % 2^32 = d at *
    have hk : (k : Int) = PI 8 (fun _ => (d : Int)) + 2^256 * 0 := by rw [PI_cast, ← R1_P, h]; omega
    refine ⟨fun j => d + l j, fun j => (12289 * d / 2^32 : Nat) + r j, fun j => (12289 * d % 2^32 : Nat) + s j, ⟨_, wadd_PI hk e⟩, fun j hj => ?_⟩
    obtain ⟨h1, h2, h3, h4, h5, z, h6⟩ := hl j hj
    simp only
    refine ⟨by omega, by omega, by omega, by omega, by omega, z + ((P.n + 12289 * d / 2^32) / 12289 : Nat), ?_⟩
    unfold cb at h6 ⊢
    omega
  · trivial

theorem pRec_ok {P : Pp} {v : Nat} (hx : PpOK xs xp ρ P v) (hv : v < 2^256) :
    GOK xs xp ρ (pRec P) (wand M14 (wmulmod SCALE (wand MHI v) ALL)) := by
  unfold pRec
  rw [fN_eq, fN_eq]
  cases c : (Nat.ble (P.ap / 2^32 + 1) (2^32) && Nat.ble (P.an / 2^32 + 2) (2^32) && Nat.ble (P.ln + 12289 * (P.an / 2^32 + 2) + 16383 * 12289) P.lp && Nat.blt (P.hp + 12289 * (P.ap / 2^32 + 1)) (2^32 + P.hn))
  · trivial
  rw [Bool.cond_true]
  simp only [Bool.and_eq_true, Nat.ble_eq, Nat.blt_eq] at c
  obtain ⟨⟨⟨c1, c2⟩, c3⟩, c4⟩ := c
  obtain ⟨A, R, e, ⟨k, hk⟩, hA⟩ := hx
  have q := carry _ _ c1 c2 8 v 0 A k hv (by rw [hk]; omega) (by omega) (by omega) (fun j hj => by
    obtain ⟨_, h2, h3, _⟩ := hA j hj
    omega)
  obtain ⟨r, r1, r2⟩ := recover v hv R (fun j hj => by
    obtain ⟨C, t, q1, q2, q3⟩ := q j hj
    obtain ⟨h1, _, _, h4, h5, _⟩ := hA j hj
    exact ⟨t, e j + 12289 * C, by omega, by omega, by omega⟩)
  rw [r1]
  refine ⟨fun j => (r j : Int), ⟨0, by rw [PI_cast]; omega⟩, fun j hj => ?_⟩
  exact ⟨by simp only; omega, by have := (r2 j hj).1; simp only; omega, (r2 j hj).2.trans (hA j hj).2.2.2.2.2⟩

theorem lpOK_of {f : Fm} {h : Nat} {c : List Nat} {n v : Nat} (m : Nat → Nat) (e : v = P 8 m)
    (H : ∀ j, j < 8 → m j ≤ h ∧ Mq (m j) (cb xs xp ρ f c n j : Nat)) : LpOK xs xp ρ ⟨f, 0, 0, h, 0, c, n⟩ v := by
  refine ⟨fun j => (m j : Int), ⟨0, by rw [PI_cast, e]; omega⟩, fun j hj => ?_⟩
  have := H j hj
  exact ⟨by simp only; omega, by simp only; omega, this.2⟩

/-- Nonnegative lanes: they are the combination. -/
theorem LpOK.cab {L : Lp} {v h : Nat} (H : LpOK xs xp ρ L v) (h1 : L.ln ≤ L.lp) (h2 : L.hp ≤ h + L.hn) (hh : h < 2^32) (hv : v < 2^256) :
    ∀ j, j < 8 → dg v j ≤ h ∧ Mq (dg v j) (cb xs xp ρ L.f L.c L.n j : Nat) := by
  obtain ⟨l, ⟨k, e⟩, hl⟩ := H
  have e1 : PI 8 l = (P 8 fun j => (l j).toNat : Nat) := by
    rw [← PI_cast]
    apply PI_congr
    intro j hj
    have := hl j hj
    omega
  have l1 : ∀ j, j < 8 → (l j).toNat < 2^32 := by intro j hj; have := hl j hj; omega
  have l2 := P_lt 8 _ l1
  rw [show 32 * 8 = 256 by rfl] at l2
  have e2 : v = P 8 fun j => (l j).toNat := by
    generalize P 8 (fun j => (l j).toNat) = p at *
    omega
  intro j hj
  rw [e2, dg_P 8 _ l1 j hj]
  obtain ⟨h1, h2, z, h3⟩ := hl j hj
  exact ⟨by omega, z, by omega⟩

theorem LpOK.can {L : Lp} {v : Nat} (H : LpOK xs xp ρ L v) (hc : can L = true) (hv : v < 2^256) :
    ∀ j, j < 8 → dg v j ≤ 12288 ∧ Mq (dg v j) (cb xs xp ρ L.f L.c L.n j : Nat) := by
  simp only [Falcon1024v.can, Bool.and_eq_true, Nat.ble_eq] at hc
  exact H.cab hc.1 hc.2 (by decide) hv

theorem LpOK.cad {L : Lp} {v : Nat} (H : LpOK xs xp ρ L v) (hc : cad L = true) (hv : v < 2^256) :
    ∀ j, j < 8 → dg v j ≤ 24577 ∧ Mq (dg v j) (cb xs xp ρ L.f L.c L.n j : Nat) := by
  simp only [Falcon1024v.cad, Bool.and_eq_true, Nat.ble_eq] at hc
  exact H.cab hc.1 hc.2 (by decide) hv

end

end Falcon1024v
