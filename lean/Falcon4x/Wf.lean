/- SPDX-License-Identifier: MIT
   A valuation exists for the operations of a run: each one only uses the results of the ones before. -/
import Falcon4x.LinT
set_option autoImplicit false

namespace Falcon4x
open MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)

def wfV (i : Nat) : V → Bool
  | .v j => Nat.blt j i
  | .c k => Nat.blt k (2^256)
  | .p _ k => Nat.blt k B20

def wfN (i : Nat) (d : Nd) : Bool := d.a.all (wfV i) && okO d.o d.a.length

def wf : List Nd → Nat → Bool
  | [], _ => true
  | d :: l, i => wfN i d && fN (i + 1) fun i => wf l i

def up (ρ : Va) (i x : Nat) : Va := ⟨fun j => if j = i then x else ρ.n j, ρ.b⟩

theorem V.val_congr {ρ ρ' : Va} (hb : ρ'.b = ρ.b) {i : Nat} (h : ∀ j, j < i → ρ'.n j = ρ.n j) {v : V} (hv : wfV i v = true) :
    v.val ρ' = v.val ρ := by
  cases v with
  | v j => exact h j (Nat.blt_eq.mp hv)
  | c k => rfl
  | p b k => simp only [V.val, hb]

theorem vals_congr {ρ ρ' : Va} (hb : ρ'.b = ρ.b) {i : Nat} (h : ∀ j, j < i → ρ'.n j = ρ.n j) : ∀ {a : List V},
    a.all (wfV i) = true → vals ρ' a = vals ρ a
  | [], _ => rfl
  | v :: a, ha => by
    rw [List.all_cons, Bool.and_eq_true] at ha
    show V.val ρ' v :: vals ρ' a = V.val ρ v :: vals ρ a
    rw [V.val_congr hb h ha.1, vals_congr hb h ha.2]

theorem wfV.lt {E : Env3} {ρ : Va} (hB : Bas E ρ) {i : Nat} {v : V} (hv : wfV i v = true) : v.val ρ < 2^256 := by
  cases v with
  | v j => exact hB.v j
  | c k => exact Nat.blt_eq.mp hv
  | p b k => have := hB.b b; have := Nat.blt_eq.mp hv; simp only [V.val]; omega

theorem Bas.up {E : Env3} {ρ : Va} (hB : Bas E ρ) (i x : Nat) (hx : x < 2^256) : Bas E (up ρ i x) :=
  ⟨hB.b, hB.m, fun j => by simp only [Falcon4x.up]; split; exact hx; exact hB.v j, hB.sz, hB.z⟩

theorem wf_ex {E : Env3} : ∀ (l : List Nd) (i : Nat) (ρ : Va), Bas E ρ → wf l i = true →
    ∃ ρ' : Va, ρ'.b = ρ.b ∧ (∀ j, j < i → ρ'.n j = ρ.n j) ∧ Bas E ρ' ∧ SatF E ρ' i l ∧ ∀ d ∈ l, ∀ v ∈ d.a, v.val ρ' < 2^256
  | [], _, ρ, hB, _ => ⟨ρ, rfl, fun _ _ => rfl, hB, trivial, fun _ h => by cases h⟩
  | d :: l, i, ρ, hB, h => by
    simp only [wf, wfN, fN_eq, Bool.and_eq_true] at h
    obtain ⟨⟨h1, h2⟩, h3⟩ := h
    have a1 : ∀ x ∈ vals ρ d.a, x < 2^256 := by
      intro x hx
      obtain ⟨v, hv, rfl⟩ := List.mem_map.mp hx
      exact wfV.lt hB (List.all_eq_true.mp h1 v hv)
    have b1 : d.val E ρ < 2^256 := pv_lt E hB.sz d.o _ _ 0 (by decide) a1 (by simpa [vals] using h2)
    obtain ⟨ρ', e1, e2, e3, e4, e5⟩ := wf_ex l (i + 1) (up ρ i (d.val E ρ)) (hB.up i _ b1) h3
    have e6 : ∀ j, j < i → ρ'.n j = ρ.n j := by
      intro j hj; rw [e2 j (by omega)]; simp only [up]; rw [if_neg (by omega)]
    refine ⟨ρ', e1, e6, e3, ⟨?_, e4⟩, ?_⟩
    · rw [e2 i (by omega)]
      simp only [up, if_true, Nd.val]
      rw [vals_congr (by exact e1) e6 h1]
    · intro x hx
      rcases List.mem_cons.mp hx with rfl | hx
      · intro v hv; exact wfV.lt e3 (List.all_eq_true.mp h1 v hv)
      · exact e5 x hx

theorem Sat.of {E : Env3} {ρ : Va} (n0 : Nat) : ∀ l : List Nd, SatF E ρ n0 l.reverse → Sat E ρ n0 l := by
  have app : ∀ (l m : List Nd) (i : Nat), SatF E ρ i (l ++ m) → SatF E ρ i l ∧ SatF E ρ (i + l.length) m := by
    intro l
    induction l with
    | nil => intro m i h; exact ⟨trivial, h⟩
    | cons d l ih =>
      intro m i h
      obtain ⟨a, b⟩ := ih m (i + 1) h.2
      exact ⟨⟨h.1, a⟩, by rw [List.length_cons, show i + (l.length + 1) = i + 1 + l.length by omega]; exact b⟩
  intro l
  induction l with
  | nil => intro _; trivial
  | cons d l ih =>
    intro h
    rw [List.reverse_cons] at h
    obtain ⟨a, b⟩ := app _ _ _ h
    rw [List.length_reverse] at b
    exact ⟨b.1, ih a⟩

end Falcon4x
