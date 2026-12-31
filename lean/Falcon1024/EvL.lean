/- SPDX-License-Identifier: MIT
   Lists of events of a walk that are computations and tests only: they hold as soon as the tests do, for the valuation in which each
   variable is its computation; and the table of the operations, on which `form` of Falcon4x/Bits.lean finds where bits come from. -/
import H4.Walk
import Falcon4x.SampB
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4
open MLDSA.KS.H4.Sim (Sl Play upd pv vals_upd)

abbrev Evt := MLDSA.KS.H4.Sim.Ev

/-- Each variable from nv on is its computation. -/
def evsOK (E : Env3) (m : Nat → Nat) (r : Nat) (ρ : Nat → Nat) : List Evt → Nat → Prop
  | [], _ => True
  | .pu o a :: es, nv => ρ nv = pv E o (Sim.vals ρ a) m r ∧ evsOK E m r ρ es (nv + 1)
  | _ :: es, nv => evsOK E m r ρ es nv

/-- The tests. -/
def tests (ρ : Nat → Nat) : List Evt → Prop
  | [] => True
  | .jz c z :: es => (bif z then c.val ρ = 0 else c.val ρ ≠ 0) ∧ tests ρ es
  | _ :: es => tests ρ es

def bdS (n : Nat) : Sl → Bool
  | .v i => Nat.blt i n
  | .c k => Nat.blt k (2^256)

/-- Only computations and tests, on variables that are there. -/
def pureE : List Evt → Nat → Bool
  | [], _ => true
  | .pu o a :: es, nv => a.all (bdS nv) && (okO o a.length || (Nat.beq o 0x51 && Nat.beq a.length 1)) && pureE es (nv + 1)
  | .jz c _ :: es, nv => bdS nv c && pureE es nv
  | _ :: _, _ => false

theorem bdS_ok {n : Nat} {a : Sl} (h : bdS n a = true) : a.bd n := by
  cases a with
  | v i => exact Nat.blt_eq.mp h
  | c k => trivial

theorem bdS_all {n : Nat} {l : List Sl} (h : l.all (bdS n) = true) : ∀ a ∈ l, a.bd n := fun a ha => bdS_ok (List.all_eq_true.mp h a ha)

theorem val_agree {ρ ρ' : Nat → Nat} {n : Nat} (h : ∀ i, i < n → ρ' i = ρ i) {a : Sl} (ha : a.bd n) : a.val ρ' = a.val ρ := by
  cases a with
  | v i => exact h i ha
  | c k => rfl

theorem vals_agree {ρ ρ' : Nat → Nat} {n : Nat} (h : ∀ i, i < n → ρ' i = ρ i) {l : List Sl} (hl : ∀ a ∈ l, a.bd n) : Sim.vals ρ' l = Sim.vals ρ l :=
  List.map_congr_left fun a ha => val_agree h (hl a ha)

theorem evs_ex {E : Env3} {m : Nat → Nat} {r : Nat} (hm : ∀ a, m a < 256) (hs : E.cdsize < 2^64) (hr : r < 2^256) : ∀ (es : List Evt) (nv : Nat) (ρ : Nat → Nat),
    pureE es nv = true → (∀ i, i < nv → ρ i < 2^256) → ∃ ρ' : Nat → Nat, (∀ i, i < nv → ρ' i = ρ i) ∧ (∀ i, ρ' i < 2^256) ∧ evsOK E m r ρ' es nv
  | [], nv, ρ, _, hv => ⟨fun i => if i < nv then ρ i else 0, fun i hi => ite_eq_left hi, fun i => by
      show (if i < nv then ρ i else 0) < _
      split
      · exact hv i (by assumption)
      · decide, trivial⟩
  | .pu o a :: es, nv, ρ, h, hv => by
    simp only [pureE, Bool.and_eq_true] at h
    obtain ⟨⟨h1, h2⟩, h3⟩ := h
    have la : ∀ x ∈ Sim.vals ρ a, x < 2^256 := by
      intro x hx
      obtain ⟨s, hs', rfl⟩ := List.mem_map.mp hx
      have := List.all_eq_true.mp h1 s hs'
      cases s with
      | v i => exact hv i (Nat.blt_eq.mp this)
      | c k => exact Nat.blt_eq.mp this
    have lw : pv E o (Sim.vals ρ a) m r < 2^256 := by
      rw [Bool.or_eq_true] at h2
      rcases h2 with h2 | h2
      · exact pv_lt E hs o _ m r hr la (by rw [show (Sim.vals ρ a).length = a.length from List.length_map ..]; exact h2)
      · rw [Bool.and_eq_true] at h2
        have h4 := Nat.eq_of_beq_eq_true h2.1
        subst h4
        match a, h2.2 with
        | [x], _ =>
          have l : wordAt m (x.val ρ) < 2^256 := wordN_lt 32 m (x.val ρ) (fun i _ => hm _)
          exact l
    obtain ⟨ρ', e1, e2, e3⟩ := evs_ex hm hs hr es (nv + 1) (upd ρ nv (pv E o (Sim.vals ρ a) m r)) h3 (by
      intro i hi
      unfold upd; split
      · exact lw
      · exact hv i (by omega))
    have e4 : ∀ i, i < nv → ρ' i = ρ i := fun i hi => (e1 i (by omega)).trans (ite_eq_right (by omega))
    refine ⟨ρ', e4, e2, ?_, e3⟩
    rw [vals_agree e4 (bdS_all h1), e1 nv (by omega)]
    exact ite_eq_left rfl
  | .jz c z :: es, nv, ρ, h, hv => by
    simp only [pureE, Bool.and_eq_true] at h
    obtain ⟨ρ', e1, e2, e3⟩ := evs_ex hm hs hr es nv ρ h.2 hv
    exact ⟨ρ', e1, e2, e3⟩
  | .wr _ _ :: _, _, _, h, _ => by cases h
  | .ca _ _ _ _ _ :: _, _, _, h, _ => by cases h

/-- The events hold. -/
theorem play_pure {E : Env3} {m : Nat → Nat} {r : Nat} {b : List Nat} {Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop} :
    ∀ (es : List Evt) (nv : Nat) (ρ ρ' : Nat → Nat), pureE es nv = true → (∀ i, i < nv → ρ' i = ρ i) → evsOK E m r ρ' es nv → tests ρ' es →
    (∀ ρ1 : Nat → Nat, (∀ i, i < nv + (es.filter fun | .pu _ _ => true | _ => false).length → ρ1 i = ρ' i) → Q ρ1 m r b) → Play E Q es nv ρ m r b
  | [], nv, ρ, ρ', _, h1, _, _, hq => hq ρ fun i hi => (h1 i (by simpa using hi)).symm
  | .pu o a :: es, nv, ρ, ρ', h, h1, h2, h3, hq => by
    simp only [pureE, Bool.and_eq_true] at h
    intro w hw
    refine play_pure es (nv + 1) _ ρ' h.2 ?_ h2.2 h3 ?_
    · intro i hi
      unfold upd; split
      · rename_i e; subst e
        rw [h2.1, hw, vals_agree h1 (bdS_all h.1.1)]
      · exact h1 i (by omega)
    · intro ρ1 g
      refine hq ρ1 fun i hi => g i ?_
      simp only [List.filter_cons, ite_true, List.length_cons] at hi
      omega
  | .jz c z :: es, nv, ρ, ρ', h, h1, h2, h3, hq => by
    simp only [pureE, Bool.and_eq_true] at h
    refine ⟨?_, play_pure es nv ρ ρ' h.2 h1 h2 h3.2 hq⟩
    rw [← val_agree h1 (bdS_ok h.1)]; exact h3.1
  | .wr _ _ :: _, _, _, _, h, _, _, _, _ => by cases h
  | .ca _ _ _ _ _ :: _, _, _, _, h, _, _, _, _ => by cases h

/-! The table. -/

def toV : Sl → Falcon4x.V
  | .v i => .v i
  | .c k => .c k

theorem toV_vals (ρ : Va) (l : List Sl) : Falcon4x.vals ρ (l.map toV) = Sim.vals ρ.n l := by
  unfold Falcon4x.vals Sim.vals
  rw [List.map_map]
  exact List.map_congr_left fun a _ => by cases a <;> rfl

/-- The constant first, as in the tables of Falcon4x. -/
def swC (o : Nat) (a : List Falcon4x.V) : List Falcon4x.V := match a with
  | [.v i, .c k] => if comm o then [.c k, .v i] else a
  | _ => a

theorem swC_ok (E : Env3) (ρ : Va) (o : Nat) (a : List Falcon4x.V) (m : Nat → Nat) (r : Nat) :
    pv E o (Falcon4x.vals ρ (swC o a)) m r = pv E o (Falcon4x.vals ρ a) m r ∧ ∀ v ∈ swC o a, v ∈ a := by
  unfold swC
  split
  · split
    · rename_i i k h
      exact ⟨comm_ok E m r o k (ρ.n i) h, fun v hv => by simp only [List.mem_cons, List.not_mem_nil, or_false] at hv ⊢; exact hv.symm⟩
    · exact ⟨rfl, fun _ h => h⟩
  · exact ⟨rfl, fun _ h => h⟩

/-- The operations that do not read the memory. -/
def tabE : List Evt → Nat → Tt
  | [], _ => .l
  | .pu o a :: es, nv => if okO o a.length then (tabE es (nv + 1)).put 12 nv ⟨o, swC o (a.map toV), .no⟩ else tabE es (nv + 1)
  | _ :: es, nv => tabE es nv

theorem tabE_ok {E : Env3} {m : Nat → Nat} {r : Nat} {ρ : Va} (hv : ∀ i, ρ.n i < 2^256) : ∀ (es : List Evt) (nv : Nat), pureE es nv = true →
    evsOK E m r ρ.n es nv → OpT E ρ (tabE es nv)
  | [], _, _, _ => fun _ _ h => by cases h
  | .pu o a :: es, nv, h, h2 => by
    simp only [pureE, Bool.and_eq_true] at h
    unfold tabE
    split
    · rename_i ho
      intro j e hj
      rcases Tb.get_put 12 _ _ _ _ _ hj with ⟨rfl, rfl⟩ | h1
      · refine ⟨rfl, ?_, ?_⟩
        · show ρ.n j = pv E o (Falcon4x.vals ρ (swC o (a.map toV))) _ _
          rw [(swC_ok E ρ o _ _ _).1, toV_vals, h2.1]
          exact pv_env o _ _ _ _ _ (by rw [show (Sim.vals ρ.n a).length = a.length from List.length_map ..]; exact ho)
        · intro v hv'
          obtain ⟨s, hs, rfl⟩ := List.mem_map.mp ((swC_ok E ρ o _ m r).2 v hv')
          have := List.all_eq_true.mp h.1.1 s hs
          cases s with
          | v i => exact hv i
          | c k => exact Nat.blt_eq.mp this
      · exact tabE_ok hv es (nv + 1) h.2 h2.2 j e h1.2
    · exact tabE_ok hv es (nv + 1) h.2 h2.2
  | .jz c z :: es, nv, h, h2 => by
    simp only [pureE, Bool.and_eq_true] at h
    exact tabE_ok hv es nv h.2 h2
  | .wr _ _ :: _, _, h, _ => by cases h
  | .ca _ _ _ _ _ :: _, _, h, _ => by cases h

/-- Eight lanes of 32 bits that are lanes of 16 bits of the variable a: number f k in lane k. -/
def pick (t : Tt) (x a : Nat) (f : Nat → Nat) : Bool := (List.range 8).all fun k => match fv (form t .l 64) (.v x) (32 * k) 32 with
  | some (b, p, w) => Nat.beq b a && (Nat.beq p (16 * f k) && Nat.beq w 16)
  | none => false

theorem pick_ok {E : Env3} {ρ : Va} (hv : ∀ i, ρ.n i < 2^256) {t : Tt} (H : OpT E ρ t) {x a : Nat} {f : Nat → Nat} (h : pick t x a f = true) :
    ∀ k, k < 8 → dg (ρ.n x) k = d16 (ρ.n a) (f k) := by
  intro k hk
  have B : FoOK ρ (form t .l 64) := fun x L h =>
    form_ok (xs := fun _ _ => 0) (xp := fun _ _ => 0) (H.tok _ _) (fun _ _ h => by cases h) hv 64 x L h
  have h := List.all_eq_true.mp h k (List.mem_range.mpr hk)
  split at h
  · rename_i b p w hf
    simp only [Bool.and_eq_true] at h
    have h1 := Nat.eq_of_beq_eq_true h.1
    have h2 := Nat.eq_of_beq_eq_true h.2.1
    have h3 := Nat.eq_of_beq_eq_true h.2.2
    subst h1 h2 h3
    exact fv_ok B hf
  · cases h

/-- The scalar product of the sixteen lanes, from the even and the odd ones, those of u in the opposite order. -/
theorem prodG {x1 z1 x2 z2 v u : Nat} (l1 : x1 < 2^256) (l2 : z1 < 2^256) (l3 : x2 < 2^256) (l4 : z2 < 2^256)
    (e1 : ∀ k, k < 8 → dg x1 k = d16 v (2 * k)) (e2 : ∀ k, k < 8 → dg z1 k = d16 u (2 * (7 - k)))
    (e3 : ∀ k, k < 8 → dg x2 k = d16 v (2 * k + 1)) (e4 : ∀ k, k < 8 → dg z2 k = d16 u (2 * (7 - k) + 1))
    (h1 : ∀ j, j < 16 → d16 v j ≤ 12288) (h2 : ∀ j, j < 16 → d16 u j ≤ 12288) :
    wshr 224 (wadd (wmul x1 z1) (wmul x2 z2)) = rsum (fun j => d16 v j * d16 u j) 16 := by
  rw [top_lane' _ _ _ _ l1 l2 l3 l4 (fun j hj => by rw [e1 j hj]; exact h1 _ (by omega))
    (fun j hj => by rw [e2 j hj]; exact h2 _ (by omega)) (fun j hj => by rw [e3 j hj]; exact h1 _ (by omega))
    (fun j hj => by rw [e4 j hj]; exact h2 _ (by omega)), T7, T7]
  simp only [e1 0 (by omega), e1 1 (by omega), e1 2 (by omega), e1 3 (by omega), e1 4 (by omega), e1 5 (by omega), e1 6 (by omega), e1 7 (by omega),
    e2 0 (by omega), e2 1 (by omega), e2 2 (by omega), e2 3 (by omega), e2 4 (by omega), e2 5 (by omega), e2 6 (by omega), e2 7 (by omega),
    e3 0 (by omega), e3 1 (by omega), e3 2 (by omega), e3 3 (by omega), e3 4 (by omega), e3 5 (by omega), e3 6 (by omega), e3 7 (by omega),
    e4 0 (by omega), e4 1 (by omega), e4 2 (by omega), e4 3 (by omega), e4 4 (by omega), e4 5 (by omega), e4 6 (by omega), e4 7 (by omega)]
  simp only [Nat.sub_zero, show 7 - 1 = 6 by rfl, show 7 - 2 = 5 by rfl, show 7 - 3 = 4 by rfl, show 7 - 4 = 3 by rfl, show 7 - 5 = 2 by rfl,
    show 7 - 6 = 1 by rfl, show 7 - 7 = 0 by rfl, Nat.reduceMul, Nat.reduceAdd, rsum]
  omega

/- The values of the operations, as rewriting lemmas that leave a proof term (cheap for the kernel). -/
section
variable (E : Env3) (a b : Nat) (m : Nat → Nat) (r : Nat)
theorem pw_and : pv E 22 [a, b] m r = wand a b := Eq.trans rfl rfl
theorem pw_add : pv E 1 [a, b] m r = wadd a b := Eq.trans rfl rfl
theorem pw_shr : pv E 28 [a, b] m r = wshr a b := Eq.trans rfl rfl
theorem pw_shl : pv E 27 [a, b] m r = wshl a b := Eq.trans rfl rfl
theorem pw_mul : pv E 2 [a, b] m r = wmul a b := Eq.trans rfl rfl
theorem pw_sub : pv E 3 [a, b] m r = wsub a b := Eq.trans rfl rfl
theorem pw_or : pv E 23 [a, b] m r = wor a b := Eq.trans rfl rfl
theorem pw_mload : pv E 0x51 [a] m r = wordAt m a := Eq.trans rfl rfl
end

def npu : List Evt → Nat
  | [] => 0
  | .pu _ _ :: es => npu es + 1
  | _ :: es => npu es

/-- Computations and tests, then other events. -/
theorem play_app {E : Env3} {m : Nat → Nat} {r : Nat} {b : List Nat} {Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop} (es2 : List Evt) :
    ∀ (es : List Evt) (nv : Nat) (ρ ρ' : Nat → Nat), pureE es nv = true → (∀ i, i < nv → ρ' i = ρ i) → evsOK E m r ρ' es nv → tests ρ' es →
    (∀ ρ1 : Nat → Nat, (∀ i, i < nv + npu es → ρ1 i = ρ' i) → Play E Q es2 (nv + npu es) ρ1 m r b) → Play E Q (es ++ es2) nv ρ m r b
  | [], nv, ρ, ρ', _, h1, _, _, hq => hq ρ fun i hi => (h1 i hi).symm
  | .pu o a :: es, nv, ρ, ρ', h, h1, h2, h3, hq => by
    simp only [pureE, Bool.and_eq_true] at h
    intro w hw
    have e : nv + npu (.pu o a :: es) = nv + 1 + npu es := by show nv + (npu es + 1) = _; omega
    rw [e] at hq
    refine play_app es2 es (nv + 1) _ ρ' h.2 ?_ h2.2 h3 hq
    intro i hi
    unfold upd; split
    · rename_i e; subst e
      rw [h2.1, hw, vals_agree h1 (bdS_all h.1.1)]
    · exact h1 i (by omega)
  | .jz c z :: es, nv, ρ, ρ', h, h1, h2, h3, hq => by
    simp only [pureE, Bool.and_eq_true] at h
    refine ⟨?_, play_app es2 es nv ρ ρ' h.2 h1 h2 h3.2 hq⟩
    rw [← val_agree h1 (bdS_ok h.1)]; exact h3.1
  | .wr _ _ :: _, _, _, _, h, _, _, _, _ => by cases h
  | .ca _ _ _ _ _ :: _, _, _, _, h, _, _, _, _ => by cases h

theorem and_eq (a b : Nat) : wand a b = a &&& b := rfl

section
variable (E : Env3) (a b : Nat) (m : Nat → Nat) (r : Nat)
theorem pw_xor : pv E 24 [a, b] m r = wxor a b := Eq.trans rfl rfl
theorem pw_lt : pv E 16 [a, b] m r = if a < b then 1 else 0 := Eq.trans rfl rfl
theorem pw_gt : pv E 17 [a, b] m r = if b < a then 1 else 0 := Eq.trans rfl rfl
theorem pw_eq : pv E 20 [a, b] m r = if a = b then 1 else 0 := Eq.trans rfl rfl
theorem pw_iszero : pv E 21 [a] m r = if a = 0 then 1 else 0 := Eq.trans rfl rfl
end
theorem add_eq (a b : Nat) : wadd a b = (a + b) % 2^256 := rfl
theorem shl_eq (s a : Nat) (h : s < 256) : wshl s a = a * 2^s % 2^256 := by unfold wshl; rw [if_pos h]; rfl
theorem shr_eq (s a : Nat) (h : s < 256) : wshr s a = a / 2^s := by unfold wshr; rw [if_pos h]
theorem sub_eq {a b : Nat} (h : b ≤ a) (ha : a < 2^256) : wsub a b = a - b := by
  show (a + (2^256 - b % 2^256)) % 2^256 = _; omega
theorem or_eq (a b : Nat) : wor a b = a ||| b := rfl

end Falcon1024
