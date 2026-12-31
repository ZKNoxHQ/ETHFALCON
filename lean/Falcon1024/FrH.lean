/- SPDX-License-Identifier: MIT
   The entry: the values and the tests of the checks of the ABI, for a call whose arguments are well formed. -/
import Falcon1024.Fr
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- Computations and tests, of any kind. -/
def pureW : List Evt → Nat → Bool
  | [], _ => true
  | .pu _ a :: es, nv => a.all (bdS nv) && pureW es (nv + 1)
  | .jz c _ :: es, nv => bdS nv c && pureW es nv
  | _ :: _, _ => false

theorem evs_exW {E : Env3} {m : Nat → Nat} {r : Nat} : ∀ (es : List Evt) (nv : Nat) (ρ : Nat → Nat),
    pureW es nv = true → ∃ ρ' : Nat → Nat, (∀ i, i < nv → ρ' i = ρ i) ∧ evsOK E m r ρ' es nv
  | [], nv, ρ, _ => ⟨ρ, fun _ _ => rfl, trivial⟩
  | .pu o a :: es, nv, ρ, h => by
    simp only [pureW, Bool.and_eq_true] at h
    obtain ⟨ρ', e1, e3⟩ := evs_exW (E := E) (m := m) (r := r) es (nv + 1) (upd ρ nv (pv E o (Sim.vals ρ a) m r)) h.2
    have e4 : ∀ i, i < nv → ρ' i = ρ i := fun i hi => (e1 i (by omega)).trans (ite_eq_right (by omega))
    refine ⟨ρ', e4, ?_, e3⟩
    rw [vals_agree e4 (bdS_all h.1), e1 nv (by omega)]
    exact ite_eq_left rfl
  | .jz c z :: es, nv, ρ, h => by
    simp only [pureW, Bool.and_eq_true] at h
    obtain ⟨ρ', e1, e3⟩ := evs_exW es nv ρ h.2
    exact ⟨ρ', e1, e3⟩
  | .wr _ _ :: _, _, _, h => by cases h
  | .ca _ _ _ _ _ :: _, _, _, h => by cases h

theorem play_appW {E : Env3} {m : Nat → Nat} {r : Nat} {b : List Nat} {Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop} (es2 : List Evt) :
    ∀ (es : List Evt) (nv : Nat) (ρ ρ' : Nat → Nat), pureW es nv = true → (∀ i, i < nv → ρ' i = ρ i) → evsOK E m r ρ' es nv → tests ρ' es →
    (∀ ρ1 : Nat → Nat, (∀ i, i < nv + npu es → ρ1 i = ρ' i) → Play E Q es2 (nv + npu es) ρ1 m r b) → Play E Q (es ++ es2) nv ρ m r b
  | [], nv, ρ, ρ', _, h1, _, _, hq => hq ρ fun i hi => (h1 i hi).symm
  | .pu o a :: es, nv, ρ, ρ', h, h1, h2, h3, hq => by
    simp only [pureW, Bool.and_eq_true] at h
    intro w hw
    have e : nv + npu (.pu o a :: es) = nv + 1 + npu es := by show nv + (npu es + 1) = _; omega
    rw [e] at hq
    refine play_appW es2 es (nv + 1) _ ρ' h.2 ?_ h2.2 h3 hq
    intro i hi
    unfold upd; split
    · rename_i e; subst e
      rw [h2.1, hw, vals_agree h1 (bdS_all h.1)]
    · exact h1 i (by omega)
  | .jz c z :: es, nv, ρ, ρ', h, h1, h2, h3, hq => by
    simp only [pureW, Bool.and_eq_true] at h
    refine ⟨?_, play_appW es2 es nv ρ ρ' h.2 h1 h2 h3.2 hq⟩
    rw [← val_agree h1 (bdS_ok h.1)]; exact h3.1
  | .wr _ _ :: _, _, _, _, h, _, _, _, _ => by cases h
  | .ca _ _ _ _ _ :: _, _, _, _, h, _, _, _, _ => by cases h

theorem pw_load (E : Env3) (a : Nat) (m : Nat → Nat) (r : Nat) : pv E 53 [a] m r = cdword E.toEnv.cd a := Eq.trans rfl rfl
theorem pw_size (E : Env3) (m : Nat → Nat) (r : Nat) : pv E 54 [] m r = E.cdsize := Eq.trans rfl rfl
theorem pw_value (E : Env3) (m : Nat → Nat) (r : Nat) : pv E 52 [] m r = E.callvalue := Eq.trans rfl rfl
theorem pw_hash (E : Env3) (a : Nat) (m : Nat → Nat) (r : Nat) : pv E 63 [a] m r = E.codehash a := Eq.trans rfl rfl
theorem pw_slt (E : Env3) (a b : Nat) (m : Nat → Nat) (r : Nat) : pv E 18 [a, b] m r = wslt a b := Eq.trans rfl rfl
theorem HASH_lit : 0xf497d8e04ceac8ae4430fb0b09a92b890b5bd49526c3d11510987d9c7beeab = HASH := rfl
theorem isz1 : (if (1 : Nat) = 0 then 1 else 0) = 0 := rfl
theorem isz0 : (if (0 : Nat) = 0 then 1 else 0) = 1 := rfl

section
variable {E : Env3} (X : Frm E 0x3efeaac1) (h132 : 132 ≤ E.cdsize) {hp hl tp tl zp zl kp kl : Nat} (A : Arg E 4 hp hl) (B : Arg E 36 tp tl) (C : ArrE E 68 zp zl) (D : ArrE E 100 kp kl)
include X h132 A B C D

theorem hd_vals {ρ m : Nat → Nat} {r : Nat} (H : evsOK E m r ρ fHd.tail 1) : ρ 18 = hl ∧ ρ 20 = 4 + hp + 32 ∧ ρ 31 = tl ∧ ρ 33 = 4 + tp + 32 ∧ ρ 44 = zl ∧ ρ 46 = 4 + zp + 32 ∧
    ρ 58 = kl ∧ ρ 60 = 4 + kp + 32 ∧ ρ 66 = wsub (E.codehash (ρ 0)) HASH ∧ tests ρ fHd.tail := by
  obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17, h18, h19, h20, h21, h22, h23, h24, h25, h26, h27, h28, h29, h30, h31, h32, h33, h34, h35, h36, h37, h38, h39, h40, h41, h42, h43, h44, h45, h46, h47, h48, h49, h50, h51, h52, h53, h54, h55, h56, h57, h58, h59, h60, h61, h62, h63, h64, h65, h66, -⟩ := id H
  clear H
  simp only [Sim.vals, List.map_cons, List.map_nil, Sl.val, Nat.reduceAdd, pw_add, pw_shr, pw_shl, pw_sub, pw_eq, pw_lt, pw_gt, pw_iszero, pw_slt, pw_load, pw_size, pw_value, pw_hash] at h1 h2 h3 h4 h5 h6 h7 h8 h9 h10 h11 h12 h13 h14 h15 h16 h17 h18 h19 h20 h21 h22 h23 h24 h25 h26 h27 h28 h29 h30 h31 h32 h33 h34 h35 h36 h37 h38 h39 h40 h41 h42 h43 h44 h45 h46 h47 h48 h49 h50 h51 h52 h53 h54 h55 h56 h57 h58 h59 h60 h61 h62 h63 h64 h65 h66
  rw [h1, X.f1] at h2; rw [h2, isz0] at h3; rw [h4] at h5; have h5 := h5.trans X.sel; rw [h5, if_pos rfl] at h6; rw [X.cv] at h7
  rw [h8, m4l] at h9; rw [h9, fr128 X h132] at h10
  have h11 := h11.trans A.hd; rw [h11, m64l, A.a1 X] at h12; rw [h11, A.a2 X] at h14; rw [h14] at h15 h18 h20; rw [h15, h13, A.a3 X] at h16; rw [h16, isz1] at h17
  have h18 := h18.trans A.len; rw [h18, m64l, A.a4 X] at h19; have h20 := h20.trans (A.a5 X)
  rw [h14, h18] at h21; rw [h21] at h22; rw [h22, h13, A.a6 X] at h23
  have h24 := h24.trans B.hd; rw [h24, m64l, B.a1 X] at h25; rw [h24, B.a2 X] at h27; rw [h27] at h28 h31 h33; rw [h28, h26, B.a3 X] at h29; rw [h29, isz1] at h30
  have h31 := h31.trans B.len; rw [h31, m64l, B.a4 X] at h32; have h33 := h33.trans (B.a5 X)
  rw [h27, h31] at h34; rw [h34] at h35; rw [h35, h26, B.a6 X] at h36
  have h37 := h37.trans C.hd; rw [h37, m64l, C.a1 X] at h38; rw [h37, C.a2 X] at h40; rw [h40] at h41 h44 h46; rw [h41, h39, C.a3 X] at h42; rw [h42, isz1] at h43
  have h44 := h44.trans C.len; rw [h44, m64l, C.a4 X] at h45; have h46 := h46.trans (C.a5 X)
  rw [h44] at h47; rw [h47, h40] at h48; rw [h48] at h49; rw [h49, h39, C.a6 X] at h50
  have h51 := h51.trans D.hd; rw [h51, m64l, D.a1 X] at h52; rw [h51, D.a2 X] at h54; rw [h54] at h55 h58 h60; rw [h55, h53, D.a3 X] at h56; rw [h56, isz1] at h57
  have h58 := h58.trans D.len; rw [h58, m64l, D.a4 X] at h59; have h60 := h60.trans (D.a5 X)
  rw [h58] at h61; rw [h61, h54] at h62; rw [h62] at h63; rw [h63, h53, D.a6 X] at h64
  rw [h65, HASH_lit] at h66
  exact ⟨h18, h20, h31, h33, h44, h46, h58, h60, h66, (show ρ 3 ≠ 0 by rw [h3]; decide), (show ρ 6 ≠ 0 by rw [h6]; decide), h7, h10, h12, h17, h19, h23, h25, h30, h32, h36, h38, h43, h45, h50, h52, h57, h59, h64, trivial⟩

/-- After the checks of the ABI. -/
theorem play_hd (es : List Evt) {Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop} {ρ m : Nat → Nat} {r : Nat} {b : List Nat}
    (h : ∀ ρ', ρ' 0 = ρ 0 → ρ' 18 = hl → ρ' 20 = 4 + hp + 32 → ρ' 31 = tl → ρ' 33 = 4 + tp + 32 → ρ' 44 = zl → ρ' 46 = 4 + zp + 32 → ρ' 58 = kl → ρ' 60 = 4 + kp + 32 →
      ρ' 66 = wsub (E.codehash (ρ 0)) HASH → Play E Q es 67 ρ' (mstore m 64 128) r b) :
    Play E Q (fHd ++ es) 1 ρ m r b := by
  refine ⟨trivial, ?_⟩
  intro m1 hm1
  have hm1 : m1 = mstore m 64 128 := hm1
  subst hm1
  obtain ⟨ρ', e1, H⟩ := evs_exW (E := E) (m := mstore m 64 128) (r := r) fHd.tail 1 ρ (by decide +kernel)
  obtain ⟨a1, a2, a3, a4, a5, a6, a7, a8, a9, t⟩ := hd_vals X h132 A B C D H
  refine play_appW es fHd.tail 1 ρ ρ' (by decide +kernel) e1 H t ?_
  intro ρ1 g
  have g : ∀ i, i < 67 → ρ1 i = ρ' i := g
  have z := e1 0 (by decide)
  rw [z] at a9
  exact h ρ1 ((g 0 (by decide)).trans z) ((g 18 (by decide)).trans a1) ((g 20 (by decide)).trans a2) ((g 31 (by decide)).trans a3) ((g 33 (by decide)).trans a4)
    ((g 44 (by decide)).trans a5) ((g 46 (by decide)).trans a6) ((g 58 (by decide)).trans a7) ((g 60 (by decide)).trans a8) ((g 66 (by decide)).trans a9)
end

end Falcon1024
