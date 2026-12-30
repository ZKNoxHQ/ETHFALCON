/- SPDX-License-Identifier: MIT
   Soundness of the pass of `Falcon4x/Lin.lean` over the operations of a run. -/
import Falcon4x.LinS
set_option autoImplicit false

namespace Falcon4x
open MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS (wadd wmul wsub wshr wshl wand wmulmod)
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)

/-- The operations in order, the first one of number i. -/
def SatF (E : Env3) (ρ : Va) : Nat → List Nd → Prop
  | _, [] => True
  | i, d :: l => ρ.n i = d.val E ρ ∧ SatF E ρ (i + 1) l

theorem SatF.append {E : Env3} {ρ : Va} : ∀ (l m : List Nd) (i : Nat), SatF E ρ i l → SatF E ρ (i + l.length) m → SatF E ρ i (l ++ m)
  | [], _, _, _, h => h
  | _ :: l, m, i, h, g => ⟨h.1, SatF.append l m (i + 1) h.2 (by
      rw [show i + 1 + l.length = i + (l.length + 1) by omega]; exact g)⟩

theorem SatF.of {E : Env3} {ρ : Va} (n0 : Nat) : ∀ l : List Nd, Sat E ρ n0 l → SatF E ρ n0 l.reverse
  | [], _ => trivial
  | d :: l, h => by
    rw [List.reverse_cons]
    refine SatF.append _ _ _ (SatF.of n0 l h.2) ⟨?_, trivial⟩
    rw [List.length_reverse]; exact h.1

section
variable (E : Env3) (xs xp : Nat → Nat → Nat) (ρ : Va)

def TOK (t : Tt) : Prop := ∀ i e, t.get i = some e →
  ρ.n i = pv E e.o (vals ρ e.a) (fun _ => 0) 0 ∧ FOK xs xp ρ e.f (ρ.n i)

variable {E xs xp ρ}

theorem ar_ok {t : Tt} (H : TOK E xs xp ρ t) {o : Nat} {x : V} {a : List V} (h : ar t o x = a) (ha : a ≠ []) :
    x.val ρ = pv E o (vals ρ a) (fun _ => 0) 0 := by
  unfold ar at h
  split at h
  · rename_i i
    split at h
    · rename_i e he
      rw [bif_beq] at h
      split at h
      · rename_i ho
        subst ho h
        exact (H i e he).1
      · exact absurd h.symm ha
    · exact absurd h.symm ha
  · exact absurd h.symm ha

theorem byC_ok {t : Tt} (H : TOK E xs xp ρ t) {o c : Nat} {x y : V} (h : byC t o c x = some y) :
    x.val ρ = pv E o [c, y.val ρ] (fun _ => 0) 0 := by
  unfold byC at h
  split at h
  · rename_i d y' ha
    rw [bif_beq] at h
    split at h
    · rename_i hd
      subst hd
      cases h
      exact ar_ok H ha (by simp)
    · cases h
  · cases h

theorem pv_mul (E : Env3) (a b : Nat) : pv E 2 [a, b] (fun _ => 0) 0 = wmul a b := rfl
theorem pv_and (E : Env3) (a b : Nat) : pv E 0x16 [a, b] (fun _ => 0) 0 = wand a b := rfl
theorem pv_shr (E : Env3) (a b : Nat) : pv E 0x1c [a, b] (fun _ => 0) 0 = wshr a b := rfl

theorem mt_ok {t : Tt} (H : TOK E xs xp ρ t) {u y : V} (h : mt t u = some y) :
    u.val ρ = wmul 12289 (wand M16 (wmul 12287 (wand M16 (y.val ρ)))) := by
  unfold mt at h
  split at h
  · cases h
  rename_i u1 h1
  split at h
  · cases h
  rename_i u2 h2
  split at h
  · cases h
  rename_i u3 h3
  have e1 := byC_ok H h1
  have e2 := byC_ok H h2
  have e3 := byC_ok H h3
  have e4 := byC_ok H h
  rw [e1, e2, e3, e4, pv_mul, pv_mul, pv_and, pv_and]

theorem mont_ok {t : Tt} (H : TOK E xs xp ρ t) {x y : V} (h : mont t x = some y) :
    x.val ρ = wadd (wmul 12289 (wand M16 (wmul 12287 (wand M16 (y.val ρ))))) (y.val ρ) := by
  unfold mont at h
  split at h
  · rename_i u w ha
    have e := ar_ok H ha (by simp)
    have e : x.val ρ = wadd (u.val ρ) (w.val ρ) := e
    split at h
    · rename_i z hz
      cases c : veq z w
      · rw [c] at h; cases h
      rw [c] at h; cases h
      have := veq_sound c
      subst this
      rw [e, mt_ok H hz]
    · split at h
      · rename_i z hz
        cases c : veq z u
        · rw [c] at h; cases h
        rw [c] at h; cases h
        have := veq_sound c
        subst this
        rw [e, mt_ok H hz]; unfold wadd; rw [Nat.add_comm]
      · cases h
  · cases h

theorem veq_v {a b : V} (h : veq a b = true) : ∃ i, b = .v i := by
  cases a <;> cases b <;> first | cases h; done | exact ⟨_, rfl⟩

theorem mont_v {t : Tt} {x y : V} (h : mont t x = some y) : ∃ i, y = .v i := by
  have k : ∀ {z w : V}, (bif veq z w then some w else none) = some y → ∃ i, y = .v i := by
    intro z w h
    cases c : veq z w
    · rw [c] at h; cases h
    · rw [c] at h; cases h; exact veq_v c
  unfold mont at h
  split at h
  · split at h
    · exact k h
    · split at h
      · exact k h
      · cases h
  · cases h

theorem barr_ok {t : Tt} (H : TOK E xs xp ρ t) {u y : V} (h : barr t u = some y) :
    u.val ρ = wmul 12289 (wand (rep 31) (wshr 18 (wmul 21 (y.val ρ)))) := by
  unfold barr at h
  split at h
  · cases h
  rename_i u1 h1
  split at h
  · cases h
  rename_i u2 h2
  split at h
  · cases h
  rename_i u3 h3
  have e1 := byC_ok H h1
  have e2 := byC_ok H h2
  have e3 := byC_ok H h3
  have e4 := byC_ok H h
  rw [e1, e2, e3, e4, pv_mul, pv_mul, pv_and, pv_shr]

theorem cf_ok (k : Nat) : FOK xs xp ρ (cf k) k := by
  unfold cf
  rw [fN_eq, bif_beq]
  split
  · rename_i h
    rw [fN_eq]
    refine ⟨fun _ => ((k % 2^32 : Nat) : Int), ⟨0, ?_⟩, fun j _ => ⟨?_, ?_, (k % 2^32 / 12289 : Nat), ?_⟩⟩
    · rw [PI_cast, ← R1_P, h]; omega
    · simp only; omega
    · simp only [Lf.hi, Nat.zero_mul]; omega
    · simp only [dot]; omega
  · trivial

theorem fct_ok {t : Tt} (H : TOK E xs xp ρ t) (x : V) : FOK xs xp ρ (fct t x) (x.val ρ) := by
  unfold fct
  split
  · rename_i i
    split
    · rename_i e he; exact (H i e he).2
    · trivial
  · exact cf_ok _
  · trivial

theorem pb_ok {t : Tt} (H : TOK E xs xp ρ t) (hv : ∀ i, ρ.n i < 2^256) {a b h : Nat} (hp : pb t a b = some h) :
    8 * h < 2^32 ∧ (∀ k, T (dg (ρ.n a)) (dg (ρ.n b)) k ≤ 8 * h) ∧
    ∀ k, k < 8 → T (dg (ρ.n a)) (dg (ρ.n b)) k ≤ h + h * k ∧ T (dg (ρ.n a)) (dg (ρ.n b)) (k + 8) ≤ h * (7 - k) := by
  unfold pb at hp
  split at hp
  · rename_i L ha hb
    have fa := fct_ok (xs := xs) (xp := xp) H (.v a)
    have fb := fct_ok (xs := xs) (xp := xp) H (.v b)
    rw [ha] at fa
    rw [hb] at fb
    split at hp
    · rename_i m hm
      cases c : Nat.blt (8 * (m * 12288)) (2^32)
      · rw [c] at hp; cases hp
      rw [c] at hp; cases hp
      have fa := fun j hj => ((LinOK.proper fa hm (hv a)).1 j hj).1
      exact ⟨Nat.blt_eq.mp c, fun k => T_le _ _ _ _ k fa fb, T_tilt _ _ _ _ fa fb⟩
    · cases hp
  · cases hp

theorem prod_parts {a b h : Nat} (ha : a < 2^256) (hb : b < 2^256) (hh : h < 2^32) (hT : ∀ k, T (dg a) (dg b) k ≤ h) :
    a * b = P 8 (T (dg a) (dg b)) + 2^256 * P 8 (fun k => T (dg a) (dg b) (k + 8)) ∧
    P 8 (T (dg a) (dg b)) < 2^256 ∧ P 8 (fun k => T (dg a) (dg b) (k + 8)) < 2^256 - 1 := by
  have e := P_prod (dg a) (dg b)
  rw [P_dg 8 a ha, P_dg 8 b hb] at e
  have l1 := P_lt 8 (T (dg a) (dg b)) (fun j _ => Nat.lt_of_le_of_lt (hT _) hh)
  refine ⟨e, l1, ?_⟩
  have m : a * b ≤ (2^256 - 1) * (2^256 - 1) := Nat.mul_le_mul (by omega) (by omega)
  rw [e] at m
  generalize P 8 (fun k => T (dg a) (dg b) (k + 8)) = y at *
  omega

theorem lo_ok {t : Tt} (H : TOK E xs xp ρ t) (hv : ∀ i, ρ.n i < 2^256) {a b h : Nat} (hp : pb t a b = some h) :
    LinOK xs xp ρ ⟨.t a b b, 0, 0, h, 0, [1], 0, h, 0⟩ (wmul (ρ.n a) (ρ.n b)) := by
  obtain ⟨h1, h2, h3⟩ := pb_ok H hv hp
  obtain ⟨p1, p2, _⟩ := prod_parts (hv a) (hv b) h1 h2
  refine linOK_tilt (T (dg (ρ.n a)) (dg (ρ.n b))) ?_ fun j hj => ⟨by have := (h3 j hj).1; omega, 0, ?_⟩
  · show (ρ.n a * ρ.n b) % 2^256 = _
    rw [p1, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt p2]
  · simp [dot, X]

theorem hi_ok {t0 t : Tt} (H0 : TOK E xs xp ρ t0) (H : TOK E xs xp ρ t) (hv : ∀ i, ρ.n i < 2^256) {x y : V} {a b h : Nat} (hh : high t0 x y = some (a, b))
    (hp : pb t a b = some h) : LinOK xs xp ρ ⟨.t a b b, 0, 0, 0, 0, [0, 1], 0, 0, h⟩ (wsub (x.val ρ) (y.val ρ)) := by
  obtain ⟨h1, h2, h3⟩ := pb_ok H hv hp
  obtain ⟨p1, p2, p3⟩ := prod_parts (hv a) (hv b) h1 h2
  unfold high at hh
  split at hh
  · rename_i m l m' l' hx hy
    cases c : (veq m m' && veq l l')
    · rw [c] at hh; cases hh
    rw [c, Bool.cond_true] at hh
    simp only [Bool.and_eq_true] at c
    have c1 := veq_sound c.1
    have c2 := veq_sound c.2
    subst c1 c2
    split at hh
    · rename_i a1 b1 k a2 b2 hm hl
      cases c : (Nat.beq a1 a2 && Nat.beq b1 b2 && Nat.beq k (2^256 - 1))
      · rw [c] at hh; cases hh
      rw [c, Bool.cond_true] at hh
      simp only [Option.some.injEq, Prod.mk.injEq] at hh
      obtain ⟨rfl, rfl⟩ := hh
      simp only [Bool.and_eq_true] at c
      have c1 := Nat.eq_of_beq_eq_true c.1.1
      have c2 := Nat.eq_of_beq_eq_true c.1.2
      have c3 := Nat.eq_of_beq_eq_true c.2
      subst c1 c2 c3
      have e1 : x.val ρ = wsub (m.val ρ) (l.val ρ) := ar_ok H0 hx (by simp)
      have e2 : y.val ρ = (if m.val ρ < l.val ρ then 1 else 0) := ar_ok H0 hy (by simp)
      have e3 : m.val ρ = wmulmod (ρ.n a1) (ρ.n b1) (2^256 - 1) := ar_ok H0 hm (by simp)
      have e4 : l.val ρ = wmul (ρ.n a1) (ρ.n b1) := ar_ok H0 hl (by simp)
      have e5 : l.val ρ = P 8 (T (dg (ρ.n a1)) (dg (ρ.n b1))) := by
        rw [e4]; show (ρ.n a1 * ρ.n b1) % 2^256 = _
        rw [p1, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt p2]
      have wm : ∀ x y : Nat, wmulmod x y (2^256 - 1) = (x * y) % (2^256 - 1) := by
        intro x y; unfold wmulmod; rw [if_neg (by decide)]
      have ws : ∀ x y : Nat, wsub x y = (x + (2^256 - y % 2^256)) % 2^256 := fun _ _ => rfl
      have key := mulhi _ _ p2 p3
      refine linOK_tilt (fun k => T (dg (ρ.n a1)) (dg (ρ.n b1)) (k + 8)) ?_ fun j hj => ⟨by have := (h3 j hj).2; omega, 0, ?_⟩
      · rw [e1, e2, e3, e5, wm, p1, ws, ws]; exact key
      · simp [dot, X]
    · cases hh
  · cases hh

theorem rule_ok {t0 t : Tt} (H0 : TOK E xs xp ρ t0) (H : TOK E xs xp ρ t) (hv : ∀ i, ρ.n i < 2^256) (o : Nat) (a : List V) (ha : ∀ v ∈ a, v.val ρ < 2^256) :
    FOK xs xp ρ (rule t0 t o a) (pv E o (vals ρ a) (fun _ => 0) 0) := by
  unfold rule
  split
  · rename_i x y
    have fx := fct_ok (xs := xs) (xp := xp) H x
    have fy := fct_ok (xs := xs) (xp := xp) H y
    have hx := ha x (by simp)
    have hy := ha y (by simp)
    simp only [bif_beq]
    split
    · rename_i ho; subst ho
      exact rAdd_ok fx fy
    split
    · rename_i ho; subst ho
      split
      · rename_i L M h1 h2
        rw [h1] at fx; rw [h2] at fy
        exact rSub_ok fx fy
      · rename_i L h1 h2
        rw [h1] at fx
        split
        · rename_i z hz
          cases c : veq z x
          · trivial
          have := veq_sound c
          subst this
          show FOK xs xp ρ (rBar L) (wsub (z.val ρ) (y.val ρ))
          rw [barr_ok H0 hz]
          exact rBar_ok fx hx
        · trivial
      · split
        · rename_i a b hab
          split
          · rename_i h hp
            exact hi_ok H0 H hv hab hp
          · trivial
        · trivial
      · trivial
    split
    · rename_i ho; subst ho
      split
      · rename_i k y
        split
        · rename_i L h1
          rw [h1] at fy
          exact rMul_ok _ fy
        · trivial
      · rename_i a b
        split
        · rename_i h hp
          exact lo_ok H hv hp
        · split
          · rename_i h hp
            have := lo_ok (xs := xs) (xp := xp) H hv hp
            show LinOK xs xp ρ _ (wmul (ρ.n a) (ρ.n b))
            unfold wmul; rw [Nat.mul_comm]; exact this
          · trivial
      · trivial
    split
    · rename_i ho; subst ho
      split
      · split
        · rename_i z hz
          split
          · rename_i L hL
            have fz := fct_ok (xs := xs) (xp := xp) H z
            rw [hL] at fz
            show FOK xs xp ρ (rMont L) (wshr 16 (y.val ρ))
            rw [mont_ok H0 hz]
            refine rMont_ok fz ?_
            obtain ⟨i, rfl⟩ := mont_v hz
            exact hv i
          · trivial
        · trivial
      · trivial
    · trivial
  · trivial

/-- What the caller says is right. -/
def EvOK : Nat × Ev → Prop
  | (i, .s k) => ∀ j, j < 8 → dg (ρ.n i) j = xs k j ∧ xs k j ≤ 4095
  | (i, .k) => ∀ j, j < 8 → dg (ρ.n i) j ≤ 12288
  | (i, .p k) => ∀ j, j < 8 → dg (ρ.n i) j = xp k j

structure PsOK (E : Env3) (xs xp : Nat → Nat → Nat) (ρ : Va) (s : Ps) : Prop where
  t : TOK E xs xp ρ s.t
  ev : ∀ e ∈ s.ev, EvOK (xs := xs) (xp := xp) (ρ := ρ) e
  po : ∀ e ∈ s.po, ∃ h, h < 2^32 ∧ Proper xs xp ρ e.2.2 h (ρ.n e.2.1)

theorem put1_ok {s s' : Ps} {d : Nd} {f : F} {ev : List (Nat × Ev)} {po : List (Nat × Nat × Lf)} (H : PsOK E xs xp ρ s)
    (hd : ρ.n s.i = d.val E ρ) (hf : FOK xs xp ρ f (ρ.n s.i))
    (he : ∀ e ∈ ev, EvOK (xs := xs) (xp := xp) (ρ := ρ) e) (hp : ∀ e ∈ po, ∃ h, h < 2^32 ∧ Proper xs xp ρ e.2.2 h (ρ.n e.2.1))
    (h : put1 s d f ev po = some s') : PsOK E xs xp ρ s' ∧ s'.i = s.i + 1 := by
  unfold put1 at h
  split at h
  · simp only [fN_eq, Option.some.injEq] at h
    subst h
    exact ⟨⟨H.t, he, hp⟩, rfl⟩
  simp only [Tb.set_eq, fN_eq, Option.some.injEq] at h
  subst h
  refine ⟨⟨?_, he, hp⟩, rfl⟩
  intro i e hi
  rcases Tb.get_put 40 _ _ _ _ _ hi with ⟨rfl, rfl⟩ | ⟨_, hg⟩
  · exact ⟨hd, hf⟩
  · exact H.t i e hg

theorem unit_ok {f : Fam} {h v k : Nat} (hv : v < 2^256) (hl : ∀ j, j < 8 → dg v j ≤ h ∧ dg v j = X xs xp ρ f k j) :
    LinOK xs xp ρ ⟨f, 0, 0, h, 0, unit k, 0, 0, 0⟩ v :=
  linOK_of (dg v) (P_dg 8 v hv).symm fun j hj => ⟨(hl j hj).1, 0, by rw [dot_unit, ← (hl j hj).2]; omega⟩

theorem one_ok {t0 : Tt} (H0 : TOK E xs xp ρ t0) (hv : ∀ i, ρ.n i < 2^256) {s s' : Ps} {d : Nd} (H : PsOK E xs xp ρ s) (hd : ρ.n s.i = d.val E ρ)
    (ha : ∀ v ∈ d.a, v.val ρ < 2^256) (h : one t0 s d = some s') : PsOK E xs xp ρ s' ∧ s'.i = s.i + 1 := by
  have R := rule_ok (xs := xs) (xp := xp) H0 H.t hv d.o d.a ha
  have R : FOK xs xp ρ (rule t0 s.t d.o d.a) (ρ.n s.i) := by rw [hd]; exact R
  unfold one at h
  split at h
  · rename_i j e ev he
    rw [bif_beq] at h
    have hev : ∀ e ∈ ev, EvOK (xs := xs) (xp := xp) (ρ := ρ) e := fun e' h' => H.ev e' (by rw [he]; exact List.mem_cons_of_mem _ h')
    have h0 := H.ev (j, e) (by rw [he]; exact List.mem_cons_self ..)
    split at h
    · rename_i hj
      subst hj
      split at h
      · rename_i k
        rw [fL'_eq] at h
        have h0 : ∀ j, j < 8 → dg (ρ.n s.i) j = xs k j ∧ xs k j ≤ 4095 := h0
        have u : LinOK xs xp ρ ⟨.s, 0, 0, 4095, 0, unit k, 0, 0, 0⟩ (ρ.n s.i) :=
          unit_ok (hv _) fun j hj => ⟨by rw [(h0 j hj).1]; exact (h0 j hj).2, (h0 j hj).1⟩
        exact put1_ok (f := .lin _) H hd u hev H.po h
      · have h0 : ∀ j, j < 8 → dg (ρ.n s.i) j ≤ 12288 := h0
        exact put1_ok (f := .key) H hd h0 hev H.po h
      · rename_i k
        split at h
        · rename_i L hL
          rw [hL] at R
          split at h
          · rename_i t ht
            simp only [fL'_eq, fN_eq] at h
            obtain ⟨p1, p2⟩ := LinOK.proper R ht (hv _)
            have h0 : ∀ j, j < 8 → dg (ρ.n s.i) j = xp k j := h0
            have u : LinOK xs xp ρ ⟨.p, 0, 0, t, 0, unit k, 0, 0, 0⟩ (ρ.n s.i) := unit_ok (hv _) fun j hj => ⟨(p1 j hj).1, h0 j hj⟩
            refine put1_ok (f := .lin _) H hd u hev ?_ h
            intro e he
            rcases List.mem_cons.mp he with rfl | he
            · exact ⟨t, p2, p1⟩
            · exact H.po e he
          · cases h
        · cases h
    · rw [fF_eq] at h
      exact put1_ok H hd R H.ev H.po h
  · rw [fF_eq] at h
    exact put1_ok H hd R (fun _ h => by cases h) H.po h

theorem pass_ok {t0 : Tt} (H0 : TOK E xs xp ρ t0) (hv : ∀ i, ρ.n i < 2^256) : ∀ (l : List Nd) (s s' : Ps), PsOK E xs xp ρ s → SatF E ρ s.i l →
    (∀ d ∈ l, ∀ v ∈ d.a, v.val ρ < 2^256) → pass t0 l s = some s' → PsOK E xs xp ρ s'
  | [], s, s', H, _, _, h => by cases h; exact H
  | d :: l, s, s', H, hS, ha, h => by
    unfold pass at h
    split at h
    · rename_i t ht
      obtain ⟨H1, e⟩ := one_ok H0 hv H hS.1 (ha d (List.mem_cons_self ..)) ht
      exact pass_ok H0 hv l t s' H1 (by rw [e]; exact hS.2) (fun d hd => ha d (List.mem_cons_of_mem _ hd)) h
    · cases h

end
end Falcon4x
