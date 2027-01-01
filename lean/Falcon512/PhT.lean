/- SPDX-License-Identifier: MIT
   Soundness of the rules and of the pass of `Falcon512/Ph.lean` over the operations of a run. -/
import Falcon512.PhS
set_option autoImplicit false

namespace Falcon512
open Falcon4x MLDSA.KS.Evm MLDSA.KS.Evm3
open MLDSA.KS (wadd wmul wsub wshr wshl wand wmulmod)
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv)

theorem P_sh16 : ∀ (n : Nat) (l : Nat → Nat), (∀ j, j < n → l j < 2^32) →
    (P n fun _ => 0xffff) &&& (P n l / 2^16) = P n fun j => l j / 2^16
  | 0, _, _ => by simp [P]
  | n + 1, l, h => by
    simp only [P]
    have h0 := h 0 (by omega)
    have ih := P_sh16 n (fun j => l (j + 1)) (fun j hj => h _ (by omega))
    generalize P n (fun j => l (j + 1)) = X at *
    have e : (l 0 + 2^32 * X) / 2^16 = (l 0 / 2^16 + 2^16 * (X % 2^16)) + 2^32 * (X / 2^16) := by omega
    rw [e, and_split _ _ _ _ (by decide) (by omega), ih]
    congr 1
    rw [Nat.and_comm, show (0xffff : Nat) = 2^16 - 1 by decide, Nat.and_two_pow_sub_one_eq_mod]
    omega

section
variable {E : Env3} {xs xp : Nat → Nat → Nat} {ρ : Va}

/-- Facts of a table. -/
def TGK (E : Env3) (xs xp : Nat → Nat → Nat) (ρ : Va) (t : Tg) : Prop := ∀ i e, t.get i = some e → GOK xs xp ρ e.f (ρ.n i)

theorem cfG_ok (k : Nat) : GOK xs xp ρ (cfG k) k := by
  unfold cfG
  rw [fN_eq, bif_beq]
  split
  · rename_i h
    rw [fN_eq]
    refine ⟨fun _ => ((k % 2^32 : Nat) : Int), ⟨0, ?_⟩, fun j _ => ⟨?_, ?_, (k % 2^32 / 12289 : Nat), ?_⟩⟩
    · rw [PI_cast, ← R1_P, h]; omega
    · simp only; omega
    · simp only; omega
    · simp only [cb, dot]; omega
  · trivial

theorem fctG_ok {t : Tg} (H : TGK E xs xp ρ t) (x : V) : GOK xs xp ρ (fctG t x) (x.val ρ) := by
  unfold fctG
  split
  · rename_i i
    split
    · rename_i e he; exact H i e he
    · trivial
  · exact cfG_ok _
  · trivial

theorem half_lt {a k d v : Nat} (H : HfOK ρ a k d v) : v < 2^256 := by
  rw [H.2.2]
  exact P_lt 8 _ fun j _ => Nat.lt_of_le_of_lt (H.1 _) (by decide)

theorem prK_aux (hv : ∀ i, ρ.n i < 2^256) {L : Lp} {a b : Nat} (fa : LpOK xs xp ρ L (ρ.n a)) (fb : ∀ j, j < 8 → dg (ρ.n b) j ≤ 12288)
    (c : can L = true) : HfOK ρ a b 0 (wmul (ρ.n a) (ρ.n b)) := by
  have h := fun k => T_le (dg (ρ.n a)) (dg (ρ.n b)) 12288 12288 k (fun j hj => (fa.can c (hv a) j hj).1) fb
  have h : ∀ j, T (dg (ρ.n a)) (dg (ρ.n b)) j ≤ 1207959552 := fun j => Nat.le_trans (h j) (by decide)
  obtain ⟨p1, p2, _⟩ := prod_parts (hv a) (hv b) (by decide) h
  refine ⟨h, fun j hj => ?_, ?_⟩
  · have := T_tilt (dg (ρ.n a)) (dg (ρ.n b)) 12288 12288 (fun j hj => (fa.can c (hv a) j hj).1) fb j hj
    omega
  show (ρ.n a * ρ.n b) % 2^256 = _
  rw [p1, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt p2]
  rfl

theorem prK_ok {t : Tg} (H : TGK E xs xp ρ t) (hv : ∀ i, ρ.n i < 2^256) (a b : Nat) : GOK xs xp ρ (prK t a b) (wmul (ρ.n a) (ρ.n b)) := by
  have fa := fctG_ok H (.v a)
  have fb := fctG_ok H (.v b)
  unfold prK
  split
  · rename_i L ha hb
    rw [ha] at fa; rw [hb] at fb
    cases c : can L
    · trivial
    · exact prK_aux hv fa fb c
  · rename_i L ha hb
    rw [ha] at fa; rw [hb] at fb
    cases c : can L
    · trivial
    · rw [Bool.cond_true]
      have := prK_aux hv fb fa c
      unfold wmul at this ⊢
      rw [Nat.mul_comm]; exact this
  · trivial

/-- The high half from the residue modulo 2^256 - 1. -/
theorem hi_half (hv : ∀ i, ρ.n i < 2^256) {a k : Nat} {l : Nat} (fa : ∀ j, T (dg (ρ.n a)) (dg (ρ.n k)) j ≤ 1207959552)
    (fs : ∀ j, j < 8 → T (dg (ρ.n a)) (dg (ρ.n k)) j + T (dg (ρ.n a)) (dg (ρ.n k)) (j + 8) ≤ 1207959552)
    (hl : l = P 8 fun j => T (dg (ρ.n a)) (dg (ρ.n k)) (j + 0)) :
    wsub (wmulmod (ρ.n a) (ρ.n k) ALL) l = P 8 fun j => T (dg (ρ.n a)) (dg (ρ.n k)) (j + 8) := by
  obtain ⟨p1, p2, p3⟩ := prod_parts (hv a) (hv k) (by decide) fa
  have hl : l = P 8 (T (dg (ρ.n a)) (dg (ρ.n k))) := hl
  have s1 : P 8 (T (dg (ρ.n a)) (dg (ρ.n k))) + P 8 (fun j => T (dg (ρ.n a)) (dg (ρ.n k)) (j + 8)) < 2^256 - 1 := by
    rw [P_add, P]
    have h0 := fs 0 (by decide)
    have h' := P_lt 7 (fun j => T (dg (ρ.n a)) (dg (ρ.n k)) (j + 1) + T (dg (ρ.n a)) (dg (ρ.n k)) (j + 1 + 8)) (fun j hj => by have := fs (j + 1) (by omega); omega)
    generalize P 7 _ = y at *
    omega
  rw [wm_all, p1, ← hl]
  rw [← hl] at s1 p2
  generalize P 8 (fun j => T (dg (ρ.n a)) (dg (ρ.n k)) (j + 8)) = y at *
  show ((l + 2^256 * y) % (2^256 - 1) + (2^256 - l % 2^256)) % 2^256 = y
  have e : (l + 2^256 * y) % (2^256 - 1) = l + y := by
    rw [show l + 2^256 * y = (l + y) + (2^256 - 1) * y by omega, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt s1]
  rw [e]; omega

theorem m16_P : M16 = P 8 fun _ => 0xffff := R1_P _

theorem low_ok (l : Nat → Nat) (b : ∀ j, j < 8 → l j < 2^32) : wand M16 (P 8 l) = P 8 fun j => l j % 2^16 := by
  have e := P_mask16 8 l b
  rw [Nat.and_comm, ← m16_P] at e
  exact e

theorem high_ok (l : Nat → Nat) (b : ∀ j, j < 8 → l j < 2^32) : wand M16 (wshr 16 (P 8 l)) = P 8 fun j => l j / 2^16 := by
  have e := P_sh16 8 l b
  rw [← m16_P] at e
  have h : ∀ v : Nat, wshr 16 v = v / 2^16 := fun v => ite_eq_left (by decide)
  rw [h]
  exact e

theorem piece_ok {a k d v : Nat} (H : HfOK ρ a k d v) :
    wand M16 v = (P 8 fun j => T (dg (ρ.n a)) (dg (ρ.n k)) (j + d) % 2^16) ∧ wand M16 (wshr 16 v) = P 8 fun j => T (dg (ρ.n a)) (dg (ρ.n k)) (j + d) / 2^16 := by
  have b : ∀ j, j < 8 → T (dg (ρ.n a)) (dg (ρ.n k)) (j + d) < 2^32 := fun j _ => Nat.lt_of_le_of_lt (H.1 _) (by decide)
  rw [H.2.2]
  exact ⟨low_ok _ b, high_ok _ b⟩

theorem piece0_ok {g : G} {v : Nat} (H : GOK xs xp ρ g v) : GOK xs xp ρ (pieceO 0 g) (wand M16 v) := by
  unfold pieceO
  split
  · rename_i a k
    refine lpOK_of _ (piece_ok H).1 fun j _ => ⟨by have := Nat.mod_lt (T (dg (ρ.n a)) (dg (ρ.n k)) (j + 0)) (show 0 < 2^16 by decide); omega, 0, ?_⟩
    simp [cb, dot, Xg]
  · rename_i a k
    refine lpOK_of _ (piece_ok H).1 fun j _ => ⟨by have := Nat.mod_lt (T (dg (ρ.n a)) (dg (ρ.n k)) (j + 8)) (show 0 < 2^16 by decide); omega, 0, ?_⟩
    simp [cb, dot, Xg]
  · trivial

theorem piece1_ok {g : G} {v : Nat} (H : GOK xs xp ρ g v) : GOK xs xp ρ (pieceO 1 g) (wand M16 (wshr 16 v)) := by
  unfold pieceO
  split
  · rename_i a k
    refine lpOK_of _ (piece_ok H).2 fun j _ => ⟨by have := H.1 (j + 0); omega, 0, ?_⟩
    simp [cb, dot, Xg]
  · rename_i a k
    refine lpOK_of _ (piece_ok H).2 fun j _ => ⟨by have := H.1 (j + 8); omega, 0, ?_⟩
    simp [cb, dot, Xg]
  · trivial

theorem recv_ok {t0 : Tt} (H0 : TOK E (fun _ _ => 0) (fun _ _ => 0) ρ t0) {x y : V} (h : recv t0 x = some y) :
    x.val ρ = wmulmod SCALE (wand MHI (y.val ρ)) ALL := by
  unfold recv at h
  split at h
  · rename_i s u m ha
    cases c : (Nat.beq s SCALE && Nat.beq m ALL)
    · rw [c] at h; cases h
    rw [c, Bool.cond_true] at h
    rw [Bool.and_eq_true] at c
    have c1 := Nat.eq_of_beq_eq_true c.1
    have c2 := Nat.eq_of_beq_eq_true c.2
    have e := ar_ok H0 ha (by simp)
    have e2 := byC_ok H0 h
    rw [e, c1, c2]
    show wmulmod SCALE (u.val ρ) ALL = _
    rw [e2]; rfl
  · cases h

theorem ruleG_ok {t0 : Tt} {t : Tg} (H0 : TOK E (fun _ _ => 0) (fun _ _ => 0) ρ t0) (H : TGK E xs xp ρ t) (hv : ∀ i, ρ.n i < 2^256) (o : Nat) (a : List V)
    (ha : ∀ v ∈ a, v.val ρ < 2^256) : GOK xs xp ρ (ruleG t0 t o a) (pv E o (vals ρ a) (fun _ => 0) 0) := by
  unfold ruleG
  split
  · rename_i x y
    have fx := fctG_ok H x
    have fy := fctG_ok H y
    have hy := ha y (by simp)
    simp only [bif_beq]
    split
    · rename_i ho; subst ho
      split
      · rename_i L M h1 h2
        rw [h1] at fx; rw [h2] at fy
        exact lAdd_ok fx fy
      · rename_i L M h1 h2
        rw [h1] at fx; rw [h2] at fy
        exact pAdd_ok fx fy
      · rename_i M h2 _
        rw [h2] at fy
        split
        · exact pCst_ok _ fy
        · trivial
      · trivial
    split
    · rename_i ho; subst ho
      split
      · rename_i L M h1 h2
        rw [h1] at fx; rw [h2] at fy
        exact lSub_ok fx fy
      · rename_i L M h1 h2
        rw [h1] at fx; rw [h2] at fy
        exact pSub_ok fx fy
      · rename_i a k h2
        rw [h2] at fy
        split
        · rename_i a' k' m hm
          cases c : (Nat.beq m ALL && ((Nat.beq a a' && Nat.beq k k') || (Nat.beq a k' && Nat.beq k a')))
          · trivial
          rw [Bool.cond_true]
          simp only [Bool.and_eq_true, Bool.or_eq_true] at c
          obtain ⟨c0, c⟩ := c
          have c0 := Nat.eq_of_beq_eq_true c0
          subst c0
          have e : x.val ρ = wmulmod (ρ.n a') (ρ.n k') ALL := ar_ok H0 hm (by simp)
          have e : x.val ρ = wmulmod (ρ.n a) (ρ.n k) ALL := by
            rcases c with ⟨c1, c2⟩ | ⟨c1, c2⟩ <;> have c1 := Nat.eq_of_beq_eq_true c1 <;> have c2 := Nat.eq_of_beq_eq_true c2 <;> subst c1 c2
            · exact e
            · rw [e, wm_all, wm_all, Nat.mul_comm]
          refine ⟨fy.1, fy.2.1, ?_⟩
          show wsub (x.val ρ) (y.val ρ) = _
          rw [e]
          exact hi_half hv fy.1 fy.2.1 fy.2.2
        · trivial
      · trivial
    split
    · rename_i ho; subst ho
      split
      · rename_i k y
        split
        · rename_i L h1
          rw [h1] at fy
          exact pMul_ok _ fy
        · trivial
      · exact prK_ok H hv _ _
      · trivial
    split
    · rename_i ho; subst ho
      split
      · rename_i c
        have ec : pv E 0x16 (vals ρ [.c c, y]) (fun _ => 0) 0 = wand c (y.val ρ) := rfl
        rw [ec]
        split
        · rename_i hc; rw [hc]
          split
          · rename_i z hz
            have fz := fctG_ok H z
            split
            · rename_i P hP
              rw [hP] at fz
              rw [recv_ok H0 hz]
              by_cases hz' : z.val ρ < 2^256
              · exact pRec_ok fz hz'
              · exfalso
                cases z with
                | v i => exact hz' (hv i)
                | c k => replace hP : cfG k = .ph P := hP; unfold cfG at hP; rw [fN_eq] at hP; cases h : Nat.beq (rep (k % 2^32)) k <;> rw [h] at hP <;> simp [fN_eq] at hP
                | p _ _ => cases hP
            · trivial
          · trivial
        split
        · rename_i hc; rw [hc]
          split
          · rename_i z hz
            have e : y.val ρ = wshr 16 (z.val ρ) := ar_ok H0 hz (by simp)
            rw [e]
            exact piece1_ok (fctG_ok H z)
          · exact piece0_ok fy
        · trivial
      · trivial
    · trivial
  · trivial

/-- What the caller says is right. -/
def EhOK : Nat × Eh → Prop
  | (i, .s k) => ∀ j, j < 8 → dg (ρ.n i) j = xs k j ∧ xs k j ≤ 4095
  | (i, .h k) => ∀ j, j < 8 → dg (ρ.n i) j = xp (64 + k) j ∧ xp (64 + k) j ≤ 61444
  | (i, .k) => ∀ j, j < 8 → dg (ρ.n i) j ≤ 12288
  | (i, .p k) => ∀ j, j < 8 → dg (ρ.n i) j = xp k j

structure QsOK (E : Env3) (xs xp : Nat → Nat → Nat) (ρ : Va) (s : Qs) : Prop where
  t : TGK E xs xp ρ s.t
  ev : ∀ e ∈ s.ev, EhOK (xs := xs) (xp := xp) (ρ := ρ) e
  po : ∀ e ∈ s.po, ∀ j, j < 8 → dg (ρ.n e.2.1) j ≤ 12288 ∧ Mq (dg (ρ.n e.2.1) j) (cb xs xp ρ e.2.2.f e.2.2.c e.2.2.n j : Nat)

theorem put2_ok {s s' : Qs} {d : Nd} {f : G} {ev : List (Nat × Eh)} {po : List (Nat × Nat × Lp)} (H : QsOK E xs xp ρ s)
    (hf : GOK xs xp ρ f (ρ.n s.i)) (he : ∀ e ∈ ev, EhOK (xs := xs) (xp := xp) (ρ := ρ) e)
    (hp : ∀ e ∈ po, ∀ j, j < 8 → dg (ρ.n e.2.1) j ≤ 12288 ∧ Mq (dg (ρ.n e.2.1) j) (cb xs xp ρ e.2.2.f e.2.2.c e.2.2.n j : Nat))
    (h : put2 s d f ev po = some s') : QsOK E xs xp ρ s' ∧ s'.i = s.i + 1 := by
  unfold put2 at h
  split at h
  · simp only [fN_eq, Option.some.injEq] at h
    subst h
    exact ⟨⟨H.t, he, hp⟩, rfl⟩
  simp only [Tb.set_eq, fN_eq, Option.some.injEq] at h
  subst h
  refine ⟨⟨?_, he, hp⟩, rfl⟩
  intro i e hi
  rcases Tb.get_put 40 _ _ _ _ _ hi with ⟨rfl, rfl⟩ | ⟨_, hg⟩
  · exact hf
  · exact H.t i e hg

theorem unitG_ok {f : Fm} {h v k : Nat} (hv : v < 2^256) (hl : ∀ j, j < 8 → dg v j ≤ h ∧ dg v j = Xg xs xp ρ f k j) :
    LpOK xs xp ρ ⟨f, 0, 0, h, 0, unit k, 0⟩ v :=
  lpOK_of (dg v) (P_dg 8 v hv).symm fun j hj => ⟨(hl j hj).1, 0, by unfold cb; rw [dot_unit, ← (hl j hj).2]; omega⟩

theorem oneG_ok {t0 : Tt} (H0 : TOK E (fun _ _ => 0) (fun _ _ => 0) ρ t0) (hv : ∀ i, ρ.n i < 2^256) {s s' : Qs} {d : Nd} (H : QsOK E xs xp ρ s) (hd : ρ.n s.i = d.val E ρ)
    (ha : ∀ v ∈ d.a, v.val ρ < 2^256) (h : oneG t0 s d = some s') : QsOK E xs xp ρ s' ∧ s'.i = s.i + 1 := by
  have R : GOK xs xp ρ (ruleG t0 s.t d.o d.a) (ρ.n s.i) := by rw [hd]; exact ruleG_ok H0 H.t hv d.o d.a ha
  unfold oneG at h
  split at h
  · rename_i j e ev he
    rw [bif_beq] at h
    have hev : ∀ e ∈ ev, EhOK (xs := xs) (xp := xp) (ρ := ρ) e := fun e' h' => H.ev e' (by rw [he]; exact List.mem_cons_of_mem _ h')
    have h0 := H.ev (j, e) (by rw [he]; exact List.mem_cons_self ..)
    split at h
    · rename_i hj
      subst hj
      split at h
      · rename_i k
        rw [fL'_eq] at h
        have h0 : ∀ j, j < 8 → dg (ρ.n s.i) j = xs k j ∧ xs k j ≤ 4095 := h0
        have u : LpOK xs xp ρ ⟨.s, 0, 0, 4095, 0, unit k, 0⟩ (ρ.n s.i) :=
          unitG_ok (hv _) fun j hj => ⟨by rw [(h0 j hj).1]; exact (h0 j hj).2, (h0 j hj).1⟩
        exact put2_ok (f := .lin _) H u hev H.po h
      · rename_i k
        rw [fL'_eq] at h
        have h0 : ∀ j, j < 8 → dg (ρ.n s.i) j = xp (64 + k) j ∧ xp (64 + k) j ≤ 61444 := h0
        have u : LpOK xs xp ρ ⟨.p, 0, 0, 61444, 0, unit (64 + k), 0⟩ (ρ.n s.i) :=
          unitG_ok (hv _) fun j hj => ⟨by rw [(h0 j hj).1]; exact (h0 j hj).2, (h0 j hj).1⟩
        exact put2_ok (f := .lin _) H u hev H.po h
      · have h0 : ∀ j, j < 8 → dg (ρ.n s.i) j ≤ 12288 := h0
        exact put2_ok (f := .key) H h0 hev H.po h
      · rename_i k
        split at h
        · rename_i L hL
          rw [hL] at R
          cases c : can L
          · rw [c] at h; cases h
          rw [c, Bool.cond_true, fL'_eq] at h
          have p1 := LpOK.can R c (hv _)
          have h0 : ∀ j, j < 8 → dg (ρ.n s.i) j = xp k j := h0
          have u : LpOK xs xp ρ ⟨.p, 0, 0, 12288, 0, unit k, 0⟩ (ρ.n s.i) := unitG_ok (hv _) fun j hj => ⟨(p1 j hj).1, h0 j hj⟩
          refine put2_ok (f := .lin _) H u hev ?_ h
          intro e he
          rcases List.mem_cons.mp he with rfl | he
          · exact p1
          · exact H.po e he
        · cases h
    · rw [fG_eq] at h
      exact put2_ok H R H.ev H.po h
  · rw [fG_eq] at h
    exact put2_ok H R (fun _ h => by cases h) H.po h

theorem passG_ok {t0 : Tt} (H0 : TOK E (fun _ _ => 0) (fun _ _ => 0) ρ t0) (hv : ∀ i, ρ.n i < 2^256) : ∀ (l : List Nd) (s s' : Qs), QsOK E xs xp ρ s → SatF E ρ s.i l →
    (∀ d ∈ l, ∀ v ∈ d.a, v.val ρ < 2^256) → passG t0 l s = some s' → QsOK E xs xp ρ s' ∧ s'.i = s.i + l.length
  | [], s, s', H, _, _, h => by cases h; exact ⟨H, rfl⟩
  | d :: l, s, s', H, hS, ha, h => by
    unfold passG at h
    split at h
    · rename_i t ht
      obtain ⟨H1, e⟩ := oneG_ok H0 hv H hS.1 (ha d (List.mem_cons_self ..)) ht
      obtain ⟨H2, e2⟩ := passG_ok H0 hv l t s' H1 (by rw [e]; exact hS.2) (fun d hd => ha d (List.mem_cons_of_mem _ hd)) h
      exact ⟨H2, by rw [e2, e, List.length_cons]; omega⟩
    · cases h

end
end Falcon512
