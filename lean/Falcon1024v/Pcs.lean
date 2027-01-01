/- SPDX-License-Identifier: MIT
   The runs cut in pieces: from the pieces checked by the kernel to one run and the facts of its words, after Falcon512/ArS.lean. -/
import Falcon1024v.Chk
import Falcon1024v.PhT
import Falcon512.RunK
set_option autoImplicit false

namespace Falcon1024v
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv Img)
open Falcon512 (RelK stepIK stepIK_ok)

/-! The Boolean comparisons. -/

theorem geq_ok : ∀ {f g : G}, geq f g = true → f = g
  | .no, .no, _ | .key, .key, _ => rfl
  | .lo a b, .lo c d, h | .hi a b, .hi c d, h => by
    simp only [geq, Bool.and_eq_true] at h
    rw [Nat.eq_of_beq_eq_true h.1, Nat.eq_of_beq_eq_true h.2]
  | .lin ⟨f, lp, ln, hp, hn, c, n⟩, .lin ⟨f', lp', ln', hp', hn', c', n'⟩, h => by
    simp only [geq, Bool.and_eq_true] at h
    obtain ⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩ := h
    rw [Fm.eq_sound h1, Nat.eq_of_beq_eq_true h2, Nat.eq_of_beq_eq_true h3, Nat.eq_of_beq_eq_true h4, Nat.eq_of_beq_eq_true h5, leq_ok h6, Nat.eq_of_beq_eq_true h7]
  | .ph ⟨f, ap, an, lp, ln, hp, hn, c, n⟩, .ph ⟨f', ap', an', lp', ln', hp', hn', c', n'⟩, h => by
    simp only [geq, Bool.and_eq_true] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩, h9⟩ := h
    rw [Fm.eq_sound h1, Nat.eq_of_beq_eq_true h2, Nat.eq_of_beq_eq_true h3, Nat.eq_of_beq_eq_true h4, Nat.eq_of_beq_eq_true h5,
      Nat.eq_of_beq_eq_true h6, Nat.eq_of_beq_eq_true h7, leq_ok h8, Nat.eq_of_beq_eq_true h9]
  | .no, .key, h | .no, .lo _ _, h | .no, .hi _ _, h | .no, .lin _, h | .no, .ph _, h
  | .key, .no, h | .key, .lo _ _, h | .key, .hi _ _, h | .key, .lin _, h | .key, .ph _, h
  | .lo _ _, .no, h | .lo _ _, .key, h | .lo _ _, .hi _ _, h | .lo _ _, .lin _, h | .lo _ _, .ph _, h
  | .hi _ _, .no, h | .hi _ _, .key, h | .hi _ _, .lo _ _, h | .hi _ _, .lin _, h | .hi _ _, .ph _, h
  | .lin _, .no, h | .lin _, .key, h | .lin _, .lo _ _, h | .lin _, .hi _ _, h | .lin _, .ph _, h
  | .ph _, .no, h | .ph _, .key, h | .ph _, .lo _ _, h | .ph _, .hi _ _, h | .ph _, .lin _, h => by cases h

theorem subG_ok : ∀ {s t : Tg}, subG s t = true → ∀ i e, s.get i = some e → ∃ e', t.get i = some e' ∧ e.f = e'.f
  | .l, _, _ => fun _ _ h => by cases h
  | .n _ _ _, .l, h => by cases h
  | .n v a b, .n w c d, h => by
    simp only [subG, Bool.and_eq_true] at h
    intro i e hi
    simp only [Tb.get, bif_beq] at hi ⊢
    split
    · rename_i i0; rw [if_pos i0] at hi
      subst hi
      have := h.1.1
      cases w with
      | none => cases this
      | some e' => exact ⟨e', rfl, geq_ok this⟩
    · rename_i i0; rw [if_neg i0] at hi
      split
      · rename_i i1; rw [if_pos i1] at hi; exact subG_ok h.1.2 _ _ hi
      · rename_i i1; rw [if_neg i1] at hi; exact subG_ok h.2 _ _ hi

theorem leqH_ok : ∀ {l m : List (Nat × Eh)}, leqH l m = true → l = m
  | [], [], _ => rfl
  | (i, e) :: l, (j, e') :: m, h => by
    simp only [leqH, Bool.and_eq_true] at h
    rw [Nat.eq_of_beq_eq_true h.1.1, leqH_ok h.2]
    have := h.1.2
    cases e <;> cases e' <;> first | rfl | (cases this; done) | rw [Nat.eq_of_beq_eq_true this]
  | [], _ :: _, h | _ :: _, [], h => by cases h

theorem leqO_ok : ∀ {l m : List (Nat × Nat × Lp)}, leqO l m = true → l = m
  | [], [], _ => rfl
  | (i, j, L) :: l, (i', j', L') :: m, h => by
    simp only [leqO, Bool.and_eq_true] at h
    have := geq_ok h.1.2
    cases this
    rw [Nat.eq_of_beq_eq_true h.1.1.1, Nat.eq_of_beq_eq_true h.1.1.2, leqO_ok h.2]
  | [], _ :: _, h | _ :: _, [], h => by cases h

/-! Pieces. -/

/-- A piece: the state after it, its operations, the state of the pass after it. -/
abbrev Pk := S × List Nd × Qs

def ChainK (I : Img) (stop f : Nat) (t0 : Tt) : S → Qs → List Pk → Prop
  | _, _, [] => True
  | s, p, (s', l, p') :: r => stepIK I stop f { s with ns := [] } s' = true ∧ (leqN s'.ns.reverse l && wf l s.n && tabOK t0 l s.n && Nat.beq s'.n (s.n + l.length)) = true ∧
      stepQ t0 l p p' = true ∧ ChainK I stop f t0 s' p' r

def lastK : S → List Pk → S
  | s, [] => s
  | _, (s', _, _) :: r => lastK s' r

def lastQ : Qs → List Pk → Qs
  | p, [] => p
  | _, (_, _, p') :: r => lastQ p' r

/-- The operations of the pieces hold. -/
def AllK (E : Env3) (ρ : Va) : S → List Pk → Prop
  | _, [] => True
  | s, (s', l, _) :: r => SatF E ρ s.n l ∧ (∀ d ∈ l, ∀ v ∈ d.a, v.val ρ < 2^256) ∧ AllK E ρ s' r

section
variable {E : Env3} {I : Img} {stop f : Nat} {t0 : Tt}

theorem chain_inv {s s' : S} {p p' : Qs} {l : List Nd} {r : List Pk} (h : ChainK I stop f t0 s p ((s', l, p') :: r)) :
    stepIK I stop f { s with ns := [] } s' = true ∧ s'.ns.reverse = l ∧ wf l s.n = true ∧ tabOK t0 l s.n = true ∧ s'.n = s.n + l.length ∧
    stepQ t0 l p p' = true ∧ ChainK I stop f t0 s' p' r := by
  obtain ⟨h1, h2, h3, h4⟩ := h
  simp only [Bool.and_eq_true] at h2
  exact ⟨h1, leqN_ok h2.1.1.1, h2.1.1.2, h2.1.2, Nat.eq_of_beq_eq_true h2.2, h3, h4⟩

theorem chain_ex : ∀ (r : List Pk) (s : S) (p : Qs) (ρ : Va), ChainK I stop f t0 s p r → Bas E ρ →
    ∃ ρ' : Va, ρ'.b = ρ.b ∧ (∀ j, j < s.n → ρ'.n j = ρ.n j) ∧ Bas E ρ' ∧ AllK E ρ' s r
  | [], _, _, ρ, _, hB => ⟨ρ, rfl, fun _ _ => rfl, hB, trivial⟩
  | (s', l, p') :: r, s, p, ρ, h, hB => by
    obtain ⟨_, _, h2, _, h4, _, h5⟩ := chain_inv h
    obtain ⟨ρ1, a1, a2, a3, a4, a5⟩ := wf_ex l s.n ρ hB h2
    obtain ⟨ρ2, b1, b2, b3, b4⟩ := chain_ex r s' p' ρ1 h5 a3
    exact ⟨ρ2, b1.trans a1, fun j hj => (b2 j (by omega)).trans (a2 j hj), b3, SatF.congr b1 l s.n s'.n h2 (by omega) b2 a4,
      args_congr b1 l s.n s'.n h2 (by omega) b2 a5, b4⟩

theorem chain_run {ρ : Va} {T : List Nat} {rds : Nat} {buf : List Nat} (hB : Bas E ρ) (hI : I.Ok ρ.n E) (hr : rds < 2^256) :
    ∀ (r : List Pk) (s : S) (p : Qs) (mem : Nat → Nat), ChainK I stop f t0 s p r → AllK E ρ s r → RelK ρ s mem →
    ∃ mem', Run E ⟨s.pc, vals ρ s.st ++ T, mem, rds⟩ buf ⟨(lastK s r).pc, vals ρ (lastK s r).st ++ T, mem', rds⟩ buf ∧ RelK ρ (lastK s r) mem'
  | [], s, _, mem, _, _, R => ⟨mem, run_refl _ _ _, R⟩
  | (s', l, p') :: r, s, p, mem, h, hS, R => by
    obtain ⟨h1, h2, _, _, _, _, h5⟩ := chain_inv h
    obtain ⟨m1, r1, R1⟩ := stepIK_ok (T := T) (buf := buf) hB hI hr h1 (by rw [h2]; exact hS.1) R
    obtain ⟨m2, r2, R2⟩ := chain_run hB hI hr r s' p' m1 h5 hS.2.2 R1
    exact ⟨m2, run_trans r1 r2, R2⟩

theorem chain_tab {ρ : Va} : ∀ (r : List Pk) (s : S) (p : Qs), ChainK I stop f t0 s p r → AllK E ρ s r → s.n ≤ (lastK s r).n ∧
    ∀ i e, s.n ≤ i → i < (lastK s r).n → t0.get i = some e → e.f = .no ∧ ρ.n i = pv E e.o (vals ρ e.a) (fun _ => 0) 0 ∧ ∀ v ∈ e.a, v.val ρ < 2^256
  | [], s, _, _, _ => ⟨Nat.le_refl _, fun i e h1 h2 => by simp only [lastK] at h2; omega⟩
  | (s', l, p') :: r, s, p, h, hS => by
    obtain ⟨_, _, _, h3, h4, _, h5⟩ := chain_inv h
    obtain ⟨i1, i2⟩ := chain_tab r s' p' h5 hS.2.2
    refine ⟨by simp only [lastK]; omega, fun i e a1 a2 he => ?_⟩
    by_cases c : i < s'.n
    · have q := tabOK_ok t0 l s.n h3 (i - s.n) (l[i - s.n]'(by omega)) (List.getElem?_eq_getElem _)
      rw [show s.n + (i - s.n) = i by omega, he] at q
      cases q
      have sat : ∀ (l : List Nd) (n k : Nat) (hk : k < l.length), SatF E ρ n l → ρ.n (n + k) = l[k].val E ρ := by
        intro l
        induction l with
        | nil => intro n k hk; simp at hk
        | cons d l ih =>
          intro n k hk h
          cases k with
          | zero => exact h.1
          | succ k =>
            rw [show n + (k + 1) = n + 1 + k by omega]
            exact ih (n + 1) k (by simpa using hk) h.2
      have := sat l s.n (i - s.n) (by omega) hS.1
      rw [show s.n + (i - s.n) = i by omega] at this
      exact ⟨rfl, this, hS.2.1 _ (List.getElem_mem _)⟩
    · exact i2 i e (by omega) a2 he

theorem chain_pass {ρ : Va} {xs xp : Nat → Nat → Nat} (H0 : TOK E (fun _ _ => 0) (fun _ _ => 0) ρ t0) (hv : ∀ i, ρ.n i < 2^256) :
    ∀ (r : List Pk) (s : S) (p : Qs), ChainK I stop f t0 s p r → AllK E ρ s r → p.i = s.n → QsOK E xs xp ρ p → QsOK E xs xp ρ (lastQ p r)
  | [], _, _, _, _, _, P => P
  | (s', l, p') :: r, s, p, h, hS, hi, P => by
    obtain ⟨_, _, _, _, h4, h6, h5⟩ := chain_inv h
    unfold stepQ at h6
    split at h6
    · rename_i q hq
      simp only [Bool.and_eq_true] at h6
      obtain ⟨⟨⟨g1, g2⟩, g3⟩, g4⟩ := h6
      obtain ⟨Q, ln⟩ := passG_ok H0 hv l p q P (by rw [hi]; exact hS.1) hS.2.1 hq
      have P' : QsOK E xs xp ρ p' := ⟨fun i e he => by obtain ⟨e', h1, h2⟩ := subG_ok g2 i e he; rw [h2]; exact Q.t i e' h1, by rw [leqH_ok g3]; exact Q.ev, by rw [leqO_ok g4]; exact Q.po⟩
      exact chain_pass H0 hv r s' p' h5 hS.2.2 (by rw [← Nat.eq_of_beq_eq_true g1, ln]; omega) P'
    · cases h6

end

end Falcon1024v
