/- SPDX-License-Identifier: MIT
   From the pieces checked by the kernel to one run of the machine and what it computes. -/
import Falcon4x.ChkA
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv Img)

/-! The Boolean comparisons. -/

theorem veqV_ok : ∀ {a b : V}, veqV a b = true → a = b
  | .v a, .v b, h | .c a, .c b, h => by rw [Nat.eq_of_beq_eq_true h]
  | .p a b, .p c d, h => by
    simp only [veqV, Bool.and_eq_true] at h
    rw [Nat.eq_of_beq_eq_true h.1, Nat.eq_of_beq_eq_true h.2]
  | .v _, .c _, h | .v _, .p _ _, h | .c _, .v _, h | .c _, .p _ _, h | .p _ _, .v _, h | .p _ _, .c _, h => by cases h

theorem leqV_ok : ∀ {l m : List V}, leqV l m = true → l = m
  | [], [], _ => rfl
  | a :: l, b :: m, h => by
    simp only [leqV, Bool.and_eq_true] at h
    rw [veqV_ok h.1, leqV_ok h.2]
  | [], _ :: _, h | _ :: _, [], h => by cases h

theorem leqN_ok : ∀ {l m : List Nd}, leqN l m = true → l = m
  | [], [], _ => rfl
  | ⟨o, a⟩ :: l, ⟨o', a'⟩ :: m, h => by
    simp only [leqN, Bool.and_eq_true] at h
    rw [Nat.eq_of_beq_eq_true h.1.1, leqV_ok h.1.2, leqN_ok h.2]
  | [], _ :: _, h | _ :: _, [], h => by cases h

theorem eqTr_ok : ∀ {a b : Tr}, eqTr a b = true → a = b
  | .l, .l, _ => rfl
  | .n v a b, .n w c d, h => by
    simp only [eqTr, Bool.and_eq_true] at h
    rw [eqTr_ok h.1.2, eqTr_ok h.2]
    have := h.1.1
    cases v <;> cases w <;> first | rfl | (cases this; done) | rw [veqV_ok this]
  | .l, .n _ _ _, h | .n _ _ _, .l, h => by cases h

theorem feq_ok : ∀ {f g : F}, feq f g = true → f = g
  | .no, .no, _ | .key, .key, _ => rfl
  | .lin ⟨f, lp, ln, hp, hn, c, n, u, d⟩, .lin ⟨f', lp', ln', hp', hn', c', n', u', d'⟩, h => by
    simp only [feq, Bool.and_eq_true] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩, h9⟩ := h
    rw [Fam.eq_sound h1, Nat.eq_of_beq_eq_true h2, Nat.eq_of_beq_eq_true h3, Nat.eq_of_beq_eq_true h4, Nat.eq_of_beq_eq_true h5, leq_ok h6,
      Nat.eq_of_beq_eq_true h7, Nat.eq_of_beq_eq_true h8, Nat.eq_of_beq_eq_true h9]
  | .no, .key, h | .no, .lin _, h | .key, .no, h | .key, .lin _, h | .lin _, .no, h | .lin _, .key, h => by cases h

theorem subT_ok : ∀ {s t : Tt}, subT s t = true → ∀ i e, s.get i = some e → t.get i = some e
  | .l, _, _ => fun _ _ h => by cases h
  | .n _ _ _, .l, h => by cases h
  | .n v a b, .n w c d, h => by
    simp only [subT, Bool.and_eq_true] at h
    intro i e hi
    simp only [Tb.get, bif_beq] at hi ⊢
    split
    · rename_i i0; rw [if_pos i0] at hi
      subst hi
      have := h.1.1
      cases w with
      | none => cases this
      | some e' =>
        simp only [Bool.and_eq_true] at this
        obtain ⟨o, l, f⟩ := e; obtain ⟨o', l', f'⟩ := e'
        rw [show o = o' from Nat.eq_of_beq_eq_true this.1.1, show l = l' from leqV_ok this.1.2, show f = f' from feq_ok this.2]
    · rename_i i0; rw [if_neg i0] at hi
      split
      · rename_i i1; rw [if_pos i1] at hi; exact subT_ok h.1.2 _ _ hi
      · rename_i i1; rw [if_neg i1] at hi; exact subT_ok h.2 _ _ hi

theorem leqE_ok : ∀ {l m : List (Nat × Ev)}, leqE l m = true → l = m
  | [], [], _ => rfl
  | (i, e) :: l, (j, e') :: m, h => by
    simp only [leqE, Bool.and_eq_true] at h
    rw [Nat.eq_of_beq_eq_true h.1.1, leqE_ok h.2]
    have := h.1.2
    cases e <;> cases e' <;> first | rfl | (cases this; done) | rw [Nat.eq_of_beq_eq_true this]
  | [], _ :: _, h | _ :: _, [], h => by cases h

theorem leqP_ok : ∀ {l m : List (Nat × Nat × Lf)}, leqP l m = true → l = m
  | [], [], _ => rfl
  | (i, j, L) :: l, (i', j', L') :: m, h => by
    simp only [leqP, Bool.and_eq_true] at h
    have := feq_ok h.1.2
    cases this
    rw [Nat.eq_of_beq_eq_true h.1.1.1, Nat.eq_of_beq_eq_true h.1.1.2, leqP_ok h.2]
  | [], _ :: _, h | _ :: _, [], h => by cases h

theorem rng_ok (n0 N : Nat) : ∀ (t : Tt) (p c : Nat), rng n0 N t p c = true → ∀ i e, t.get i = some e → n0 ≤ p * i + c ∧ p * i + c < N
  | .l, _, _, _ => fun _ _ h => by cases h
  | .n v a b, p, c, h => by
    simp only [rng, fN_eq, Bool.and_eq_true] at h
    obtain ⟨h1, h2, h3⟩ := h
    intro i e hi
    simp only [Tb.get, bif_beq] at hi
    split at hi
    · rename_i i0; subst i0 hi
      simp only [Bool.and_eq_true, Nat.ble_eq, Nat.blt_eq] at h1
      omega
    · split at hi
      · have := rng_ok n0 N a _ _ h2 _ _ hi
        have e : p * i = 2 * p * (i / 2) + p := by
          conv => lhs; rw [show i = 2 * (i / 2) + 1 by omega]
          rw [Nat.mul_add, ← Nat.mul_assoc, Nat.mul_comm p 2, Nat.mul_one]
        omega
      · have := rng_ok n0 N b _ _ h3 _ _ hi
        have e : p * i = 2 * p * (i / 2 - 1) + 2 * p := by
          conv => lhs; rw [show i = 2 * (i / 2 - 1) + 2 by omega]
          rw [Nat.mul_add, ← Nat.mul_assoc, Nat.mul_comm p 2]
        omega

theorem tabOK_ok (t0 : Tt) : ∀ (l : List Nd) (n : Nat), tabOK t0 l n = true → ∀ i d, l[i]? = some d → t0.get (n + i) = some ⟨d.o, d.a, .no⟩
  | [], _, _ => fun i d h => by simp at h
  | x :: l, n, h => by
    simp only [tabOK, fN_eq, Bool.and_eq_true] at h
    intro i d hi
    cases i with
    | zero =>
      simp at hi; subst hi
      have := h.1
      split at this
      · rename_i o a he
        rw [Bool.and_eq_true] at this
        rw [Nat.add_zero, he, Nat.eq_of_beq_eq_true this.1, leqV_ok this.2]
      · cases this
    | succ i =>
      rw [show n + (i + 1) = n + 1 + i by omega]
      exact tabOK_ok t0 l (n + 1) h.2 i d (by simpa using hi)

/-! Pieces. -/

/-- A piece: the state after it, its operations, the state of the pass after it. -/
abbrev Pc := S × List Nd × Ps

def Chain (I : Img) (stop f : Nat) (t0 : Tt) : S → Ps → List Pc → Prop
  | _, _, [] => True
  | s, p, (s', l, p') :: r => stepI I stop f { s with ns := [] } s' = true ∧ (leqN s'.ns.reverse l && wf l s.n && tabOK t0 l s.n && Nat.beq s'.n (s.n + l.length)) = true ∧
      stepP t0 l p p' = true ∧ Chain I stop f t0 s' p' r

def lastS : S → List Pc → S
  | s, [] => s
  | _, (s', _, _) :: r => lastS s' r

def lastP : Ps → List Pc → Ps
  | p, [] => p
  | _, (_, _, p') :: r => lastP p' r

/-- The operations of the pieces hold. -/
def AllS (E : Env3) (ρ : Va) : S → List Pc → Prop
  | _, [] => True
  | s, (s', l, _) :: r => SatF E ρ s.n l ∧ (∀ d ∈ l, ∀ v ∈ d.a, v.val ρ < 2^256) ∧ AllS E ρ s' r

section
variable {E : Env3} {I : Img} {stop f : Nat} {t0 : Tt}

theorem SatF.congr {ρ ρ' : Va} (hb : ρ'.b = ρ.b) : ∀ (l : List Nd) (i n : Nat), wf l i = true → i + l.length ≤ n → (∀ j, j < n → ρ'.n j = ρ.n j) →
    SatF E ρ i l → SatF E ρ' i l
  | [], _, _, _, _, _, _ => trivial
  | d :: l, i, n, hw, hn, hj, h => by
    simp only [wf, wfN, fN_eq, Bool.and_eq_true] at hw
    simp only [List.length_cons] at hn
    refine ⟨?_, SatF.congr hb l (i + 1) n hw.2 (by omega) hj h.2⟩
    rw [hj i (by omega), h.1]
    unfold Nd.val
    rw [vals_congr hb (fun j hj' => hj j (by omega)) hw.1.1]

theorem args_congr {ρ ρ' : Va} (hb : ρ'.b = ρ.b) : ∀ (l : List Nd) (i n : Nat), wf l i = true → i + l.length ≤ n → (∀ j, j < n → ρ'.n j = ρ.n j) →
    (∀ d ∈ l, ∀ v ∈ d.a, v.val ρ < 2^256) → ∀ d ∈ l, ∀ v ∈ d.a, v.val ρ' < 2^256
  | [], _, _, _, _, _, _ => fun _ h => by cases h
  | x :: l, i, n, hw, hn, hj, h => by
    simp only [wf, wfN, fN_eq, Bool.and_eq_true] at hw
    simp only [List.length_cons] at hn
    intro d hd v hv
    rcases List.mem_cons.mp hd with rfl | hd
    · rw [V.val_congr hb (fun j hj' => hj j (by omega)) (List.all_eq_true.mp hw.1.1 v hv)]
      exact h _ (List.mem_cons_self ..) v hv
    · exact args_congr hb l (i + 1) n hw.2 (by omega) hj (fun d hd => h d (List.mem_cons_of_mem _ hd)) d hd v hv

theorem chain_inv {s s' : S} {p p' : Ps} {l : List Nd} {r : List Pc} (h : Chain I stop f t0 s p ((s', l, p') :: r)) :
    stepI I stop f { s with ns := [] } s' = true ∧ s'.ns.reverse = l ∧ wf l s.n = true ∧ tabOK t0 l s.n = true ∧ s'.n = s.n + l.length ∧
    stepP t0 l p p' = true ∧ Chain I stop f t0 s' p' r := by
  obtain ⟨h1, h2, h3, h4⟩ := h
  simp only [Bool.and_eq_true] at h2
  exact ⟨h1, leqN_ok h2.1.1.1, h2.1.1.2, h2.1.2, Nat.eq_of_beq_eq_true h2.2, h3, h4⟩

theorem chain_ex : ∀ (r : List Pc) (s : S) (p : Ps) (ρ : Va), Chain I stop f t0 s p r → Bas E ρ →
    ∃ ρ' : Va, ρ'.b = ρ.b ∧ (∀ j, j < s.n → ρ'.n j = ρ.n j) ∧ Bas E ρ' ∧ AllS E ρ' s r
  | [], _, _, ρ, _, hB => ⟨ρ, rfl, fun _ _ => rfl, hB, trivial⟩
  | (s', l, p') :: r, s, p, ρ, h, hB => by
    obtain ⟨_, _, h2, _, h4, _, h5⟩ := chain_inv h
    obtain ⟨ρ1, a1, a2, a3, a4, a5⟩ := wf_ex l s.n ρ hB h2
    obtain ⟨ρ2, b1, b2, b3, b4⟩ := chain_ex r s' p' ρ1 h5 a3
    exact ⟨ρ2, b1.trans a1, fun j hj => (b2 j (by omega)).trans (a2 j hj), b3, SatF.congr b1 l s.n s'.n h2 (by omega) b2 a4,
      args_congr b1 l s.n s'.n h2 (by omega) b2 a5, b4⟩

theorem stepI_ok {ρ : Va} {T : List Nat} {m0 : Nat → Nat} {rds : Nat} {buf : List Nat} (hB : Bas E ρ) (hI : I.Ok ρ.n E) (hr : rds < 2^256) {s s' : S}
    (h : stepI I stop f { s with ns := [] } s' = true) (hS : SatF E ρ s.n s'.ns.reverse) {mem : Nat → Nat} (R : Rel ρ m0 s mem) :
    ∃ mem', Run E ⟨s.pc, vals ρ s.st ++ T, mem, rds⟩ buf ⟨s'.pc, vals ρ s'.st ++ T, mem', rds⟩ buf ∧ Rel ρ m0 s' mem' := by
  have key : ∀ x : S, (iter I stop f { s with ns := [] } = .cont x ∨ iter I stop f { s with ns := [] } = .done x) →
      Good E ρ s.n T m0 rds buf { s with ns := [] } x := by
    intro x hx
    have g := iter_good (n0 := s.n) (T := T) (m0 := m0) (rds := rds) (buf := buf) hB I hI stop hr f { s with ns := [] } x
    exact hx.elim g.1 fun h => (g.2 h).1
  have fin : ∀ r : S, Good E ρ s.n T m0 rds buf { s with ns := [] } r →
      (Nat.beq r.pc s'.pc && leqV r.st s'.st && eqTr r.m s'.m && veqV r.lo s'.lo && Nat.beq r.n s'.n && leqN r.ns s'.ns &&
      s'.br.isEmpty && r.br.isEmpty && s'.cs.isEmpty && r.cs.isEmpty) = true →
      ∃ mem', Run E ⟨s.pc, vals ρ s.st ++ T, mem, rds⟩ buf ⟨s'.pc, vals ρ s'.st ++ T, mem', rds⟩ buf ∧ Rel ρ m0 s' mem' := by
    intro r G h
    simp only [Bool.and_eq_true] at h
    obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, _⟩, _⟩, _⟩, h10⟩ := h
    obtain ⟨m', r1, r2⟩ := G.2 rfl (by rw [leqN_ok h6]; exact Sat.of _ _ hS) (by rw [List.isEmpty_iff.mp h10]; intro _ h; cases h) mem
      ⟨R.cell, R.lo, R.byte, R.frame, R.st⟩
    refine ⟨m', ?_, ?_⟩
    · rw [← Nat.eq_of_beq_eq_true h1, ← leqV_ok h2]; exact r1
    · refine ⟨?_, ?_, r2.byte, r2.frame, ?_⟩
      · rw [← eqTr_ok h3]; exact r2.cell
      · rw [← veqV_ok h4]; exact r2.lo
      · rw [← leqV_ok h2]; exact r2.st
  unfold stepI at h
  split at h
  · rename_i r hr'; exact fin r (key r (Or.inl hr')) h
  · rename_i r hr'; exact fin r (key r (Or.inr hr')) h
  · cases h

theorem chain_run {ρ : Va} {T : List Nat} {m0 : Nat → Nat} {rds : Nat} {buf : List Nat} (hB : Bas E ρ) (hI : I.Ok ρ.n E) (hr : rds < 2^256) :
    ∀ (r : List Pc) (s : S) (p : Ps) (mem : Nat → Nat), Chain I stop f t0 s p r → AllS E ρ s r → Rel ρ m0 s mem →
    ∃ mem', Run E ⟨s.pc, vals ρ s.st ++ T, mem, rds⟩ buf ⟨(lastS s r).pc, vals ρ (lastS s r).st ++ T, mem', rds⟩ buf ∧ Rel ρ m0 (lastS s r) mem'
  | [], s, _, mem, _, _, R => ⟨mem, run_refl _ _ _, R⟩
  | (s', l, p') :: r, s, p, mem, h, hS, R => by
    obtain ⟨h1, h2, _, _, _, _, h5⟩ := chain_inv h
    obtain ⟨m1, r1, R1⟩ := stepI_ok (T := T) (buf := buf) hB hI hr h1 (by rw [h2]; exact hS.1) R
    obtain ⟨m2, r2, R2⟩ := chain_run hB hI hr r s' p' m1 h5 hS.2.2 R1
    exact ⟨m2, run_trans r1 r2, R2⟩

theorem chain_tab {ρ : Va} : ∀ (r : List Pc) (s : S) (p : Ps), Chain I stop f t0 s p r → AllS E ρ s r → s.n ≤ (lastS s r).n ∧
    ∀ i e, s.n ≤ i → i < (lastS s r).n → t0.get i = some e → e.f = .no ∧ ρ.n i = pv E e.o (vals ρ e.a) (fun _ => 0) 0 ∧ ∀ v ∈ e.a, v.val ρ < 2^256
  | [], s, _, _, _ => ⟨Nat.le_refl _, fun i e h1 h2 => by simp only [lastS] at h2; omega⟩
  | (s', l, p') :: r, s, p, h, hS => by
    obtain ⟨_, _, _, h3, h4, _, h5⟩ := chain_inv h
    obtain ⟨i1, i2⟩ := chain_tab r s' p' h5 hS.2.2
    refine ⟨by simp only [lastS]; omega, fun i e a1 a2 he => ?_⟩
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

theorem chain_pass {ρ : Va} {xs xp : Nat → Nat → Nat} (H0 : TOK E xs xp ρ t0) (hv : ∀ i, ρ.n i < 2^256) :
    ∀ (r : List Pc) (s : S) (p : Ps), Chain I stop f t0 s p r → AllS E ρ s r → p.i = s.n → PsOK E xs xp ρ p → PsOK E xs xp ρ (lastP p r)
  | [], _, _, _, _, _, P => P
  | (s', l, p') :: r, s, p, h, hS, hi, P => by
    obtain ⟨_, _, _, _, h4, h6, h5⟩ := chain_inv h
    have hlen : ∀ (l : List Nd) (a b : Ps), pass t0 l a = some b → PsOK E xs xp ρ a → SatF E ρ a.i l → (∀ d ∈ l, ∀ v ∈ d.a, v.val ρ < 2^256) → b.i = a.i + l.length := by
      intro l
      induction l with
      | nil => intro a b h _ _ _; cases h; rfl
      | cons d l ih =>
        intro a b h Pa hS ha
        unfold pass at h
        split at h
        · rename_i c hc
          obtain ⟨Pc, e⟩ := one_ok H0 hv Pa hS.1 (ha d (List.mem_cons_self ..)) hc
          rw [ih c b h Pc (by rw [e]; exact hS.2) (fun d hd => ha d (List.mem_cons_of_mem _ hd)), e, List.length_cons]; omega
        · cases h
    unfold stepP at h6
    split at h6
    · rename_i q hq
      simp only [Bool.and_eq_true] at h6
      obtain ⟨⟨⟨g1, g2⟩, g3⟩, g4⟩ := h6
      have sf : SatF E ρ p.i l := by rw [hi]; exact hS.1
      have Q := pass_ok H0 hv l p q P sf hS.2.1 hq
      have ln := hlen l p q hq P sf hS.2.1
      have P' : PsOK E xs xp ρ p' := ⟨fun i e he => Q.t i e (subT_ok g2 i e he), by rw [leqE_ok g3]; exact Q.ev, by rw [leqP_ok g4]; exact Q.po⟩
      exact chain_pass H0 hv r s' p' h5 hS.2.2 (by rw [← Nat.eq_of_beq_eq_true g1, ln]; omega) P'
    · cases h6

end

/-- What the kernel has checked for a contract. -/
structure Cert (C : Cf) (I : Img) (stop f : Nat) (s0 : S) (t0 : Tt) (r : List Pc) (ks ps : List Nat) (st : List V) (lo : V) : Prop where
  ch : Chain I stop f t0 s0 ⟨C.n0, .l, C.ev, []⟩ r
  n0 : s0.n = C.n0
  rng : rng C.n0 (lastS s0 r).n t0 1 0 = true
  st : (leqV (lastS s0 r).st st && veqV (lastS s0 r).lo lo && Nat.beq (lastS s0 r).pc stop) = true
  norm : chkN C t0 (form t0 .l 64) = true
  bad : chkB C t0 (form t0 .l 64) = true
  evs : C.ev.all (evK t0 (form t0 .l 64) ks ps) = true
  prd : chkP C (lastP ⟨C.n0, .l, C.ev, []⟩ r).t t0 (form t0 .l 64) (lastP ⟨C.n0, .l, C.ev, []⟩ r).po ks ps = true
  pow : chkE C = true
  res : chkD C (lastP ⟨C.n0, .l, C.ev, []⟩ r).t (form t0 (lastP ⟨C.n0, .l, C.ev, []⟩ r).t 64) (lastS s0 r).m = true
  zs : C.zs.length = C.M
  M : C.M ≤ 128 ∧ C.M % 2 = 0

/-- The run of the arithmetic: it always ends, with the squared norm of s2, a word that is 0 when the fields are in range, and,
    when the key is the transform of h, the words of -(s2 h). -/
theorem Cert.run {C : Cf} {I : Img} {stop f : Nat} {s0 : S} {t0 : Tt} {r : List Pc} {ks ps : List Nat} {st : List V} {lo : V}
    (K : Cert C I stop f s0 t0 r ks ps st lo) {E : Env3} {ρ0 : Va} (hB : Bas E ρ0) (hI : ∀ ρ : Va, (∀ i, i < C.n0 → ρ.n i = ρ0.n i) → I.Ok ρ.n E)
    {T : List Nat} {m0 mem : Nat → Nat} {rds : Nat} {buf : List Nat} (hr : rds < 2^256)
    (R : ∀ ρ : Va, ρ.b = ρ0.b → (∀ i, i < C.n0 → ρ.n i = ρ0.n i) → Rel ρ m0 s0 mem ∧ vals ρ s0.st = vals ρ0 s0.st) :
    ∃ ρ : Va, ρ.b = ρ0.b ∧ (∀ i, i < C.n0 → ρ.n i = ρ0.n i) ∧ Bas E ρ ∧ ∃ (mem' : Nat → Nat) (m : Nat → Option Nat),
      Run E ⟨s0.pc, vals ρ0 s0.st ++ T, mem, rds⟩ buf ⟨stop, vals ρ st ++ T, mem', rds⟩ buf ∧
      (∀ i v, m i = some v → wordAt mem' (ρ.b 0 + 32 * i) = v ∧ v < 2^256) ∧ (wordAt mem' 64 = lo.val ρ) ∧ (∀ x, mem' x < 256) ∧
      (∀ x, x < ρ.b 0 → (x < 64 ∨ 96 ≤ x) → mem' x = m0 x) ∧
      ρ.n C.norm + rsum (yy E.toEnv.cd (ρ.b 1)) (8 * C.M) = 8 * C.M * 2^22 ∧
      (ρ.n C.bad = 0 ↔ (∀ i, i < 8 * C.M → sF E.toEnv.cd (ρ.b 1) i ≠ 0) ∧ (C.st = false → ∀ i, i < 8 * C.M → kF E.toEnv.cd (ρ.b 2) i ≤ 12288)) ∧
      ((∀ i, i < 8 * C.M → kL C.st E ρ 0 i ≤ 12288 ∧ kL C.st E ρ 1 i ≤ 12288) →
        ∀ h : Nat → Int, (∀ w v, w < C.M → v < 8 → Mq (kL C.st E ρ 0 (kix w v)) (ss C.M fun l => (C.zs.getD w 0 : Int) ^ l * h (8 * l + v))) →
        (C.st = true → ∀ w v, w < C.M → v < 8 → Mq (kL C.st E ρ 1 (kix w v)) (C.zs.getD w 0 * kL C.st E ρ 0 (kix w v))) →
        ∀ i, i < 8 * C.M → ∃ v, m (C.c0 + (C.M / 2 - 1 - i / 16)) = some v ∧ v / 2^(16 * (i % 16)) % 2^16 ≤ 24578 ∧
          Mq (v / 2^(16 * (i % 16)) % 2^16 : Nat) (- negc (8 * C.M) (s2 E.toEnv.cd (ρ.b 1)) h i)) := by
  obtain ⟨ρ, b1, b2, b3, b4⟩ := chain_ex (E := E) r s0 _ ρ0 K.ch hB
  rw [K.n0] at b2
  obtain ⟨R0, v0⟩ := R ρ b1 b2
  obtain ⟨mem', r1, R1⟩ := chain_run (T := T) (buf := buf) b3 (hI ρ b2) hr r s0 _ mem K.ch b4 R0
  have hst := K.st
  simp only [Bool.and_eq_true] at hst
  obtain ⟨⟨s1, s2'⟩, s3⟩ := hst
  have H : OpT E ρ t0 := by
    intro i e he
    have q := rng_ok _ _ _ _ _ K.rng i e he
    exact (chain_tab r s0 _ K.ch b4).2 i e (by rw [K.n0]; omega) (by omega) he
  have hv := b3.v
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  have B : FoOK ρ (form t0 .l 64) := fun x L h => form_ok (xs := fun _ _ => 0) (xp := fun _ _ => 0) tk (fun _ _ h => by cases h) hv 64 x L h
  refine ⟨ρ, b1, b2, b3, mem', fun i => ((lastS s0 r).m.get i).map (V.val ρ), ?_, ?_, ?_, R1.byte, R1.frame, ?_, ?_, ?_⟩
  · rw [← v0, ← Nat.eq_of_beq_eq_true s3, ← leqV_ok s1]; exact r1
  · intro i v h
    obtain ⟨x, h1, rfl⟩ := Option.map_eq_some_iff.mp h
    exact R1.cell i x h1
  · rw [← veqV_ok s2']; exact R1.lo.1
  · exact chkN_ok H B C K.M.1 hv K.norm
  · exact chkB_ok H B hv C K.M.2 K.bad
  · intro hk h hK hZ i hi
    have e := evK_ok H B C ks ps (key_lanes H B C K.M.2 K.prd hk) K.evs
    have P := chain_pass (H.tok _ _) hv r s0 _ K.ch b4 K.n0.symm ⟨(fun _ _ h => by cases h), e, (fun _ h => by cases h)⟩
    have B' : FoOK ρ (form t0 (lastP ⟨C.n0, .l, C.ev, []⟩ r).t 64) := fun x L h => form_ok (H.tok _ _) P.t hv 64 x L h
    obtain ⟨v, a1, a2⟩ := res_ok H C hv B B' P K.prd _ K.res K.pow K.zs h hK hZ i hi
    exact ⟨v.val ρ, by simp only [a1, Option.map_some], a2⟩

end Falcon4x
