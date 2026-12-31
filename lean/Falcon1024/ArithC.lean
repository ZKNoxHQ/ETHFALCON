/- SPDX-License-Identifier: MIT
   From the pieces checked by the kernel to one run of the machine and what it computes: Falcon4x/Arith.lean for the executor of
   RunC.lean and the checks of ChkC.lean. -/
import Falcon1024.RunC
import Falcon1024.ChkC
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv Img)

/-- The run of 2^f instructions at most from s goes to s' without a branch. -/
def stepIC (I : Img) (stop f : Nat) (s s' : S) : Bool :=
  match iterM I stop f s with
  | .cont r | .done r => Nat.beq r.pc s'.pc && leqV r.st s'.st && eqTr r.m s'.m && veqV r.lo s'.lo && Nat.beq r.n s'.n && leqN r.ns s'.ns &&
      s'.br.isEmpty && r.br.isEmpty && s'.cs.isEmpty && r.cs.isEmpty
  | .fail => false

def ChainC (I : Img) (stop f : Nat) (t0 : Tt) : S → Ps → List Pc → Prop
  | _, _, [] => True
  | s, p, (s', l, p') :: r => stepIC I stop f { s with ns := [] } s' = true ∧ (leqN s'.ns.reverse l && wf l s.n && tabOK t0 l s.n && Nat.beq s'.n (s.n + l.length)) = true ∧
      stepP t0 l p p' = true ∧ ChainC I stop f t0 s' p' r

section
variable {E : Env3} {I : Img} {stop f : Nat} {t0 : Tt}

theorem chain_invC {s s' : S} {p p' : Ps} {l : List Nd} {r : List Pc} (h : ChainC I stop f t0 s p ((s', l, p') :: r)) :
    stepIC I stop f { s with ns := [] } s' = true ∧ s'.ns.reverse = l ∧ wf l s.n = true ∧ tabOK t0 l s.n = true ∧ s'.n = s.n + l.length ∧
    stepP t0 l p p' = true ∧ ChainC I stop f t0 s' p' r := by
  obtain ⟨h1, h2, h3, h4⟩ := h
  simp only [Bool.and_eq_true] at h2
  exact ⟨h1, leqN_ok h2.1.1.1, h2.1.1.2, h2.1.2, Nat.eq_of_beq_eq_true h2.2, h3, h4⟩

theorem chain_exC : ∀ (r : List Pc) (s : S) (p : Ps) (ρ : Va), ChainC I stop f t0 s p r → Bas E ρ →
    ∃ ρ' : Va, ρ'.b = ρ.b ∧ (∀ j, j < s.n → ρ'.n j = ρ.n j) ∧ Bas E ρ' ∧ AllS E ρ' s r
  | [], _, _, ρ, _, hB => ⟨ρ, rfl, fun _ _ => rfl, hB, trivial⟩
  | (s', l, p') :: r, s, p, ρ, h, hB => by
    obtain ⟨_, _, h2, _, h4, _, h5⟩ := chain_invC h
    obtain ⟨ρ1, a1, a2, a3, a4, a5⟩ := wf_ex l s.n ρ hB h2
    obtain ⟨ρ2, b1, b2, b3, b4⟩ := chain_exC r s' p' ρ1 h5 a3
    exact ⟨ρ2, b1.trans a1, fun j hj => (b2 j (by omega)).trans (a2 j hj), b3, SatF.congr b1 l s.n s'.n h2 (by omega) b2 a4,
      args_congr b1 l s.n s'.n h2 (by omega) b2 a5, b4⟩

theorem stepIC_ok {ρ : Va} {T : List Nat} {m0 : Nat → Nat} {rds : Nat} {buf : List Nat} (hB : Bas E ρ) (hA : Arr ρ m0) (hI : I.Ok ρ.n E) (hr : rds < 2^256) {s s' : S}
    (h : stepIC I stop f { s with ns := [] } s' = true) (hS : SatF E ρ s.n s'.ns.reverse) {mem : Nat → Nat} (R : Rel ρ m0 s mem) :
    ∃ mem', Run E ⟨s.pc, vals ρ s.st ++ T, mem, rds⟩ buf ⟨s'.pc, vals ρ s'.st ++ T, mem', rds⟩ buf ∧ Rel ρ m0 s' mem' := by
  have key : ∀ x : S, (iterM I stop f { s with ns := [] } = .cont x ∨ iterM I stop f { s with ns := [] } = .done x) →
      Good E ρ s.n T m0 rds buf { s with ns := [] } x := by
    intro x hx
    exact iterM_good hB hA I hI stop hr f _ x hx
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
  unfold stepIC at h
  split at h
  · rename_i r hr'; exact fin r (key r (Or.inl hr')) h
  · rename_i r hr'; exact fin r (key r (Or.inr hr')) h
  · cases h

theorem chain_runC {ρ : Va} {T : List Nat} {m0 : Nat → Nat} {rds : Nat} {buf : List Nat} (hB : Bas E ρ) (hA : Arr ρ m0) (hI : I.Ok ρ.n E) (hr : rds < 2^256) :
    ∀ (r : List Pc) (s : S) (p : Ps) (mem : Nat → Nat), ChainC I stop f t0 s p r → AllS E ρ s r → Rel ρ m0 s mem →
    ∃ mem', Run E ⟨s.pc, vals ρ s.st ++ T, mem, rds⟩ buf ⟨(lastS s r).pc, vals ρ (lastS s r).st ++ T, mem', rds⟩ buf ∧ Rel ρ m0 (lastS s r) mem'
  | [], s, _, mem, _, _, R => ⟨mem, run_refl _ _ _, R⟩
  | (s', l, p') :: r, s, p, mem, h, hS, R => by
    obtain ⟨h1, h2, _, _, _, _, h5⟩ := chain_invC h
    obtain ⟨m1, r1, R1⟩ := stepIC_ok (T := T) (buf := buf) hB hA hI hr h1 (by rw [h2]; exact hS.1) R
    obtain ⟨m2, r2, R2⟩ := chain_runC hB hA hI hr r s' p' m1 h5 hS.2.2 R1
    exact ⟨m2, run_trans r1 r2, R2⟩

theorem chain_tabC {ρ : Va} : ∀ (r : List Pc) (s : S) (p : Ps), ChainC I stop f t0 s p r → AllS E ρ s r → s.n ≤ (lastS s r).n ∧
    ∀ i e, s.n ≤ i → i < (lastS s r).n → t0.get i = some e → e.f = .no ∧ ρ.n i = pv E e.o (vals ρ e.a) (fun _ => 0) 0 ∧ ∀ v ∈ e.a, v.val ρ < 2^256
  | [], s, _, _, _ => ⟨Nat.le_refl _, fun i e h1 h2 => by simp only [lastS] at h2; omega⟩
  | (s', l, p') :: r, s, p, h, hS => by
    obtain ⟨_, _, _, h3, h4, _, h5⟩ := chain_invC h
    obtain ⟨i1, i2⟩ := chain_tabC r s' p' h5 hS.2.2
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

theorem chain_passC {ρ : Va} {xs xp : Nat → Nat → Nat} (H0 : TOK E xs xp ρ t0) (hv : ∀ i, ρ.n i < 2^256) :
    ∀ (r : List Pc) (s : S) (p : Ps), ChainC I stop f t0 s p r → AllS E ρ s r → p.i = s.n → PsOK E xs xp ρ p → PsOK E xs xp ρ (lastP p r)
  | [], _, _, _, _, _, P => P
  | (s', l, p') :: r, s, p, h, hS, hi, P => by
    obtain ⟨_, _, _, _, h4, h6, h5⟩ := chain_invC h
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
      exact chain_passC H0 hv r s' p' h5 hS.2.2 (by rw [← Nat.eq_of_beq_eq_true g1, ln]; omega) P'
    · cases h6

end

/-- What the kernel has checked. -/
structure CertC (C : Cf) (I : Img) (stop f : Nat) (s0 : S) (t0 tz : Tt) (r : List Pc) (ks ps : List Nat) (st : List V) (lo : V) : Prop where
  ch : ChainC I stop f t0 s0 ⟨C.n0, tz, C.ev, []⟩ r
  n0 : s0.n = C.n0
  rng : rng C.n0 (lastS s0 r).n t0 1 0 = true
  st : (leqV (lastS s0 r).st st && veqV (lastS s0 r).lo lo && Nat.beq (lastS s0 r).pc stop) = true
  bad : chkBC C t0 = true
  ini : ini t0 (form t0 .l 64) tz 1 0 = true
  evs : C.ev.all (evC ks ps) = true
  prd : chkPC C (lastP ⟨C.n0, tz, C.ev, []⟩ r).t (form t0 .l 64) (lastP ⟨C.n0, tz, C.ev, []⟩ r).po ks ps = true
  pow : chkE C = true
  res : chkDC C (lastP ⟨C.n0, tz, C.ev, []⟩ r).t (form t0 (lastP ⟨C.n0, tz, C.ev, []⟩ r).t 64) (lastS s0 r).m = true
  zs : C.zs.length = C.M
  M : C.M = 128

/-- The run of the arithmetic: it always ends, with a word that is 0 when the fields of the key are in range, and, when they are, when
    those of s2 are and when the key is the transform of h, with the words of -(s2 h). -/
theorem CertC.run {C : Cf} {I : Img} {stop f : Nat} {s0 : S} {t0 tz : Tt} {r : List Pc} {ks ps : List Nat} {st : List V} {lo : V}
    (K : CertC C I stop f s0 t0 tz r ks ps st lo) {E : Env3} {ρ0 : Va} (hB : Bas E ρ0) (hI : ∀ ρ : Va, (∀ i, i < C.n0 → ρ.n i = ρ0.n i) → I.Ok ρ.n E)
    {T : List Nat} {m0 mem : Nat → Nat} {rds : Nat} {buf : List Nat} (hr : rds < 2^256)
    (R : ∀ ρ : Va, ρ.b = ρ0.b → (∀ i, i < C.n0 → ρ.n i = ρ0.n i) → Rel ρ m0 s0 mem ∧ Arr ρ m0 ∧ vals ρ s0.st = vals ρ0 s0.st) :
    ∃ ρ : Va, ρ.b = ρ0.b ∧ (∀ i, i < C.n0 → ρ.n i = ρ0.n i) ∧ Bas E ρ ∧ ∃ (mem' : Nat → Nat) (m : Nat → Option Nat),
      Run E ⟨s0.pc, vals ρ0 s0.st ++ T, mem, rds⟩ buf ⟨stop, vals ρ st ++ T, mem', rds⟩ buf ∧
      (∀ i v, m i = some v → wordAt mem' (ρ.b 0 + 32 * i) = v ∧ v < 2^256) ∧ (∀ i v, (lastS s0 r).m.get i = some v → m i = some (v.val ρ)) ∧ (wordAt mem' 64 = lo.val ρ) ∧ (∀ x, mem' x < 256) ∧
      (∀ x, x < ρ.b 0 → (x < 64 ∨ 96 ≤ x) → mem' x = m0 x) ∧
      (ρ.n C.bad = 0 ↔ ∀ i, i < 1024 → fW ρ 67 i ≤ 12288) ∧
      ((∀ i, i < 1024 → fW ρ 2 i ≤ 12288) → (∀ i, i < 1024 → fW ρ 67 i ≤ 12288) →
        ∀ h : Nat → Int, (∀ w v, w < 128 → v < 8 → Mq (fW ρ 67 (kix w v)) (ss 128 fun l => (C.zs.getD w 0 : Int) ^ l * h (8 * l + v))) →
        ∀ i, i < 1024 → ∃ v, m (C.c0 + i / 16) = some v ∧ v / 2^(16 * (i % 16)) % 2^16 ≤ 24578 ∧
          Mq (v / 2^(16 * (i % 16)) % 2^16 : Nat) (- negc 1024 (fun i => (fW ρ 2 i : Nat)) h i)) := by
  obtain ⟨ρ, b1, b2, b3, b4⟩ := chain_exC (E := E) r s0 _ ρ0 K.ch hB
  rw [K.n0] at b2
  obtain ⟨R0, A0, v0⟩ := R ρ b1 b2
  obtain ⟨mem', r1, R1⟩ := chain_runC (T := T) (buf := buf) b3 A0 (hI ρ b2) hr r s0 _ mem K.ch b4 R0
  have hst := K.st
  simp only [Bool.and_eq_true] at hst
  obtain ⟨⟨s1, s2'⟩, s3⟩ := hst
  have H : OpT E ρ t0 := by
    intro i e he
    have q := rng_ok _ _ _ _ _ K.rng i e he
    exact (chain_tabC r s0 _ K.ch b4).2 i e (by rw [K.n0]; omega) (by omega) he
  have hv := b3.v
  have tk := H.tok (fun _ _ => 0) (fun _ _ => 0)
  have B : FoOK ρ (form t0 .l 64) := fun x L h => form_ok (xs := fun _ _ => 0) (xp := fun _ _ => 0) tk (fun _ _ h => by cases h) hv 64 x L h
  refine ⟨ρ, b1, b2, b3, mem', fun i => ((lastS s0 r).m.get i).map (V.val ρ), ?_, ?_, fun i v h => (by show Option.map _ _ = _; rw [h]; rfl), ?_, R1.byte, R1.frame, ?_, ?_⟩
  · rw [← v0, ← Nat.eq_of_beq_eq_true s3, ← leqV_ok s1]; exact r1
  · intro i v h
    obtain ⟨x, h1, rfl⟩ := Option.map_eq_some_iff.mp h
    exact R1.cell i x h1
  · rw [← veqV_ok s2']; exact R1.lo.1
  · exact chkBC_ok H hv C K.bad
  · intro hs hk h hK i hi
    have e := evC_ok (ρ := ρ) C.ev (fun k j => fW ρ 2 (8 * k + j)) ks ps (key_lanesC B C K.prd hk) K.evs
    have z := ini_ok H B hv (fun k j => dg (ρ.n (ps.getD k 0)) j) hs tz 1 0 K.ini
    simp only [Nat.one_mul, Nat.add_zero] at z
    have P := chain_passC (H.tok _ _) hv r s0 _ K.ch b4 K.n0.symm ⟨z, e, (fun _ h => by cases h)⟩
    have B' : FoOK ρ (form t0 (lastP ⟨C.n0, tz, C.ev, []⟩ r).t 64) := fun x L h => form_ok (H.tok _ _) P.t hv 64 x L h
    have q := resC_ok C hv B B' P K.prd _ K.res K.pow K.zs h (by rw [K.M]; exact hK) i (by rw [K.M]; omega)
    rw [K.M] at q
    obtain ⟨v, a1, a2⟩ := q
    exact ⟨v.val ρ, by simp only [a1, Option.map_some], a2⟩

end Falcon1024
