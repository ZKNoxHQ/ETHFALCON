/- SPDX-License-Identifier: MIT
   Symbolic execution of the arithmetic kernel: the executor of Falcon4x/Exec.lean for a program whose memory starts at 0
   and is only read and written at constant multiples of 32. Cell i of the abstract memory is the word at 32 i. -/
import Falcon4x.Arith
import Falcon4x.SampS
set_option autoImplicit false

namespace Falcon512
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv Img pures step_write mstore_write)

/-- MSTORE. -/
def effK (o : Nat) (s : S) : R :=
  bif Nat.beq o 0x52 then
    match s.st with
    | .c k :: v :: st => bif Nat.beq (k % 32) 0 then
        fN (k / 32) fun i => Tr.set 24 s.m i v fun m => fN (s.pc + 1) fun pc => .cont ⟨pc, st, m, s.lo, s.n, s.ns, s.br, s.cs⟩
      else .fail
    | _ => .fail
  else .fail

/-- A pure instruction. -/
def purK (s : S) (o : Nat) (a st : List V) : R :=
  bif Nat.beq o 0x51 then
    match a with
    | [.c k] => bif Nat.beq (k % 32) 0 then
        match s.m.get (k / 32) with
        | some (.v x) => push1 s (.v x) st
        | some (.c x) => fN x fun x => push1 s (.c x) st
        | _ => .fail
      else .fail
    | _ => .fail
  else bif okO o a.length then
    match sm o a with
    | .val v => push1 s v st
    | .nd a => fN (s.n + 1) fun n => fN (s.pc + 1) fun pc => .cont ⟨pc, .v s.n :: st, s.m, s.lo, n, ⟨o, a⟩ :: s.ns, s.br, s.cs⟩
  else .fail

def step1K (I : Img) (stop : Nat) (s : S) : R :=
  bif Nat.beq s.pc stop then .done s else
  match mv1 I s.pc s.st with
  | .go p st => .cont ⟨p, st, s.m, s.lo, s.n, s.ns, s.br, s.cs⟩
  | .pu o a st => (purK s o a st).go
  | .ef o => (effK o s).go
  | .no => .fail

/-- 2^k instructions. -/
def iterK (I : Img) (stop : Nat) : Nat → S → R
  | 0, s => step1K I stop s
  | k + 1, s => match iterK I stop k s with
    | .cont s => iterK I stop k s
    | r => r

/-- The machine memory and the stack against the abstract state. -/
structure RelK (ρ : Va) (s : S) (mem : Nat → Nat) : Prop where
  cell : ∀ i v, s.m.get i = some v → wordAt mem (32 * i) = v.val ρ ∧ v.val ρ < 2^256
  byte : ∀ x, mem x < 256
  st : ∀ v ∈ s.st, v.val ρ < 2^256

theorem get_put_cellK {ρ : Va} {t : Tr} {mem : Nat → Nat} (f i : Nat) (v : V)
    (h : ∀ i v, t.get i = some v → wordAt mem (32 * i) = v.val ρ ∧ v.val ρ < 2^256) (hv : v.val ρ < 2^256) :
    ∀ j w, (t.put f i v).get j = some w →
      wordAt (mstore mem (32 * i) (v.val ρ)) (32 * j) = w.val ρ ∧ w.val ρ < 2^256 := by
  intro j w hj
  rcases Tr.get_put f t i v j w hj with ⟨rfl, rfl⟩ | ⟨hn, hg⟩
  · exact ⟨Rec.wordAt_mstore mem _ _ hv, hv⟩
  · obtain ⟨e, l⟩ := h j w hg
    refine ⟨?_, l⟩
    rw [← e]
    apply Falcon4x.wordAt_congr
    intro x hx
    unfold mstore
    rw [if_neg (by omega)]

def GoodK (E : Env3) (ρ : Va) (n0 : Nat) (T : List Nat) (rds : Nat) (buf : List Nat) (s s' : S) : Prop :=
  Ext s s' ∧ (s.n = n0 + s.ns.length → Sat E ρ n0 s'.ns → ∀ mem, RelK ρ s mem →
    ∃ mem', Run E ⟨s.pc, vals ρ s.st ++ T, mem, rds⟩ buf ⟨s'.pc, vals ρ s'.st ++ T, mem', rds⟩ buf ∧ RelK ρ s' mem')

section
variable {E : Env3} {ρ : Va} (hB : Bas E ρ) {n0 : Nat} {T : List Nat} {rds : Nat} {buf : List Nat}

theorem GoodK.refl (s : S) : GoodK E ρ n0 T rds buf s s :=
  ⟨Ext.refl s, fun _ _ mem H => ⟨mem, run_refl _ _ _, H⟩⟩

theorem GoodK.trans {a b c : S} (h : GoodK E ρ n0 T rds buf a b) (g : GoodK E ρ n0 T rds buf b c) :
    GoodK E ρ n0 T rds buf a c := by
  refine ⟨h.1.trans g.1, fun hn hS mem H => ?_⟩
  obtain ⟨m1, r1, H1⟩ := h.2 hn (g.1.sat hS) mem H
  obtain ⟨m2, r2, H2⟩ := g.2 (by
    obtain ⟨⟨l, e1, e2⟩, _⟩ := h.1
    rw [e1, e2, List.length_append]; omega) hS m1 H1
  exact ⟨m2, run_trans r1 r2, H2⟩

include hB

theorem push1_goodK {s s' : S} {o : Nat} {a st : List V} {v : V} (hc : E.toEnv.code s.pc = o) (hp : (o, a.length) ∈ pures)
    (hs : s.st = a ++ st) (h : push1 s v st = .cont s')
    (hv : ∀ mem, RelK ρ s mem → pv E o (vals ρ a) mem rds = v.val ρ ∧ v.val ρ < 2^256) :
    GoodK E ρ n0 T rds buf s s' := by
  simp only [push1, fN_eq, R.cont.injEq] at h
  subst h
  refine ⟨⟨⟨[], rfl, rfl⟩, [], rfl⟩, fun _ _ mem H => ⟨mem, ?_, ?_⟩⟩
  · obtain ⟨e, _⟩ := hv mem H
    have := run_pure hB (T := T) (st := st) (rds := rds) (buf := buf) hc hp mem
    rw [e, ← hs] at this
    exact this
  · obtain ⟨e, l⟩ := hv mem H
    refine ⟨H.cell, H.byte, ?_⟩
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · exact l
    · exact H.st x (by rw [hs]; exact List.mem_append_right _ hx)

theorem nd_goodK {s s' : S} {o : Nat} {a a' st : List V} (hc : E.toEnv.code s.pc = o) (hp : (o, a.length) ∈ pures)
    (hs : s.st = a ++ st) (hok : okO o a.length = true) (hl : a'.length = a.length)
    (he : ∀ m r, pv E o (vals ρ a) m r = pv E o (vals ρ a') m r)
    (h : (.cont ⟨s.pc + 1, .v s.n :: st, s.m, s.lo, s.n + 1, ⟨o, a'⟩ :: s.ns, s.br, s.cs⟩ : R) = .cont s') :
    GoodK E ρ n0 T rds buf s s' := by
  cases h
  refine ⟨⟨⟨[_], rfl, rfl⟩, [], rfl⟩, fun hn hS mem H => ⟨mem, ?_, ?_⟩⟩
  · have := run_pure hB (T := T) (st := st) (rds := rds) (buf := buf) hc hp mem
    rw [← hs, he, pv_env o _ mem (fun _ => 0) rds 0 (by simpa [hl] using hok)] at this
    have e : ρ.n s.n = pv E o (vals ρ a') (fun _ => 0) 0 := by rw [hn]; exact hS.1
    rw [← e] at this
    exact this
  · refine ⟨H.cell, H.byte, ?_⟩
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · exact hB.v _
    · exact H.st x (by rw [hs]; exact List.mem_append_right _ hx)

theorem pur_goodK {s s' : S} {o : Nat} {a st : List V} (hc : E.toEnv.code s.pc = o) (hp : (o, a.length) ∈ pures)
    (hs : s.st = a ++ st) (hr : rds < 2^256) (h : purK s o a st = .cont s') : GoodK E ρ n0 T rds buf s s' := by
  unfold purK at h
  rw [bif_beq] at h
  split at h
  · rename_i ho
    subst ho
    split at h
    · rename_i k
      rw [bif_beq] at h
      split at h
      · rename_i hk
        have L : ∀ v, s.m.get (k / 32) = some v → push1 s v st = .cont s' → GoodK E ρ n0 T rds buf s s' := by
          intro v hl hv
          refine push1_goodK hB hc hp hs hv fun mem H => ?_
          have := H.cell _ _ hl
          rw [show 32 * (k / 32) = k by omega] at this
          exact this
        split at h
        · exact L _ (by assumption) h
        · rw [fN_eq] at h; exact L _ (by assumption) h
        · cases h
      · cases h
    · cases h
  · cases ho : okO o a.length
    · rw [ho] at h; cases h
    rw [ho, Bool.cond_true] at h
    have hsm := fun m r => sm_ok E ρ hB m r o a
    split at h
    · rename_i v hv
      rw [hv] at hsm
      refine push1_goodK hB hc hp hs h fun mem H => ⟨hsm mem rds, ?_⟩
      have := pv_lt E hB.sz o (vals ρ a) mem rds hr (by
        intro x hx
        obtain ⟨v, hv, rfl⟩ := List.mem_map.mp hx
        exact H.st v (by rw [hs]; exact List.mem_append_left _ hv)) (by simpa using ho)
      rw [hsm mem rds] at this; exact this
    · rename_i a' hv
      rw [hv] at hsm
      simp only [fN_eq] at h
      exact nd_goodK hB hc hp hs ho (hsm (fun _ => 0) 0).2 (fun m r => (hsm m r).1) h

theorem eff_goodK {s s' : S} {o : Nat} (hc : E.toEnv.code s.pc = o)
    (h : effK o s = .cont s') : GoodK E ρ n0 T rds buf s s' := by
  unfold effK at h
  simp only [bif_beq] at h
  split at h
  · rename_i ho
    subst ho
    split at h
    · rename_i k v st hs
      split at h
      · rename_i hk
        simp only [Tr.set_eq, fN_eq] at h
        cases h
        refine ⟨⟨⟨[], rfl, rfl⟩, [], rfl⟩, fun hn hS mem H => ⟨mstore mem k (v.val ρ), ?_, ?_⟩⟩
        · apply run_one
          intro g
          obtain ⟨g', e⟩ := step_write E s.pc 0x52 2 hc (by simp [MLDSA.KS.H4.Sim.writes]) [k, v.val ρ] (vals ρ st ++ T) rfl mem rds g buf
          refine ⟨g', ?_⟩
          rw [hs, mstore_write]
          exact e
        · have hv : v.val ρ < 2^256 := H.st v (by rw [hs]; simp)
          refine ⟨?_, mstore_byte H.byte _ _, fun x hx => H.st x (by rw [hs]; simp [hx])⟩
          have := get_put_cellK (mem := mem) 24 (k / 32) v H.cell hv
          rw [show 32 * (k / 32) = k by omega] at this
          exact this
      · cases h
    · cases h
  · cases h

theorem step1_goodK (I : Img) (hI : I.Ok ρ.n E) (stop : Nat) (hr : rds < 2^256) {s s' : S} (h : step1K I stop s = .cont s') :
    GoodK E ρ n0 T rds buf s s' := by
  unfold step1K at h
  rw [bif_beq] at h
  split at h
  · cases h
  have M := fun mem g => mv1_sound I ρ.n E hI s.pc s.st ρ (fun _ _ => rfl) T mem rds g buf
  split at h
  · rename_i p st hm
    rw [hm] at M
    cases h
    refine ⟨⟨⟨[], rfl, rfl⟩, [], rfl⟩, fun hn hS mem H => ⟨mem, run_one (M mem), H.cell, H.byte, ?_⟩⟩
    intro x hx
    rcases mv1_from I _ _ _ _ hm x hx with h | ⟨k, rfl, h⟩ | ⟨i, rfl⟩
    · exact H.st x h
    · exact h
    · exact hB.v i
  · rename_i o a st hm
    rw [hm] at M
    obtain ⟨m1, m2, m3⟩ := M (fun _ => 0) 0
    exact pur_goodK hB m1 m2 m3 hr (go_cont h)
  · rename_i o hm
    rw [hm] at M
    exact eff_goodK hB (M (fun _ => 0) 0) (go_cont h)
  · cases h

theorem iter_goodK (I : Img) (hI : I.Ok ρ.n E) (stop : Nat) (hr : rds < 2^256) : ∀ (k : Nat) (s s' : S),
    (iterK I stop k s = .cont s' ∨ iterK I stop k s = .done s') → GoodK E ρ n0 T rds buf s s'
  | 0, s, s' => by
    intro h
    rcases h with h | h
    · exact step1_goodK hB I hI stop hr h
    · simp only [iterK, step1K] at h
      cases c : Nat.beq s.pc stop
      · rw [c, Bool.cond_false] at h
        exfalso
        split at h
        · cases h
        · unfold R.go at h; split at h <;> cases h
        · unfold R.go at h; split at h <;> cases h
        · cases h
      · rw [c] at h; cases h; exact GoodK.refl s
  | k + 1, s, s' => by
    simp only [iterK]
    intro h
    cases hk : iterK I stop k s with
    | cont t =>
      rw [hk] at h
      exact (iter_goodK I hI stop hr k s t (Or.inl hk)).trans (iter_goodK I hI stop hr k t s' h)
    | done t => rw [hk] at h; rcases h with h | h <;> cases h; exact iter_goodK I hI stop hr k s _ (Or.inr hk)
    | fail => rw [hk] at h; rcases h with h | h <;> cases h

end

/-! The run cut in pieces. -/

/-- The run of 2^f instructions at most from s goes to s'. -/
def stepIK (I : Img) (stop f : Nat) (s s' : S) : Bool :=
  match iterK I stop f s with
  | .cont r | .done r => Nat.beq r.pc s'.pc && leqV r.st s'.st && eqTr r.m s'.m && Nat.beq r.n s'.n && leqN r.ns s'.ns
  | .fail => false

theorem stepIK_ok {E : Env3} {I : Img} {stop f : Nat} {ρ : Va} {T : List Nat} {rds : Nat} {buf : List Nat} (hB : Bas E ρ) (hI : I.Ok ρ.n E) (hr : rds < 2^256) {s s' : S}
    (h : stepIK I stop f { s with ns := [] } s' = true) (hS : SatF E ρ s.n s'.ns.reverse) {mem : Nat → Nat} (R : RelK ρ s mem) :
    ∃ mem', Run E ⟨s.pc, vals ρ s.st ++ T, mem, rds⟩ buf ⟨s'.pc, vals ρ s'.st ++ T, mem', rds⟩ buf ∧ RelK ρ s' mem' := by
  have fin : ∀ r : S, GoodK E ρ s.n T rds buf { s with ns := [] } r →
      (Nat.beq r.pc s'.pc && leqV r.st s'.st && eqTr r.m s'.m && Nat.beq r.n s'.n && leqN r.ns s'.ns) = true →
      ∃ mem', Run E ⟨s.pc, vals ρ s.st ++ T, mem, rds⟩ buf ⟨s'.pc, vals ρ s'.st ++ T, mem', rds⟩ buf ∧ RelK ρ s' mem' := by
    intro r G h
    simp only [Bool.and_eq_true] at h
    obtain ⟨⟨⟨⟨h1, h2⟩, h3⟩, h5⟩, h6⟩ := h
    obtain ⟨m', r1, r2⟩ := G.2 rfl (by rw [leqN_ok h6]; exact Sat.of _ _ hS) mem ⟨R.cell, R.byte, R.st⟩
    refine ⟨m', ?_, ?_⟩
    · rw [← Nat.eq_of_beq_eq_true h1, ← leqV_ok h2]; exact r1
    · refine ⟨?_, r2.byte, ?_⟩
      · rw [← eqTr_ok h3]; exact r2.cell
      · rw [← leqV_ok h2]; exact r2.st
  unfold stepIK at h
  split at h
  · rename_i r hr'; exact fin r (iter_goodK hB I hI stop hr f _ r (Or.inl hr')) h
  · rename_i r hr'; exact fin r (iter_goodK hB I hI stop hr f _ r (Or.inr hr')) h
  · cases h

end Falcon512
