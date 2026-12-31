/- SPDX-License-Identifier: MIT
   The symbolic executor of Falcon4x/Exec.lean, with one more rule: a word read at a constant address of the arrays s2 and
   ntth, which verify has copied to the memory before anything of variable length, is one of the variables 2, 3, ... -/
import Falcon4x.Arith
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4
open MLDSA.KS.H4 (fN fN_eq)
open MLDSA.KS.H4.Sim (pv Img pures)

/-- The word at address k: the lengths of the arrays, or one of their words. -/
def ldC (k : Nat) : Option V :=
  bif Nat.beq k 128 || Nat.beq k 2208 then some (.c 64) else
  bif Nat.beq (k % 32) 0 && (Nat.ble 160 k && Nat.blt k 4288) then fN ((k - 160) / 32 + 2) fun i => some (.v i) else none

def ld (o : Nat) (a : List V) : Option V :=
  bif Nat.beq o 0x51 then match a with
    | [.c k] => ldC k
    | _ => none
  else none

def step1M (I : Img) (stop : Nat) (s : S) : R :=
  bif Nat.beq s.pc stop then .done s else
  match mv1 I s.pc s.st with
  | .go p st => .cont ⟨p, st, s.m, s.lo, s.n, s.ns, s.br, s.cs⟩
  | .pu o a st => match ld o a with
    | some v => (push1 s v st).go
    | none => (pur s o a st).go
  | .ef o => (eff I o s).go
  | .no => .fail

/-- 2^k instructions. -/
def iterM (I : Img) (stop : Nat) : Nat → S → R
  | 0, s => step1M I stop s
  | k + 1, s => match iterM I stop k s with
    | .cont s => iterM I stop k s
    | r => r

/-- The arrays in the memory m. -/
structure Arr (ρ : Va) (m : Nat → Nat) : Prop where
  b : 4288 ≤ ρ.b 0
  w : ∀ k v, ldC k = some v → wordAt m k = v.val ρ ∧ v.val ρ < 2^256

theorem ldC_rng {k : Nat} {v : V} (h : ldC k = some v) : 96 ≤ k ∧ k + 32 ≤ 4288 := by
  unfold ldC at h
  cases c : (Nat.beq k 128 || Nat.beq k 2208)
  · rw [c, Bool.cond_false] at h
    cases d : (Nat.beq (k % 32) 0 && (Nat.ble 160 k && Nat.blt k 4288))
    · rw [d] at h; cases h
    · simp only [Bool.and_eq_true, Nat.ble_eq, Nat.blt_eq] at d
      have := Nat.eq_of_beq_eq_true d.1; omega
  · rw [Bool.or_eq_true] at c
    rcases c with c | c <;> have := Nat.eq_of_beq_eq_true c <;> omega

theorem step1M_good {E : Env3} {ρ : Va} (hB : Bas E ρ) {n0 : Nat} {T : List Nat} {m0 : Nat → Nat} {rds : Nat} {buf : List Nat}
    (hA : Arr ρ m0) (I : Img) (hI : I.Ok ρ.n E) (stop : Nat) (hr : rds < 2^256) {s s' : S} (h : step1M I stop s = .cont s') :
    Good E ρ n0 T m0 rds buf s s' := by
  have g := step1_good (n0 := n0) (T := T) (m0 := m0) (rds := rds) (buf := buf) hB I hI stop hr (s := s) (s' := s')
  unfold Falcon4x.step1 at g
  unfold step1M at h
  cases c : Nat.beq s.pc stop
  · rw [c, Bool.cond_false] at g h
    split at h
    · rename_i p st hm; rw [hm] at g; exact g h
    · rename_i o a st hm
      split at h
      · rename_i v hl
        clear g
        have M := fun mem g => Falcon4x.mv1_sound I ρ.n E hI s.pc s.st ρ (fun _ _ => rfl) T mem rds g buf
        rw [hm] at M
        obtain ⟨m1, m2, m3⟩ := M (fun _ => 0) 0
        unfold ld at hl
        rw [bif_beq] at hl
        split at hl
        · rename_i ho
          split at hl
          · rename_i k
            have r := ldC_rng hl
            refine push1_good hB m1 m2 m3 (go_cont h) fun _ _ mem H => ?_
            subst ho
            show wordAt mem k = _ ∧ _
            obtain ⟨w1, w2⟩ := hA.w k v hl
            refine ⟨?_, w2⟩
            rw [← w1]
            apply Rec.wordAt_congr
            intro x hx
            have := hA.b
            exact H.frame _ (by omega) (by omega)
          · cases hl
        · cases hl
      · rw [hm] at g; exact g h
    · rename_i o hm; rw [hm] at g; exact g h
    · cases h
  · rw [c] at h; cases h

theorem iterM_good {E : Env3} {ρ : Va} (hB : Bas E ρ) {n0 : Nat} {T : List Nat} {m0 : Nat → Nat} {rds : Nat} {buf : List Nat}
    (hA : Arr ρ m0) (I : Img) (hI : I.Ok ρ.n E) (stop : Nat) (hr : rds < 2^256) : ∀ (k : Nat) (s s' : S),
    (iterM I stop k s = .cont s' ∨ iterM I stop k s = .done s') → Good E ρ n0 T m0 rds buf s s'
  | 0, s, s' => by
    intro h
    rcases h with h | h
    · exact step1M_good hB hA I hI stop hr h
    · simp only [iterM, step1M] at h
      cases c : Nat.beq s.pc stop
      · rw [c, Bool.cond_false] at h
        exfalso
        split at h
        · cases h
        · split at h <;> (unfold R.go at h; split at h <;> cases h)
        · unfold R.go at h; split at h <;> cases h
        · cases h
      · rw [c] at h; cases h; exact Good.refl s
  | k + 1, s, s' => by
    simp only [iterM]
    intro h
    cases hk : iterM I stop k s with
    | cont t =>
      rw [hk] at h
      exact (iterM_good hB hA I hI stop hr k s t (Or.inl hk)).trans (iterM_good hB hA I hI stop hr k t s' h)
    | done t => rw [hk] at h; rcases h with h | h <;> cases h; exact iterM_good hB hA I hI stop hr k s _ (Or.inr hk)
    | fail => rw [hk] at h; rcases h with h | h <;> cases h

end Falcon1024
