/- SPDX-License-Identifier: MIT
   The squeeze, symbolic part: the state to memory, the words of the candidates, the way back to the rounds. -/
import Falcon512.H.Fin
import Falcon512.H.Defs
import Falcon1024.SmpW
set_option autoImplicit false

namespace Falcon512.H
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.Host MLDSA.KS.Q MLDSA.KS.Helper

def σall (α : Nat) : Option (Nat × Bool) := if α < 4096 then some (2 ^ α, false) else none

/-- The result of the copy of the state to memory. -/
def dumpR : Option (Nat × SState) := pRunS C0 sJds legDump 11992 (startK SQ [])
def dumpS : SState := match dumpR with | some (_, s) => s | none => ⟨[], []⟩
def dumpPc : Nat := match dumpR with | some (p, _) => p | none => 0

/-- The word of the candidates of group g: field k is candidate k of the group. -/
def candC (g p : Nat) : Seg :=
  let k := (255 - p) / 16
  let i := (255 - p) % 16
  if g = 4 ∧ 4 ≤ k then (1, c0) else
  let e := 16 * (k % 4) + (if i < 8 then 8 + i else i - 8)
  (1, some (.lin (2 ^ (64 * (4 * g + k / 4) + (e + p) % 64)) false))
def candW (g : Nat) : Word := (List.range 256).map (candC g)

/-- The memory of the squeeze, with the eight bytes at 112 as the lane 56: the load at 119 reads the last one, and its value cancels. -/
def dumpM : List Seg := takeS 896 dumpS.mem ++ chunkS 56 :: dropS 960 dumpS.mem

def chkLoad (g : Nat) : Bool :=
  match pRunS C0 sJds (legLoad g) (12097 + 228 * g) ⟨labelW :: dumpS.stack, dumpM⟩ with
  | some (pc, s) => pc == 12152 + 228 * g && revalSt σall s ⟨candW g :: labelW :: dumpS.stack, dumpS.mem⟩
  | none => false

def chkMore : Bool :=
  match pRunS C0 sJds legMore 13258 dumpS with
  | some (pc, s) => pc == 622 && r0Check σid SQ s
  | none => false


theorem dump_pc : dumpR.map (·.1) = some 12093 := by decide +kernel
theorem dump_mem : wlen dumpS.mem = 2304 := by decide +kernel
theorem dump_same : revalSt σall dumpS dumpS = true := by decide +kernel
theorem load_ok : ∀ g, g < 5 → chkLoad g = true := by decide +kernel
theorem more_ok : chkMore = true := by decide +kernel

theorem dump_eq : dumpR = some (12093, dumpS) := by
  have h := dump_pc
  unfold dumpS
  generalize dumpR = r at h
  match r, h with
  | some (p, s), h => simp only [Option.map_some, Option.some.injEq] at h; rw [h]

theorem σall_ok (A A' : Nat → Nat) (h : ∀ α, α < 4096 → ρA A' α = ρA A α) : ∀ α p, σall α = some p → ρA A' α = (par (ρA A) p.1 ^^ p.2) := by
  intro α p hp
  unfold σall at hp
  split at hp
  · next h1 => cases hp; simp only [Bool.xor_false]; rw [par_pow _ _ (by unfold NB; omega), h α h1]
  · cases hp

theorem cellAt_ones (f : Nat → Seg) (hf : ∀ p, (f p).1 = 1) : ∀ (n s p : Nat), p < n → cellAt ((List.range' s n).map f) p = (f (s + p)).2
  | 0, _, _, h => by omega
  | n + 1, s, p, h => by
    rw [List.range'_succ, List.map_cons]
    have e := hf s
    rcases hh : f s with ⟨a, c⟩
    rw [hh] at e; simp only at e; subst e
    simp only [cellAt]
    split
    · next h1 => obtain rfl : p = 0 := by omega
                 rw [Nat.add_zero, hh]
    · rw [cellAt_ones f hf n (s + 1) (p - 1) (by omega), show s + 1 + (p - 1) = s + p by omega]

theorem cellAt_one (g p : Nat) (hp : p < 256) : cellAt ((List.range 256).map (candC g)) p = (candC g p).2 := by
  rw [List.range_eq_range', cellAt_ones _ (fun p => by unfold candC; dsimp only; split <;> rfl) _ _ _ hp, Nat.zero_add]

/-- The squeeze: the lanes of S are in memory and on the stack. -/
def Sq (S : Nat → Nat) (st : List Nat) (mem : Nat → Nat) : Prop :=
  ∃ A : Nat → Nat, (∀ l, l < 25 → S l = A l) ∧ StOK (ρA A) st mem dumpS

theorem Sq.byte {S : Nat → Nat} {st : List Nat} {mem : Nat → Nat} (h : Sq S st mem) : ∀ a, mem a < 256 := by
  obtain ⟨_, _, h⟩ := h; exact h.2.1

theorem Sq.congr {S : Nat → Nat} {st : List Nat} {mem mem' : Nat → Nat} (h : Sq S st mem) (hm : ∀ a, mem' a < 256) (e : ∀ a, a < 288 → mem' a = mem a) :
    Sq S st mem' := by
  obtain ⟨A, h1, h2⟩ := h
  refine ⟨A, h1, h2.1, hm, (segsOK_iff _ _ _ 0).2 fun p hp => ?_⟩
  have := (segsOK_iff _ _ _ 0).1 h2.2.2 p hp
  rw [dump_mem] at hp
  rw [show bitM mem' (0 + p) = bitM mem (0 + p) by unfold bitM; rw [e _ (by omega)]]
  exact this

section
variable (E : Env3) (hE : HCode E sJds) {S : Nat → Nat} {st : List Nat} {mem : Nat → Nat} (rds : Nat) (buf : List Nat)
include hE

theorem dump_run (h : AtRE SQ S st mem) :
    ∃ st' mem', Run E ⟨11992, st, mem, rds⟩ buf ⟨12093, st', mem', rds⟩ buf ∧ Sq S st' mem' ∧ ∀ a, 288 ≤ a → mem' a = mem a := by
  obtain ⟨a, G, h1, h2, h3⟩ := h
  have h0 := start_ok a G SQ (by decide) h2 (fun _ => 0) 0 [] st mem h1 trivial
  obtain ⟨st', mem', k1, k2, r⟩ := pRunS_ok _ E C0 sJds hE (C0_ok _ E) legDump 11992 12093 _ dumpS st mem rds buf h0 dump_eq
  refine ⟨st', mem', r, ⟨extL a G, h3, revalSt_ok _ _ σid ?_ _ _ _ _ k1 ?_⟩, fun x hx => k2.2 x ?_⟩
  · intro α p hp
    unfold σid at hp
    split at hp
    · next h1 => cases hp; simp only [Bool.xor_false]; rw [par_pow _ _ (by unfold NB; omega)]; unfold ρL; rw [if_pos h1]
    · cases hp
  · decide +kernel
  · have : wlen (startK SQ []).mem = 2304 := by decide +kernel
    omega

theorem load_run {g sp : Nat} (hg : g < 5) (hsp : sp < 2 ^ 256) (h : Sq S st mem) :
    ∃ w st' mem', Run E ⟨12097 + 228 * g, sp :: st, mem, rds⟩ buf ⟨12152 + 228 * g, w :: sp :: st', mem', rds⟩ buf ∧ Sq S st' mem' ∧
      (∀ a, 288 ≤ a → mem' a = mem a) ∧ w < 2 ^ 256 ∧
      ∀ k, k < 16 → Falcon4x.d16 w k = if g = 4 ∧ 4 ≤ k then 0 else Falcon1024.lcand (S (4 * g + k / 4)) (k % 4) := by
  obtain ⟨A, h1, h2⟩ := h
  let A' : Nat → Nat := fun l => if l < 25 then A l else if l = 56 then wordAt mem 112 / 2 ^ 192 else if 57 ≤ l then sp / 2 ^ (64 * (60 - l)) % 2 ^ 64 else 0
  have h2' : StOK (ρA A') st mem dumpS := by
    refine revalSt_ok (ρA A) _ σid ?_ _ _ _ _ h2 (by decide +kernel)
    intro α p hp
    unfold σid at hp
    split at hp
    · next h1 =>
      cases hp; simp only [Bool.xor_false]; rw [par_pow _ _ (by unfold NB; omega)]
      unfold ρA; show (if α / 64 < 25 then _ else _ : Nat).testBit _ = _; rw [if_pos (by omega)]
    · cases hp
  have hl : ∀ i, i < 4 → A' (57 + i) = sp / 2 ^ (64 * (3 - i)) % 2 ^ 64 := by
    intro i hi
    show (if 57 + i < 25 then _ else if 57 + i = 56 then _ else if 57 ≤ 57 + i then _ else _) = _
    rw [if_neg (by omega), if_neg (by omega), if_pos (by omega), show 60 - (57 + i) = 3 - i by omega]
  have hM : SegsOK (ρA A') (bitM mem) 0 dumpM := by
    obtain ⟨t1, t2⟩ := takeS_ok _ _ _ 896 0 h2'.2.2
    obtain ⟨d1, _⟩ := dropS_ok _ _ _ 960 0 h2'.2.2 (by rw [dump_mem]; decide)
    rw [dump_mem] at t2
    have t2 : wlen (takeS 896 dumpS.mem) = 896 := t2
    refine (segsOK_append _ _ _ _ 0).2 ⟨t1, ?_⟩
    rw [t2]
    have c := (chunks_iff A' (bitM mem) 1 56 896 rfl (by decide)).2 (by
      intro i j hi hj
      obtain rfl : i = 0 := by omega
      show bitM mem (896 + j) = (wordAt mem 112 / 2 ^ 192).testBit (63 - j)
      rw [Nat.testBit_div_two_pow, show 63 - j + 192 = 255 - j by omega, show 896 + j = 8 * 112 + j by omega, ← wbit_wordAt mem h2.2.1 _ j (by omega)]
      rfl)
    exact ⟨c.1, d1⟩
  have h0 : StOK (ρA A') (sp :: st) mem ⟨labelW :: dumpS.stack, dumpM⟩ := ⟨⟨label_ok A' sp hsp hl, h2'.1⟩, h2.2.1, hM⟩
  have hc := load_ok g hg
  unfold chkLoad at hc
  split at hc
  · next pc s hr =>
    rw [Bool.and_eq_true, beq_iff_eq] at hc
    obtain ⟨rfl, hc⟩ := hc
    obtain ⟨st1, mem1, k1, k2, r⟩ := pRunS_ok _ E C0 sJds hE (C0_ok _ E) _ _ _ _ s _ mem rds buf h0 hr
    have k3 := revalSt_ok _ (ρA A') σall (σall_ok A' A' fun _ _ => rfl) _ _ _ _ k1 hc
    obtain ⟨w, xs, rfl, w1, w2⟩ := wordsOK_cons _ st1 _ _ k3.1
    obtain ⟨y, ys, rfl, w3, w4⟩ := wordsOK_cons _ xs _ _ w2
    obtain rfl := label_val A' sp y hsp hl w3
    refine ⟨w, ys, mem1, r, ⟨A', fun l hl => ?_, w4, k3.2⟩, fun x hx => k2.2 x ?_, w1.1, ?_⟩
    · show _ = if l < 25 then _ else _; rw [if_pos hl]; exact h1 l hl
    · have : wlen dumpM = 2304 := by decide +kernel
      show wlen dumpM ≤ _; omega
    · intro k hk
      have hL : ∀ s ∈ candW g, s.1 = 1 := by
        intro s hs; obtain ⟨p, _, rfl⟩ := List.mem_map.1 hs; unfold candC; dsimp only; split <;> rfl
      have bt : ∀ i, i < 16 → w.testBit (16 * k + i) = if g = 4 ∧ 4 ≤ k then false else (S (4 * g + k / 4)).testBit (16 * (k % 4) + (if i < 8 then 8 + i else i - 8)) := by
        intro i hi
        have c := (segsOK_iff _ _ _ 0).1 w1.2.2 (255 - (16 * k + i)) (by rw [w1.2.1]; omega)
        rw [Nat.zero_add, show candW g = (List.range 256).map (candC g) from rfl, cellAt_one _ _ (by omega)] at c
        unfold candC at c
        simp only [show (255 - (255 - (16 * k + i))) / 16 = k by omega, show (255 - (255 - (16 * k + i))) % 16 = i by omega] at c
        unfold wbit at c
        rw [show 255 - (255 - (16 * k + i)) = 16 * k + i by omega] at c
        split at c
        · next h4 => rw [if_pos h4]; rw [cellOK_c0] at c; exact c
        · next h4 =>
          rw [if_neg h4]
          simp only [cellOK] at c
          generalize he : 16 * (k % 4) + (if i < 8 then 8 + i else i - 8) = e at c ⊢
          have he' : e < 64 := by subst he; split <;> omega
          rw [atomAt_eval _ _ _ (by unfold NB; omega)] at c
          rw [← c]
          have : atomAt (255 - (16 * k + i)) (64 * (4 * g + k / 4) + (e + (255 - (16 * k + i))) % 64) = 64 * (4 * g + k / 4) + e := by unfold atomAt; omega
          rw [this]
          unfold ρA
          rw [show (64 * (4 * g + k / 4) + e) / 64 = 4 * g + k / 4 by omega, show (64 * (4 * g + k / 4) + e) % 64 = e by omega]
          have hq : 4 * g + k / 4 < 25 := by omega
          show (if _ < 25 then _ else _ : Nat).testBit e = _
          rw [if_pos hq, h1 _ hq]
      split
      · next h4 =>
        refine Falcon4x.d16_ext _ _ _ (by decide) fun i hi => ?_
        rw [bt i hi, if_pos h4, Nat.zero_testBit]
      · next h4 =>
        refine Falcon4x.d16_ext _ _ _ (Falcon1024.lcand_lt _ _) fun i hi => ?_
        rw [bt i hi, if_neg h4, Falcon1024.lcand_bit _ _ _ hi]
        split
        · congr 1; omega
        · congr 1; omega
  · cases hc

theorem more_run (hS : ∀ i, S i < 2 ^ 64) (h : Sq S st mem) :
    ∃ st' mem', Run E ⟨13258, st, mem, rds⟩ buf ⟨11992, st', mem', rds⟩ buf ∧ AtRE SQ (keccakF S) st' mem' ∧ ∀ a, 288 ≤ a → mem' a = mem a := by
  obtain ⟨A, h1, h2⟩ := h
  have hc := more_ok
  unfold chkMore at hc
  split at hc
  · next pc s hr =>
    rw [Bool.and_eq_true, beq_iff_eq] at hc
    obtain ⟨rfl, hc⟩ := hc
    obtain ⟨st1, mem1, k1, k2, r⟩ := pRunS_ok _ E C0 sJds hE (C0_ok _ E) _ _ _ _ s _ mem rds buf h2 hr
    obtain ⟨st2, mem2, r2, q, k⟩ := fin_round E hE _ σid S hS (fun α p hp => by
      unfold σid at hp
      split at hp
      · next h3 =>
        cases hp; simp only [Bool.xor_false]; rw [par_pow _ _ (by unfold NB; omega)]
        refine ⟨h3, ?_⟩; unfold ρA; rw [h1 _ (by omega)]
      · cases hp) SQ (by decide) st1 mem1 s k1 hc rds buf
    exact ⟨st2, mem2, run_trans r r2, q, fun a ha => (k a ha).trans (k2.2 a (by rw [dump_mem]; omega))⟩
  · cases hc
end

end Falcon512.H
