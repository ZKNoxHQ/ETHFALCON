/- SPDX-License-Identifier: MIT
   The pieces of the helpers of Falcon that compute on addresses: entries, write pointers, count of the passes, returns.
   Both helpers have the same events (Walk.lean of ETHDILITHIUM), at other addresses. -/
import Falcon4x.HDef
import Falcon4x.HCom
import Falcon4x.ExecS
import H4.Walk
import H4.SimT
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

def evSet : List Ev := [.pu 53 [.c 0], .pu 28 [.c 248, .v 5], .pu 28 [.c 4, .v 6], .jz (.v 7) false, .pu 22 [.c 15, .v 6], .wr 82 [.c 384, .v 8],
  .pu 2 [.c 136, .v 8], .pu 27 [.c 2, .v 9], .pu 1 [.c 1912, .v 10], .wr 82 [.c 256, .v 11], .pu 3 [.v 11, .v 9], .wr 82 [.c 288, .v 12],
  .pu 3 [.v 12, .v 9], .wr 82 [.c 320, .v 13], .pu 3 [.v 13, .v 9], .wr 82 [.c 352, .v 14]]
def evDec (z : Bool) : List Ev := [.pu 81 [.c 384], .pu 3 [.v 5, .c 1], .wr 82 [.c 384, .v 6], .jz (.v 6) z]
def evAgain : List Ev := [.pu 81 [.c 256], .pu 3 [.v 5, .c 136], .wr 82 [.c 256, .v 6], .pu 81 [.c 288], .pu 3 [.v 7, .c 136], .wr 82 [.c 288, .v 8],
  .pu 81 [.c 320], .pu 3 [.v 9, .c 136], .wr 82 [.c 320, .v 10], .pu 81 [.c 352], .pu 3 [.v 11, .c 136], .wr 82 [.c 352, .v 12]]
def evEnd : List Ev := [.pu 53 [.c 0], .pu 28 [.c 248, .v 5], .pu 22 [.c 15, .v 6], .pu 2 [.c 544, .v 7], .pu 1 [.c 832, .v 8]]
def evG1 : List Ev := [.pu 53 [.c 0], .pu 28 [.c 248, .v 5], .pu 28 [.c 4, .v 6], .jz (.v 7) true, .pu 54 [], .pu 24 [.v 8, .c 800],
  .pu 21 [.v 9], .jz (.v 10) true, .pu 20 [.c 1, .v 6], .jz (.v 11) false]
def evG2 : List Ev := [.pu 53 [.c 0], .pu 28 [.c 248, .v 5], .pu 28 [.c 4, .v 6], .jz (.v 7) true, .pu 54 [], .pu 24 [.v 8, .c 800],
  .pu 21 [.v 9], .jz (.v 10) true, .pu 20 [.c 1, .v 6], .jz (.v 11) true, .pu 20 [.c 2, .v 6], .jz (.v 12) false, .wr 55 [.c 2048, .c 1, .c 800]]
def evCall : List Ev := [.pu 48 [], .pu 90 [], .ca (.v 5) (.c 800) (.c 2048) (.c 800) (.c 2048)]

/-- The walks of one helper. `back` is the return of the permutation in the next passes; `re1`, `re2` the two RETURN. -/
structure HWalks (I : Img) (P : HP) (again again1 re1 sqc re2 : Nat) : Prop where
  set : walk I P.setup 200 0 [] 5 [false] = some (evSet, P.setup, [])
  decT : walk I P.cmp 200 P.emit2 [] 5 [true] = some (evDec true, P.cmp, [])
  decF : walk I again 200 P.emit2 [] 5 [false] = some (evDec false, again, [])
  ag : walk I P.pe 200 again [] 5 [] = some (evAgain, P.pe, [.c P.r2])
  back : walk I P.emit 20 (P.r2 + 1) [] 5 [] = some ([], P.emit, [])
  fin : walk I re1 50 P.cmp1 [] 5 [] = some (evEnd, re1, [.c 1216, .v 9])
  t1 : walk I P.state3 100 0 [] 5 [true, true, false] = some (evG1, P.state3, [])
  t2 : walk I P.squeeze 100 0 [] 5 [true, true, true, false] = some (evG2, P.squeeze, [])
  call : walk I sqc 50 P.squeeze [] 5 [] = some (evCall, sqc, [.c 1])
  cj : walk I P.sq0 50 sqc [.c 1] 5 [] = some ([], P.sq0, [])
  fin2 : walk I re2 50 P.sq2 [] 5 [] = some ([], re2, [.c 2048, .c 936])

theorem kw_other (m : Nat → Nat) (d v a : Nat) (h : a + 32 ≤ d ∨ d + 32 ≤ a) : wordAt (mstore m d v) a = wordAt m a := by
  rw [wordAt_eq, wordAt_eq]
  apply wordN_congr
  intro i hi
  exact mstore_other m d v _ (by omega)

/-- What the pieces keep: bytes, and all the memory out of the five words. -/
def Outside (m m' : Nat → Nat) : Prop := (∀ x, m' x < 256) ∧ ∀ x, x < 256 ∨ 416 ≤ x → m' x = m x

theorem Outside.refl {m : Nat → Nat} (h : ∀ x, m x < 256) : Outside m m := ⟨h, fun _ _ => rfl⟩

theorem Outside.st {m m' : Nat → Nat} (h : Outside m m') (a v : Nat) (ha : 256 ≤ a) (hb : a + 32 ≤ 416) : Outside m (mstore m' a v) :=
  ⟨mstore_byte h.1 a v, fun x hx => (mstore_other m' a v x (by omega)).trans (h.2 x hx)⟩

section
variable {I : Img} {P : HP} {again again1 re1 sqc re2 : Nat} (W : HWalks I P again again1 re1 sqc re2) {E : Env3} (hI : I.Ok (fun _ => 0) E)
  (hf : I.nf = 5)
include W hI hf

theorem set_run (L : Nat) (hL : L = 2 ∨ L = 4) (h0 : wshr 248 (cdword E.toEnv.cd 0) = 16 + L) (m : Nat → Nat) (hm : ∀ x, m x < 256)
    (T : List Nat) (rds : Nat) (buf : List Nat) :
    ∃ m', Run E ⟨0, T, m, rds⟩ buf ⟨P.setup, T, m', rds⟩ buf ∧ Outside m m' ∧ KnAt m' (knP L 0) := by
  obtain ⟨ρ, m', r, b, ⟨⟨h1, h2⟩, rfl, rfl⟩, h⟩ := walk_run (T := T) (Q := fun _ m' r b => (Outside m m' ∧ KnAt m' (knP L 0)) ∧ r = rds ∧ b = buf)
      hI _ _ _ _ _ _ _ _ W.set (Nat.le_of_eq hf) nofun (fun _ => 0) m rds buf (fun _ _ => rfl) (by
    rcases hL with rfl | rfl
    all_goals
      play [evSet, h0]
      refine ⟨by decide, ?_⟩
      refine ⟨((((((Outside.refl hm).st _ _ ?_ ?_).st _ _ ?_ ?_).st _ _ ?_ ?_).st _ _ ?_ ?_).st _ _ ?_ ?_), ?_⟩
      all_goals first | decide | skip
      intro p hp
      simp only [knP, List.mem_cons, List.not_mem_nil, or_false] at hp
      rcases hp with rfl | rfl | rfl | rfl | rfl
      all_goals
        repeat rw [kw_other _ _ _ _ (by decide)]
        rw [mstore_word]; decide)
  exact ⟨m', h, h1, h2⟩

theorem back_run (m : Nat → Nat) (T : List Nat) (rds : Nat) (buf : List Nat) :
    Run E ⟨P.r2 + 1, T, m, rds⟩ buf ⟨P.emit, T, m, rds⟩ buf := by
  obtain ⟨ρ, m', r, b, ⟨rfl, rfl, rfl⟩, h⟩ := walk_run (T := T) (Q := fun _ m' r b => m' = m ∧ r = rds ∧ b = buf)
      hI _ _ _ _ _ _ _ _ W.back (Nat.le_of_eq hf) nofun (fun _ => 0) m rds buf (fun _ _ => rfl) ⟨rfl, rfl, rfl⟩
  exact h

/-- The last pass ends the loop. -/
theorem dec_last (L j : Nat) (hj : j + 1 = L) (m : Nat → Nat) (hm : ∀ x, m x < 256) (hk : KnAt m (knP L j)) (T : List Nat) (rds : Nat) (buf : List Nat) :
    ∃ m', Run E ⟨P.emit2, T, m, rds⟩ buf ⟨P.cmp, T, m', rds⟩ buf ∧ Outside m m' := by
  have h0 : wordAt m 384 = 1 := by rw [hk (384, L - j) (by simp [knP])]; show L - j = 1; omega
  obtain ⟨ρ, m', r, b, ⟨h1, rfl, rfl⟩, h⟩ := walk_run (T := T) (Q := fun _ m' r b => Outside m m' ∧ r = rds ∧ b = buf)
      hI _ _ _ _ _ _ _ _ W.decT (Nat.le_of_eq hf) nofun (fun _ => 0) m rds buf (fun _ _ => rfl) (by
    play [evDec, h0]
    exact ⟨by decide, (Outside.refl hm).st _ _ (by decide) (by decide)⟩)
  exact ⟨m', h, h1⟩

/-- Another pass: the pointers go back by one block. -/
theorem dec_more (L j : Nat) (hL : L = 2 ∨ L = 4) (hj : j + 1 < L) (m : Nat → Nat) (hm : ∀ x, m x < 256) (hk : KnAt m (knP L j)) (T : List Nat)
    (rds : Nat) (buf : List Nat) :
    ∃ m', Run E ⟨P.emit2, T, m, rds⟩ buf ⟨P.pe, P.r2 :: T, m', rds⟩ buf ∧ Outside m m' ∧ KnAt m' (knP L (j + 1)) := by
  have hc : (L = 2 ∧ j = 0) ∨ (L = 4 ∧ j = 0) ∨ (L = 4 ∧ j = 1) ∨ (L = 4 ∧ j = 2) := by omega
  have h384 : wordAt m 384 = L - j := hk (384, L - j) (by simp [knP])
  have h256 : wordAt m 256 = ptr L j 0 := hk (256, ptr L j 0) (by simp [knP])
  have h288 : wordAt m 288 = ptr L j 1 := hk (288, ptr L j 1) (by simp [knP])
  have h320 : wordAt m 320 = ptr L j 2 := hk (320, ptr L j 2) (by simp [knP])
  have h352 : wordAt m 352 = ptr L j 3 := hk (352, ptr L j 3) (by simp [knP])
  obtain ⟨ρ, m1, r0, b0, ⟨rfl, rfl, rfl⟩, R1⟩ := walk_run (T := T) (Q := fun _ m' r b => m' = mstore m 384 (L - j - 1) ∧ r = rds ∧ b = buf)
      hI _ _ _ _ _ _ _ _ W.decF (Nat.le_of_eq hf) nofun (fun _ => 0) m rds buf (fun _ _ => rfl) (by
    rcases hc with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> play [evDec, h384] <;> exact ⟨by decide, rfl⟩)
  have o1 : Outside m (mstore m 384 (L - j - 1)) := (Outside.refl hm).st _ _ (by decide) (by decide)
  have k384 : wordAt (mstore m 384 (L - j - 1)) 384 = L - j - 1 := by rw [mstore_word, Nat.mod_eq_of_lt (by omega)]
  have q : ∀ a, a + 32 ≤ 384 → wordAt (mstore m 384 (L - j - 1)) a = wordAt m a := fun a h => kw_other _ _ _ _ (Or.inl h)
  have h256 := (q 256 (by decide)).trans h256
  have h288 := (q 288 (by decide)).trans h288
  have h320 := (q 320 (by decide)).trans h320
  have h352 := (q 352 (by decide)).trans h352
  generalize mstore m 384 (L - j - 1) = m1 at *
  obtain ⟨ρ, m', r, b, ⟨⟨h1, h2⟩, rfl, rfl⟩, R2⟩ := walk_run (T := T) (Q := fun _ m' r b => (Outside m m' ∧ KnAt m' (knP L (j + 1))) ∧ r = r0 ∧ b = b0)
      hI _ _ _ _ _ _ _ _ W.ag (Nat.le_of_eq hf) nofun (fun _ => 0) m1 r0 b0 (fun _ _ => rfl) (by
    rcases hc with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
    all_goals
      play [evAgain, h256]
      rw [kw_other _ _ _ _ (by decide), h288, kw_other _ _ _ _ (by decide), kw_other _ _ _ _ (by decide), h320,
        kw_other _ _ _ _ (by decide), kw_other _ _ _ _ (by decide), kw_other _ _ _ _ (by decide), h352]
      refine ⟨((((o1.st _ _ ?_ ?_).st _ _ ?_ ?_).st _ _ ?_ ?_).st _ _ ?_ ?_), ?_⟩
      all_goals first | decide | skip
      intro p hp
      simp only [knP, List.mem_cons, List.not_mem_nil, or_false] at hp
      rcases hp with rfl | rfl | rfl | rfl | rfl
      · rw [kw_other _ _ _ _ (by decide), kw_other _ _ _ _ (by decide), kw_other _ _ _ _ (by decide), mstore_word]; decide
      · rw [kw_other _ _ _ _ (by decide), kw_other _ _ _ _ (by decide), mstore_word]; decide
      · rw [kw_other _ _ _ _ (by decide), mstore_word]; decide
      · rw [mstore_word]; decide
      · rw [kw_other _ _ _ _ (by decide), kw_other _ _ _ _ (by decide), kw_other _ _ _ _ (by decide), kw_other _ _ _ _ (by decide), k384])
  exact ⟨m', run_trans R1 R2, h1, h2⟩

theorem fin_run (L : Nat) (hL : L = 2 ∨ L = 4) (h0 : wshr 248 (cdword E.toEnv.cd 0) = 16 + L) (hr : E.toEnv.code re1 = 0xf3) (m : Nat → Nat)
    (T : List Nat) (rds : Nat) (buf : List Nat) : RunEnd E ⟨P.cmp1, T, m, rds⟩ buf (.ret (readMem m 1216 (832 + 544 * L))) := by
  obtain ⟨ρ, m', r, b, ⟨hv, rfl, rfl, rfl⟩, h⟩ := walk_run (T := T) (Q := fun ρ m' r b => ρ 9 = 832 + 544 * L ∧ m' = m ∧ r = rds ∧ b = buf)
      hI _ _ _ _ _ _ _ _ W.fin (Nat.le_of_eq hf) nofun (fun _ => 0) m rds buf (fun _ _ => rfl) (by
    rcases hL with rfl | rfl <;> play [evEnd, h0] <;> decide)
  refine run_end h ?_
  show RunEnd E ⟨re1, 1216 :: ρ 9 :: T, _, _⟩ _ _
  rw [hv]
  exact end_return E re1 1216 _ T _ _ _ hr

theorem t1_run (hz : E.cdsize = 801) (h0 : wshr 248 (cdword E.toEnv.cd 0) = 1) (m : Nat → Nat) (T : List Nat) (rds : Nat) (buf : List Nat) :
    Run E ⟨0, T, m, rds⟩ buf ⟨P.state3, T, m, rds⟩ buf := by
  obtain ⟨ρ, m', r, b, ⟨rfl, rfl, rfl⟩, h⟩ := walk_run (T := T) (Q := fun _ m' r b => m' = m ∧ r = rds ∧ b = buf)
      hI _ _ _ _ _ _ _ _ W.t1 (Nat.le_of_eq hf) nofun (fun _ => 0) m rds buf (fun _ _ => rfl) (by
    play [evG1, h0, hz] <;> decide)
  exact h

theorem t2_run (hz : E.cdsize = 801) (h0 : wshr 248 (cdword E.toEnv.cd 0) = 2) (m : Nat → Nat) (T : List Nat) (rds : Nat) (buf : List Nat) :
    Run E ⟨0, T, m, rds⟩ buf ⟨P.squeeze, T, writeMem m 2048 ((List.range 800).map fun i => (E.toEnv.cd (1 + i)).toNat), rds⟩ buf := by
  obtain ⟨ρ, m', r, b, ⟨rfl, rfl, rfl⟩, h⟩ := walk_run (T := T)
      (Q := fun _ m' r b => m' = writeMem m 2048 ((List.range 800).map fun i => (E.toEnv.cd (1 + i)).toNat) ∧ r = rds ∧ b = buf)
      hI _ _ _ _ _ _ _ _ W.t2 (Nat.le_of_eq hf) nofun (fun _ => 0) m rds buf (fun _ _ => rfl) (by
    play [evG2, h0, hz] <;> decide)
  exact h

theorem call_run (out : List Nat) (ho : out.length = 800) (m : Nat → Nat) (hc : E.toEnv.call E.self (readMem m 2048 800) = some out)
    (T : List Nat) (rds : Nat) (buf : List Nat) :
    Run E ⟨P.squeeze, T, m, rds⟩ buf ⟨P.sq0, T, writeMem m 2048 out, 800⟩ out := by
  obtain ⟨ρ, m', r, o1, ⟨rfl, rfl, rfl⟩, h⟩ := walk_run (T := T) (Q := fun _ m' r b => m' = writeMem m 2048 out ∧ r = 800 ∧ b = out)
      hI _ _ _ _ _ _ _ _ W.call (Nat.le_of_eq hf) nofun (fun _ => 0) m rds buf (fun _ _ => rfl) (by
    play [evCall]
    refine ⟨out, hc, ?_, ho, rfl⟩
    rw [List.take_of_length_le (Nat.le_of_eq ho)])
  obtain ⟨ρ, m', r, b, ⟨rfl, rfl, rfl⟩, h'⟩ := walk_run (T := T) (Q := fun _ m' r b => m' = writeMem m 2048 o1 ∧ r = 800 ∧ b = o1)
      hI _ _ _ _ _ _ _ _ W.cj (Nat.le_of_eq hf) (by intro a ha; rw [List.mem_singleton.mp ha]; trivial) (fun _ => 0) _ 800 o1 (fun _ _ => rfl) ⟨rfl, rfl, rfl⟩
  exact run_trans h h'

theorem fin2_run (hr : E.toEnv.code re2 = 0xf3) (m : Nat → Nat) (T : List Nat) (rds : Nat) (buf : List Nat) :
    RunEnd E ⟨P.sq2, T, m, rds⟩ buf (.ret (readMem m 2048 936)) := by
  obtain ⟨ρ, m', r, b, ⟨rfl, rfl, rfl⟩, h⟩ := walk_run (T := T) (Q := fun _ m' r b => m' = m ∧ r = rds ∧ b = buf)
      hI _ _ _ _ _ _ _ _ W.fin2 (Nat.le_of_eq hf) nofun (fun _ => 0) m rds buf (fun _ _ => rfl) ⟨rfl, rfl, rfl⟩
  exact run_end h (end_return E re2 2048 936 T _ _ _ hr)
end

end Falcon4x
