/- SPDX-License-Identifier: MIT
   Around the loop of the sampler: the call of the helper with its comparison, and the end of the frame, from the norm to
   the word that is returned. -/
import Falcon4x.SampH
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The word returned for a refusal. -/
def FAILW : Nat := 0xffffffff * 2^224

/-- The 32 bytes of a word. -/
def w32 (v : Nat) : List Nat := (List.range 32).map fun i => v / 256 ^ (31 - i) % 256

theorem readMem_in (m : Nat → Nat) (a : Nat) (l : List Nat) : readMem (writeMem m a l) a l.length = l := by
  rw [readMem_take _ _ _ l (Nat.le_refl _) fun i hi => writeMem_in _ _ _ _ hi, List.take_length]

/-- The instruction at pc has the opcode o and is none of those that a walk follows. -/
def isEf (I : Img) (pc o : Nat) : Bool := match MLDSA.KS.H4.Sim.mv1 I pc [] with | .ef x => Nat.beq x o | _ => false

theorem run_ret {I : Img} {F : Nat → Nat} {E : Env3} (hI : I.Ok F E) {a : St} {ba bb : List Nat} {pc p : Nat} {T : List Nat}
    {m : Nat → Nat} {r v : Nat} (hc : isEf I pc 0xf3 = true) (h : Run E a ba ⟨pc, p :: 32 :: T, mstore m p v, r⟩ bb) :
    RunEnd E a ba (.ret (w32 v)) := by
  have c := MLDSA.KS.H4.Sim.mv1_sound I F E hI pc [] F (fun _ _ => rfl) T m r 0 bb
  have c : E.toEnv.code pc = 0xf3 := by
    unfold isEf at hc
    split at hc
    · rename_i x h; rw [h] at c; exact c.trans (Nat.eq_of_beq_eq_true hc)
    · cases hc
  intro g
  obtain ⟨g1, h⟩ := h g
  obtain ⟨g2, e⟩ := step_ret E pc c p 32 T (mstore m p v) r g1 bb
  have q : readMem (mstore m p v) p 32 = w32 v := by
    rw [mstore_write]
    exact readMem_in m p (w32 v)
  rw [q] at e
  exact ⟨g2, bb, reach4_trans h (reach4_step e)⟩

/-- How the first form (none) and the second one compare. -/
def cmp1 (k : Option Nat) : MLDSA.KS.H4.Sim.Ev := match k with | none => .pu 16 [.v 7, .v 1] | some _ => .pu 17 [.v 1, .v 7]
def cmp2 (k : Option Nat) (B : Nat) : MLDSA.KS.H4.Sim.Ev := match k with | none => .pu 16 [.c B, .v 7] | some _ => .pu 17 [.v 7, .c B]

def evT1 (B : Nat) : List MLDSA.KS.H4.Sim.Ev :=
  [.pu 17 [.v 2, .c B], .pu 21 [.v 5], .jz (.v 6) true, .pu 21 [.v 6], .jz (.v 7) false, .pu 81 [.c 64], .pu 22 [.c FAILW, .c FAILW], .wr 82 [.v 8, .v 9]]
def evTc (k : Option Nat) (B : Nat) (z : Bool) : List MLDSA.KS.H4.Sim.Ev :=
  [.pu 17 [.v 2, .c B], .pu 21 [.v 5], .jz (.v 6) false, .pu 1 [.v 1, .v 2], cmp1 k, .jz (.v 8) true, cmp2 k B, .pu 21 [.v 9], .pu 21 [.v 10],
   .jz (.v 11) z]
def evT2 (k : Option Nat) (B : Nat) : Option Nat → List MLDSA.KS.H4.Sim.Ev
  | some s => evTc k B true ++ [.pu 81 [.c 64], .pu 22 [.c s, .c FAILW], .wr 82 [.v 12, .v 13]]
  | none => evTc k B true ++ [.pu 53 [.c 0], .pu 22 [.v 12, .c FAILW], .pu 81 [.c 64], .pu 22 [.v 13, .c FAILW], .wr 82 [.v 14, .v 15]]
def evT3 (k : Option Nat) (B : Nat) : List MLDSA.KS.H4.Sim.Ev := evTc k B false ++ [.pu 81 [.c 64], .pu 22 [.c FAILW, .c FAILW], .wr 82 [.v 12, .v 13]]

/-- The walks from the exit of the sampler to RETURN (at rpc), for a return stack R; sel is the word of an accepting answer, or none
    when it is taken from the calldata. b: from P.p0 when bad is not 0. -/
structure TWalk (I : Img) (P : SP) (B : Nat) (sel : Option Nat) (rpc : Nat) (st : List Sl) (kp R : List Sl) : Prop where
  c : isEf I rpc 0xf3 = true
  b : walk I rpc 400 P.p0 (st ++ R) 5 [false] =
    some ([.jz (.v 1) false, .pu 81 [.c 64], .pu 22 [.c FAILW, .c FAILW], .wr 82 [.v 5, .v 6]], rpc, [.v 5, .c 32])
  t1 : walk I rpc 400 P.out (P.ex (.v 1) (.v 2) ++ kp ++ R) 5 [true, false] = some (evT1 B, rpc, [.v 8, .c 32])
  t2 : walk I rpc 400 P.out (P.ex (.v 1) (.v 2) ++ kp ++ R) 5 [false, true, true] = some (evT2 P.k B sel, rpc, [match sel with | some _ => .v 12 | none => .v 14, .c 32])
  t3 : walk I rpc 400 P.out (P.ex (.v 1) (.v 2) ++ kp ++ R) 5 [false, true, false] = some (evT3 P.k B, rpc, [.v 12, .c 32])

section
variable {I : Img} {P : SP} {B rpc : Nat} {sel : Option Nat} {st kp R : List Sl} (Y : TWalk I P B sel rpc st kp R)
  {F : Nat → Nat} {E : Env3} (hI : I.Ok F E) (hf : I.nf = 1)

/-- The word that the frame returns for the caller's norm x and the sum y of the sampler. -/
def ansW (B x y s : Nat) : Nat := if y ≤ B ∧ x + y ≤ B then s else FAILW

theorem wmem82 (E : Env3) (a v : Nat) (m : Nat → Nat) (b : List Nat) : wmem E 82 [a, v] m b = mstore m a v := rfl

theorem pv_self (E : Env3) (a : Nat) (m : Nat → Nat) (r : Nat) : pv E 22 [a, a] m r = a := (pv_wand E a a m r).trans (Nat.and_self a)

include Y hI hf

omit Y hI hf in
theorem pv_cc (E : Env3) (ρ : Nat → Nat) (c : Nat) (m : Nat → Nat) (r v : Nat) (h : v = pv E 22 (Sim.vals ρ [.c c, .c c]) m r) : v = c :=
  h.trans (pv_self E c m r)

omit Y hI hf in
theorem pv_vc (E : Env3) (ρ : Nat → Nat) (a : Sl) (c : Nat) (m : Nat → Nat) (r v : Nat) (h : v = pv E 22 (Sim.vals ρ [a, .c c]) m r) :
    v = wand (a.val ρ) c := h.trans (pv_wand E _ c m r)

/-- From the exit of the sampler to RETURN. -/
theorem tail_run {x y : Nat} (hB : B < 2^64) (hx : x < 2^64) (hbd : ∀ a ∈ kp ++ R, a.bd 5) {Rv : List Nat}
    (hv : Sim.vals (rl (F 0) [x, y]) (kp ++ R) = Rv) {s : Nat} (hs : match sel with | some s' => wand s' FAILW = s | none => wand (wand (cdword E.toEnv.cd 0) FAILW) FAILW = s)
    {T : List Nat} {m : Nat → Nat} {rds : Nat} {buf : List Nat} :
    RunEnd E ⟨P.out, P.exv x y ++ Rv ++ T, m, rds⟩ buf (.ret (w32 (ansW B x y s))) := by
  have e : Sim.vals (rl (F 0) [x, y]) (P.ex (.v 1) (.v 2) ++ kp ++ R) = P.exv x y ++ Rv := by
    rw [List.append_assoc]
    show List.map _ (_ ++ _) = _
    rw [List.map_append]
    exact congr (congrArg _ (SP.ex_val P (.v 1) (.v 2) _)) hv
  have bd : ∀ a ∈ P.ex (.v 1) (.v 2) ++ kp ++ R, a.bd 5 := by
    rw [List.append_assoc]
    intro a ha
    rcases List.mem_append.mp ha with h | h
    · unfold SP.ex at h
      split at h <;> simp only [List.mem_cons, List.not_mem_nil, or_false] at h
      · rcases h with rfl | rfl <;> exact Nat.le_of_ble_eq_true rfl
      · subst h; exact Nat.le_of_ble_eq_true rfl
    · exact hbd a h
  by_cases h1 : y ≤ B
  · have c1 : ∀ v7, v7 = x + y → ∀ {z : Bool} {Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop} {es : List MLDSA.KS.H4.Sim.Ev},
        (z = true ↔ x + y ≤ B) → (∀ ρ : Nat → Nat, Play E Q es 12 ρ m rds buf) →
        Play E Q (evTc P.k B z ++ es) 5 (rl (F 0) [x, y]) m rds buf := by
      intro _ _ z Q es hz hq
      unfold evTc cmp1 cmp2
      have fin : ∀ v5 v6 v7 v8 v9 : Nat, v5 = (if B < y then 1 else 0) → v6 = (if v5 = 0 then 1 else 0) → v7 = wadd x y → v8 = (if v7 < x then 1 else 0) →
          v9 = (if B < v7 then 1 else 0) → v6 ≠ 0 ∧ v8 = 0 ∧ ∀ v10 v11, v10 = (if v9 = 0 then 1 else 0) → v11 = (if v10 = 0 then 1 else 0) →
            (bif z then v11 = 0 else v11 ≠ 0) := by
        intro v5 v6 v7 v8 v9 h5 h6 h7 h8 h9
        have h7 : v7 = x + y := by rw [h7]; show (x + y) % 2^256 = _; omega
        subst h7
        refine ⟨?_, ?_, ?_⟩
        · rw [h6, h5, ite_eq_right (by omega : ¬ B < y)]; decide
        · rw [h8, ite_eq_right (by omega)]
        · intro v10 v11 h10 h11
          rw [h11, h10, h9]
          cases z with
          | true => have := hz.mp rfl; rw [ite_eq_right (by omega : ¬ B < x + y)]; rfl
          | false =>
            have : ¬ x + y ≤ B := fun h => by cases hz.mpr h
            rw [ite_eq_left (by omega : B < x + y)]; decide
      split
      all_goals
        intro v5 h5 v6 h6
        refine ⟨(fin v5 v6 _ _ _ h5 h6 rfl rfl rfl).1, ?_⟩
        intro v7 h7 v8 h8
        refine ⟨(fin v5 v6 v7 v8 _ h5 h6 h7 h8 rfl).2.1, ?_⟩
        intro v9 h9 v10 h10 v11 h11
        exact ⟨(fin v5 v6 v7 v8 v9 h5 h6 h7 h8 h9).2.2 v10 v11 h10 h11, hq _⟩
    by_cases h2 : x + y ≤ B
    · rw [show ansW B x y s = s from ite_eq_left ⟨h1, h2⟩]
      cases sel with
      | some s' =>
        refine run_ret hI Y.c (p := wordAt m 64) (m := m) (r := rds) (bb := buf) (T := T)
          (seg (b := [wordAt m 64, 32]) (T := T) hI hf Y.t2 (by decide) bd [x, y] e (c1 _ rfl ⟨fun _ => h2, fun _ => rfl⟩ fun ρ => ?_))
        intro v12 h12 v13 h13
        refine ⟨trivial, fun m' hm' => ⟨?_, ?_, rfl, rfl⟩⟩
        · show [v12, 32] = _; rw [h12]; rfl
        · have h12 : v12 = wordAt m 64 := h12
          have h13 := pv_vc E _ (.c s') FAILW _ _ _ h13
          have hs : wand s' FAILW = s := hs
          have h13 : v13 = wand s' FAILW := h13
          rw [hm'.trans (wmem82 E v12 v13 m buf)]; rw [h12, h13, hs]
      | none =>
        refine run_ret hI Y.c (p := wordAt m 64) (m := m) (r := rds) (bb := buf) (T := T)
          (seg (b := [wordAt m 64, 32]) (T := T) hI hf Y.t2 (by decide) bd [x, y] e (c1 _ rfl ⟨fun _ => h2, fun _ => rfl⟩ fun ρ => ?_))
        intro v12 h12 v13 h13 v14 h14 v15 h15
        refine ⟨trivial, fun m' hm' => ⟨?_, ?_, rfl, rfl⟩⟩
        · show [v14, 32] = _; rw [h14]; rfl
        · have h14 : v14 = wordAt m 64 := h14
          have h12 : v12 = cdword E.toEnv.cd 0 := h12
          have h13 := pv_vc E _ (.v 12) FAILW _ _ _ h13
          have h15 := pv_vc E _ (.v 13) FAILW _ _ _ h15
          have hs : wand (wand (cdword E.toEnv.cd 0) FAILW) FAILW = s := hs
          have h13 : v13 = wand v12 FAILW := h13
          have h15 : v15 = wand v13 FAILW := h15
          rw [hm'.trans (wmem82 E v14 v15 m buf)]; rw [h14, h15, h13, h12, hs]
    · rw [show ansW B x y s = FAILW from ite_eq_right fun h => h2 h.2]
      refine run_ret hI Y.c (p := wordAt m 64) (m := m) (r := rds) (bb := buf) (T := T)
        (seg (b := [wordAt m 64, 32]) (T := T) hI hf Y.t3 (by decide) bd [x, y] e (c1 _ rfl ⟨(fun h => by cases h), fun h => absurd h h2⟩ fun ρ => ?_))
      intro v12 h12 v13 h13
      refine ⟨trivial, fun m' hm' => ⟨?_, ?_, rfl, rfl⟩⟩
      · show [v12, 32] = _; rw [h12]; rfl
      · have h12 : v12 = wordAt m 64 := h12
        have h13 := pv_cc E _ FAILW _ _ _ h13
        rw [hm'.trans (wmem82 E v12 v13 m buf)]; rw [h12, h13]
  · rw [show ansW B x y s = FAILW from ite_eq_right fun h => h1 h.1]
    refine run_ret hI Y.c (p := wordAt m 64) (m := m) (r := rds) (bb := buf) (T := T)
      (seg (b := [wordAt m 64, 32]) (T := T) hI hf Y.t1 (by decide) bd [x, y] e ?_)
    intro v5 h5 v6 h6
    have h5 : v5 = 1 := by rw [h5]; exact ite_eq_left (show B < y by omega)
    have h6 : v6 = 0 := by rw [h6]; show (if v5 = 0 then 1 else 0) = 0; rw [h5]; rfl
    refine ⟨h6, ?_⟩
    intro v7 h7
    refine ⟨show v7 ≠ 0 by rw [h7]; show (if v6 = 0 then 1 else 0) ≠ 0; rw [h6]; decide, ?_⟩
    intro v8 h8 v9 h9
    refine ⟨trivial, fun m' hm' => ⟨?_, ?_, rfl, rfl⟩⟩
    · show [v8, 32] = _; rw [h8]; rfl
    · have h8 : v8 = wordAt m 64 := h8
      have h9 := pv_cc E _ FAILW _ _ _ h9
      rw [hm'.trans (wmem82 E v8 v9 m buf)]; rw [h8, h9]

/-- A signature refused before the hash: bad is not 0. -/
theorem bad_run {v : List Nat} {l : List Nat} (h1 : l.getD 0 0 ≠ 0) (hbd : ∀ a ∈ st ++ R, a.bd 5)
    (hv : Sim.vals (rl (F 0) l) (st ++ R) = v) {T : List Nat} {m : Nat → Nat} {rds : Nat} {buf : List Nat} :
    RunEnd E ⟨P.p0, v ++ T, m, rds⟩ buf (.ret (w32 FAILW)) := by
  refine run_ret hI Y.c (p := wordAt m 64) (m := m) (r := rds) (bb := buf) (T := T) (seg (b := [wordAt m 64, 32]) (T := T) hI hf Y.b (by decide) hbd l hv ?_)
  refine ⟨h1, ?_⟩
  intro v8 h8 v9 h9
  refine ⟨trivial, fun m' hm' => ⟨?_, ?_, rfl, rfl⟩⟩
  · show [v8, 32] = _; rw [h8]; rfl
  · have h8 : v8 = wordAt m 64 := h8
    have h9 := pv_cc E _ FAILW _ _ _ h9
    rw [hm'.trans (wmem82 E v8 v9 m buf)]; rw [h8, h9]
end

end Falcon4x
