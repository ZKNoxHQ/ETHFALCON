/- SPDX-License-Identifier: MIT
   From the start of the frame to `_verify`, and from the answer of `_verify` to RETURN. -/
import Falcon1024.FrT
import Falcon1024.CoreV
import Falcon1024.Ends
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

theorem run_rev {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) {a : St} {ba bb : List Nat} {pc p n : Nat} {T : List Nat} {m : Nat → Nat} {r : Nat}
    (hc : isEf img pc 0xfd = true) (h : Run E a ba ⟨pc, p :: n :: T, m, r⟩ bb) : ∃ d, RunEnd E a ba (.rev d) := by
  have c := isEf_code hI hc
  refine ⟨readMem m p n, fun g => ?_⟩
  obtain ⟨g1, h⟩ := h g
  obtain ⟨g2, e⟩ := step_rev E pc c p n T m r g1 bb
  exact ⟨g2, bb, reach4_trans h (reach4_step e)⟩

theorem im0 (F : Nat → Nat) (i : Nat) (h : i < 1) : F 0 = F i := by rw [Nat.lt_one_iff.mp h]

theorem wsub_ne {a b : Nat} (ha : a < 2^256) (hb : b < 2^256) (h : a ≠ b) : wsub a b ≠ 0 := by
  unfold wsub W
  omega

/-- The word that the contract answers for the norm x. -/
def okW (x : Nat) : Nat := if x ≤ 70265242 then 1 else 0

/-- What `_verify` finds in memory: O is what the two allocations clear (bytes beyond the calldata). -/
def mem1 (E : Env3) (hp hl tp zp kp : Nat) : Nat → Nat :=
  memF (fun _ => 0) (cdL E E.cdsize 2048) (cdL E (4 + zp + 32) 2048) (cdL E (4 + kp + 32) 2048) (cdL E (4 + tp + 32) 40) (cdL E (4 + hp + 32) hl) (fpB hl)

section
variable {F : Nat → Nat} {E : Env3} (hI : img.Ok F E)
include hI

/-- The end. -/
theorem end_run {x : Nat} (hx : x < 2^256) {T : List Nat} {s : Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} :
    RunEnd E ⟨1344, [x] ++ ([70265242, 664, 32, s] ++ T), m, r⟩ b (.ret (w32 (okW x))) := by
  let ρ : Nat → Nat := fun i => if i = 0 then F 0 else if i = 1 then x else s
  obtain ⟨ρ', m', r', b', ⟨-, p, h⟩, R⟩ := walk_run hI (T := T) (Q := fun ρ' m' _ _ => ρ' 2 = s ∧ ∃ m1, m' = mstore m1 (ρ' 5) (okW x)) 200 1344 stR 3 [] _ _ _ wEnd (by decide) (by simp [stR, Sl.bd]) ρ m r b
    (fun i hi => by rw [Nat.lt_one_iff.mp hi]; rfl) (by
    intro w3 h3
    have h3 : w3 = if 70265242 < x then 1 else 0 := h3.trans (pw_gt E x 70265242 _ _)
    intro w4 h4
    have h4 : w4 = if w3 = 0 then 1 else 0 := h4.trans (pw_iszero E w3 _ _)
    intro w5 _ w6 h6
    have h6 : w6 = if w4 = 0 then 1 else 0 := h6.trans (pw_iszero E w4 _ _)
    intro w7 h7
    have h7 : w7 = if w6 = 0 then 1 else 0 := h7.trans (pw_iszero E w6 _ _)
    refine ⟨trivial, fun m' g => ⟨rfl, m, ?_⟩⟩
    have g : m' = mstore m w5 w7 := g
    have e : w7 = okW x := by
      unfold okW
      by_cases c : x ≤ 70265242
      · rw [if_neg (by omega)] at h3; subst h3; subst h4; subst h6; rw [if_pos c]; exact h7
      · rw [if_pos (by omega)] at h3; subst h3; subst h4; subst h6; rw [if_neg c]; exact h7
    rw [g, e]; rfl)
  rw [h] at R
  exact run_ret hI ef0 (p := ρ' 5) (T := ρ' 2 :: T) R

variable (X : Frm E 0x3efeaac1) (h132 : 132 ≤ E.cdsize) {hp hl tp tl zp zl kp kl : Nat} (A : Arg E 4 hp hl) (B : Arg E 36 tp tl) (C : ArrE E 68 zp zl) (D : ArrE E 100 kp kl)
include X h132 A B C D

theorem ent_run (hh : E.codehash (F 0) = HASH) (e1 : tl = 40) (e2 : zl = 64) (e3 : kl = 64) :
    ∃ s b, Run E ⟨0, [], fun _ => 0, 0⟩ [] ⟨1428, [4288, 4384, F 0, 128, 2208, 1344] ++ ([70265242, 664, 32, s] ++ []), mem1 E hp hl tp zp kp, 0⟩ b := by
  subst e1; subst e2; subst e3
  obtain ⟨ρ', m', r', b', ⟨p0, p1, p2, p3, p4, h, q1, q2⟩, R⟩ := walk_run hI (T := []) (Q := fun ρ' m' r' b' => ρ' 0 = F 0 ∧ ρ' 70 = 128 ∧ ρ' 78 = 2208 ∧ ρ' 91 = 4288 ∧ ρ' 108 = 4384 ∧ m' = mem1 E hp hl tp zp kp ∧ r' = 0 ∧ b' = [])
    2000 0 [] 1 _ _ _ _ wF (by decide) (fun _ h => nomatch h) (fun _ => F 0) (fun _ => 0) 0 [] (im0 F)
    (play_hd X h132 A B C D fTl fun ρ' c0 c18 c20 c31 c33 c44 c46 c58 c60 c66 =>
      play_tl X.hi A.fit B.fit (fun _ => by decide) c18 c20 c31 c33 c44 c46 c58 c60 (by rw [c66, hh]; decide) fun ρ2 d0 d5 d70 d78 d91 d108 =>
        ⟨d0.trans c0, d70, d78, d91, d108, rfl, rfl, rfl⟩)
  refine ⟨ρ' 5, b', ?_⟩
  have e : vals ρ' [.v 91, .v 108, .v 0, .v 70, .v 78, .c 1344, .c 70265242, .c 664, .c 32, .v 5] = [4288, 4384, F 0, 128, 2208, 1344] ++ [70265242, 664, 32, ρ' 5] := by
    show [ρ' 91, ρ' 108, ρ' 0, ρ' 70, ρ' 78, 1344, 70265242, 664, 32, ρ' 5] = _
    rw [p0, p1, p2, p3, p4]; rfl
  rw [e, h, q1] at R
  exact R

/-- Another code at the address of the helper: a revert. -/
theorem ent_hash (hh : E.codehash (F 0) < 2^256) (h : E.codehash (F 0) ≠ HASH) : ∃ d, RunEnd E ⟨0, [], fun _ => 0, 0⟩ [] (.rev d) := by
  obtain ⟨ρ', m', r', b', -, R⟩ := walk_run hI (T := []) (Q := fun _ _ _ _ => True)
    2000 0 [] 1 _ _ _ _ wHash (by decide) (fun _ h => nomatch h) (fun _ => F 0) (fun _ => 0) 0 [] (im0 F)
    (play_hd X h132 A B C D fHash fun ρ' c0 c18 c20 c31 c33 c44 c46 c58 c60 c66 => by
      refine ⟨?_, trivial, fun _ _ => trivial⟩
      show ρ' 66 ≠ 0
      rw [c66]; exact wsub_ne hh (by decide) h)
  exact run_rev hI ef1 R

/-- A salt, an s2 or a key of another length: a revert. -/
theorem ent_len (hh : E.codehash (F 0) = HASH) (h : ¬ (tl = 40 ∧ zl = 64 ∧ kl = 64)) : ∃ d, RunEnd E ⟨0, [], fun _ => 0, 0⟩ [] (.rev d) := by
  have htl : tl < 2^256 := by rw [← B.len]; exact Dec.cdword_lt _ _
  have hzl : zl < 2^256 := by rw [← C.len]; exact Dec.cdword_lt _ _
  have hkl : kl < 2^256 := by rw [← D.len]; exact Dec.cdword_lt _ _
  have z : ∀ {x y : Nat}, x = wsub y HASH → y = HASH → x = 0 := fun a b => by rw [a, b]; decide
  by_cases c1 : tl = 40
  · by_cases c2 : zl = 64
    · have c3 : kl ≠ 64 := fun c3 => h ⟨c1, c2, c3⟩
      obtain ⟨ρ', m', r', b', -, R⟩ := walk_run hI (T := []) (Q := fun _ _ _ _ => True)
        2000 0 [] 1 _ _ _ _ wL3 (by decide) (fun _ h => nomatch h) (fun _ => F 0) (fun _ => 0) 0 [] (im0 F)
        (play_hd X h132 A B C D fL3 fun ρ' c0 c18 c20 c31 c33 c44 c46 c58 c60 c66 => by
          refine ⟨z c66 hh, fun w h => ⟨?_, fun w' h' => ⟨?_, fun w2 h2 => ⟨?_, ?_⟩⟩⟩⟩
          · exact (h.trans (pw_sub E (ρ' 31) 40 _ _)).trans (by rw [c31, c1]; decide)
          · exact (h'.trans (pw_sub E 64 (ρ' 44) _ _)).trans (by rw [c44, c2]; decide)
          · have := (h2.trans (pw_sub E 64 (ρ' 58) _ _)); rw [c58] at this
            show w2 ≠ 0; rw [this]; exact wsub_ne (by decide) hkl (Ne.symm c3)
          · exact fun _ _ => ⟨trivial, fun _ _ _ _ => ⟨trivial, fun _ _ _ _ => ⟨trivial, fun _ _ _ _ => ⟨trivial, fun _ _ => trivial⟩⟩⟩⟩)
      exact run_rev hI ef4 R
    · obtain ⟨ρ', m', r', b', -, R⟩ := walk_run hI (T := []) (Q := fun _ _ _ _ => True)
        2000 0 [] 1 _ _ _ _ wL2 (by decide) (fun _ h => nomatch h) (fun _ => F 0) (fun _ => 0) 0 [] (im0 F)
        (play_hd X h132 A B C D fL2 fun ρ' c0 c18 c20 c31 c33 c44 c46 c58 c60 c66 => by
          refine ⟨z c66 hh, fun w h => ⟨?_, fun w' h' => ⟨?_, ?_⟩⟩⟩
          · exact (h.trans (pw_sub E (ρ' 31) 40 _ _)).trans (by rw [c31, c1]; decide)
          · have := (h'.trans (pw_sub E 64 (ρ' 44) _ _)); rw [c44] at this
            show w' ≠ 0; rw [this]; exact wsub_ne (by decide) hzl (Ne.symm c2)
          · exact fun _ _ => ⟨trivial, fun _ _ _ _ => ⟨trivial, fun _ _ _ _ => ⟨trivial, fun _ _ _ _ => ⟨trivial, fun _ _ => trivial⟩⟩⟩⟩)
      exact run_rev hI ef3 R
  · obtain ⟨ρ', m', r', b', -, R⟩ := walk_run hI (T := []) (Q := fun _ _ _ _ => True)
        2000 0 [] 1 _ _ _ _ wL1 (by decide) (fun _ h => nomatch h) (fun _ => F 0) (fun _ => 0) 0 [] (im0 F)
        (play_hd X h132 A B C D fL1 fun ρ' c0 c18 c20 c31 c33 c44 c46 c58 c60 c66 => by
          refine ⟨z c66 hh, fun w h => ⟨?_, ?_⟩⟩
          · have := (h.trans (pw_sub E (ρ' 31) 40 _ _)); rw [c31] at this
            show w ≠ 0; rw [this]; exact wsub_ne htl (by decide) c1
          · exact ⟨trivial, fun _ _ => ⟨trivial, fun _ _ => ⟨trivial, fun _ _ => ⟨trivial, fun _ _ => trivial⟩⟩⟩⟩)
    exact run_rev hI ef2 R
end

end Falcon1024
