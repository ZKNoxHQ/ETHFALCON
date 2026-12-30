/- SPDX-License-Identifier: MIT
   The answers of the helpers of Falcon as answers of a CALL. No property of Keccak is assumed: the helpers compute it. -/
import Falcon4x.HRefill
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Host

theorem HelperAt.weak {E : Env3} {a N n : Nat} {J J' : List Nat} {hf : List Nat → Env3} (X : HelperAt E a N n J hf) (h : J' ⊆ J) :
    HelperAt E a N n J' hf := ⟨fun K => ⟨(X.code K).code, fun d hd => (X.code K).jd d (h hd)⟩, X.cd, X.ret⟩

/-- The account at `a` runs the code of a helper; so does the address that a call to it sees as its own. `hf K` is the frame
    of a call with the calldata K, `hs K K'` the frame of the call with K' that this frame makes to itself. -/
structure HWorld (E : Env3) (a N n : Nat) (J : List Nat) (hf : List Nat → Env3) (hs : List Nat → List Nat → Env3) : Prop where
  top : HelperAt E a N n J hf
  self : ∀ K, HelperAt (hf K) (hf K).self N n J (hs K)

/-- What the verifiers use of the helper. -/
structure HAll (E : Env3) (a : Nat) : Prop where
  hint : ∀ (L : Nat) (H T : List Nat), L = 2 ∨ L = 4 → H.length = 600 → (∀ v ∈ H, v < 256) → (∀ v ∈ T, v < 256) → T.length < 128 →
    ∃ m, E.toEnv.call a ((16 + L) :: H ++ T) = some (readMem m 1216 (832 + 544 * L)) ∧ Left m L T H
  ref1 : ∀ (X : List Nat) (F : Nat → H4.State), X.length = 800 → (∀ v ∈ X, v < 256) → (∀ i, F 3 i < 2^64) → St4 (fun x => X.getD x 0) 0 F →
    ∃ out, E.toEnv.call a (1 :: X) = some out ∧ Ref (keccakF (F 3)) out
  ref2 : ∀ S : H4.State, (∀ i, S i < 2^64) → ∃ out, E.toEnv.call a (2 :: encState S) = some out ∧ Ref (keccakF S) out

theorem hall_of {E : Env3} {a N n : Nat} {J : List Nat} {hf : List Nat → Env3} {hs : List Nat → List Nat → Env3} (X : HWorld E a N n J hf hs)
    {I : Img} {B : List Blk} {J' K' : List Nat} {P : HP} {again again1 re1 sqc re2 : Nat}
    (V : ∀ {G : Env3}, HCode G N n J → HOk G I B J' K' P again again1 re1 sqc re2)
    (hp : ∀ {G : Env3} {b : Nat} {gf : List Nat → Env3}, HelperAt G b N n J gf → PermAt G b) : HAll E a where
  hint L H T hL hH hHb hTb hT := by
    have hb : ∀ v ∈ (16 + L) :: H ++ T, v < 256 := by
      intro v hv
      rcases List.mem_append.mp hv with h | h
      · rcases List.mem_cons.mp h with rfl | h
        · omega
        · exact hHb v h
      · exact hTb v h
    have hl : ((16 + L) :: H ++ T).length < 2^32 := by rw [List.length_append, List.length_cons]; omega
    obtain ⟨m, R, O⟩ := hinted_run (V (X.top.code _)) L hL H T hH hHb hTb hT (X.top.cdb _ hb hl) (fun _ => 0) (fun _ => by decide) 0 []
    exact ⟨m, X.top.ret _ _ hl R, O⟩
  ref1 Y F hl hYb hF hY := by
    have hb : ∀ v ∈ 1 :: Y, v < 256 := by
      intro v hv
      rcases List.mem_cons.mp hv with rfl | h
      · decide
      · exact hYb v h
    have hl2 : (1 :: Y).length < 2^32 := by rw [List.length_cons]; omega
    obtain ⟨out, R, O⟩ := ref1_run (V (X.top.code _)) (hp (X.self _)) Y hl F hF hY (X.top.cdb _ hb hl2) (fun _ => 0) (fun _ => by decide) 0 []
    exact ⟨out, X.top.ret _ _ hl2 R, O⟩
  ref2 S hS := by
    have hb : ∀ v ∈ 2 :: encState S, v < 256 := by
      intro v hv
      rcases List.mem_cons.mp hv with rfl | h
      · decide
      · exact encState_lt S v h
    have hl2 : (2 :: encState S).length < 2^32 := by rw [List.length_cons, encState_length]; decide
    obtain ⟨out, R, O⟩ := ref2_run (V (X.top.code _)) (hp (X.self _)) S hS (X.top.cdb _ hb hl2) (fun _ => 0) (fun _ => by decide) 0 []
    exact ⟨out, X.top.ret _ _ hl2 R, O⟩

end Falcon4x
