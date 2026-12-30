/- SPDX-License-Identifier: MIT
   The answers of the helper as the sampler of the verifiers uses them: candidates of the stream SHAKE256(T). -/
import Falcon4x.HAnsw
import Falcon4x.SampS
import Falcon4x.Spec
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Host

theorem keccakF_seq (S S' : H4.State) (h : SEq S S') : keccakF S = keccakF S' := fnOf_congr keccakL _ _ h

theorem squeeze_seq (S S' : H4.State) (h : SEq S S') (y : Nat) (hy : y < 136) : (squeeze S 136).getD y 0 = (squeeze S' 136).getD y 0 := by
  rw [H4.squeeze_getD _ _ _ hy, H4.squeeze_getD _ _ _ hy, h _ (by omega)]

/-- Byte y of block b of the stream, for an input of one block. -/
theorem xof_blk (T : List Nat) (hT : T.length < 128) (b y : Nat) (hy : y < 136) :
    Spec.xof T (136 * b + y) = (squeeze (pw (b + 1) (blkS (padBlock T))) 136).getD y 0 := by
  unfold Spec.xof
  rw [H4.squeeze_getD _ _ _ hy, show (136 * b + y) / 136 = b by omega, show (136 * b + y) % 136 = y by omega, short_absorb T hT, pw_add b 1]
  rfl

theorem x1 (u : Nat) (hu : u < 68) : Nat.xor (2 * u) 1 = 2 * u + 1 ∧ Nat.xor (2 * u + 1) 1 = 2 * u := by
  have : ∀ u, u < 68 → Nat.xor (2 * u) 1 = 2 * u + 1 ∧ Nat.xor (2 * u + 1) 1 = 2 * u := by decide +kernel
  exact this u hu

theorem Ref.cand {T : List Nat} (hT : T.length < 128) {b : Nat} {out : List Nat} (h : Ref (pw (b + 1) (blkS (padBlock T))) out) (u : Nat) (hu : u < 68) :
    out.getD (934 - 2 * u) 0 * 256 + out.getD (935 - 2 * u) 0 = Spec.cand (Spec.xof T) (68 * b + u) := by
  obtain ⟨e1, e2⟩ := x1 u hu
  have a := h.bl (2 * u) (by omega)
  have b' := h.bl (2 * u + 1) (by omega)
  rw [e1] at a
  rw [e2] at b'
  unfold Spec.cand
  rw [show 2 * (68 * b + u) = 136 * b + 2 * u by omega, xof_blk T hT _ _ (by omega), show 136 * b + 2 * u + 1 = 136 * b + (2 * u + 1) by omega,
    xof_blk T hT _ _ (by omega), ← a, ← b', show 934 - 2 * u = 800 + (135 - (2 * u + 1)) by omega, show 935 - 2 * u = 800 + (135 - 2 * u) by omega, Nat.mul_comm]

/-- **The helper gives the candidates of SHAKE256(T)** when the hint is right, and a word that is not 0 when it is wrong. -/
theorem helper_ans {E : Env3} {a : Nat} (X : HAll E a) (L : Nat) (hL : L = 2 ∨ L = 4) (H T : List Nat) (hH : H.length = 600)
    (hHb : ∀ v ∈ H, v < 256) (hTb : ∀ v ∈ T, v < 256) (hT : T.length < 128) :
    ∃ ans d a0 A, E.toEnv.call a ((16 + L) :: H ++ T) = some ans ∧ HAns (544 * L) (Spec.cand (Spec.xof T)) a0 ans d ∧
      (d = 0 ↔ H = hintF L T) ∧ (d = 0 → Strm E a (544 * L) (Spec.cand (Spec.xof T)) a0 A) := by
  obtain ⟨m, hc, M⟩ := X.hint L H T hL hH hHb hTb hT
  let S0 : H4.State := blkS (padBlock T)
  have hS0 : ∀ i, S0 i < 2^64 := fun i => blkS_lt _ (H4.padBlock_lt T hTb) i
  -- the states that enter, once the hint is right
  have ent : wordAt m 1216 = 0 → ∀ s, s < 4 → SEq (Fin4 T H s) (pw (L * s) S0) := by
    intro h0 s hs
    have hh := (hint_iff H hH hHb (fun k => pw (L * k) S0) (fun k i _ => pw_lt _ _ hS0 i)).mpr (M.differ.mp h0)
    have : s = 0 ∨ s = 1 ∨ s = 2 ∨ s = 3 := by omega
    rcases this with rfl | rfl | rfl | rfl
    · exact fun i _ => rfl
    · exact hh.1
    · exact hh.2.1
    · exact hh.2.2
  have eg : ∀ x, x < 832 + 544 * L → (readMem m 1216 (832 + 544 * L)).getD x 0 = m (1216 + x) := fun x hx => Q.rm_getD _ _ _ _ hx
  have HA : HAns (544 * L) (Spec.cand (Spec.xof T)) (readMem m 1248 800) (readMem m 1216 (832 + 544 * L)) (wordAt m 1216) := by
    refine ⟨Q.rm_length _ _ _, ?_, ?_, ⟨Q.rm_length _ _ _, ?_⟩, ?_⟩
    · intro v hv
      obtain ⟨x, _, rfl⟩ := List.mem_map.mp hv
      exact M.lt _
    · rw [wordAt_eq, wordAt_eq]
      exact wordN_shift _ _ _ _ _ fun i hi => by rw [eg _ (by omega), Nat.zero_add]
    · intro i hi
      rw [eg _ (by omega), Q.rm_getD _ _ _ _ hi, ← Nat.add_assoc]
    · intro h0 t ht
      have hb : t / 68 / L < 4 := by rcases hL with rfl | rfl <;> omega
      have hj : t / 68 % L < L := Nat.mod_lt _ (by omega)
      have hu : t % 68 < 68 := Nat.mod_lt _ (by decide)
      have dm : t = 68 * (L * (t / 68 / L) + t / 68 % L) + t % 68 := by
        have := Nat.div_add_mod (t / 68) L; omega
      generalize t / 68 / L = s at *
      generalize t / 68 % L = j at *
      generalize t % 68 = u at *
      obtain ⟨e1, e2⟩ := x1 u hu
      have B1 := M.bl j hj s hb (2 * u) (by omega)
      have B2 := M.bl j hj s hb (2 * u + 1) (by omega)
      rw [e1] at B1
      rw [e2] at B2
      have q : SEq (pw (j + 1) (Fin4 T H s)) (pw (L * s + j + 1) S0) := by
        have := pw_congr (j + 1) _ _ (ent h0 s hb)
        rwa [← pw_add, show j + 1 + L * s = L * s + j + 1 by omega] at this
      rw [squeeze_seq _ _ q _ (by omega)] at B1 B2
      rw [eg _ (by omega), eg _ (by omega)]
      have p1 : 1216 + (832 + 544 * L - 2 * t - 2) = ptr L j s + (135 - (2 * u + 1)) := by
        unfold ptr; rcases hL with rfl | rfl <;> omega
      have p2 : 1216 + (832 + 544 * L - 2 * t - 1) = ptr L j s + (135 - 2 * u) := by
        unfold ptr; rcases hL with rfl | rfl <;> omega
      rw [p1, p2, B1, B2]
      unfold Spec.cand
      rw [show 2 * t = 136 * (L * s + j) + 2 * u by omega, show 136 * (L * s + j) + 2 * u + 1 = 136 * (L * s + j) + (2 * u + 1) by omega,
        xof_blk T hT _ _ (by omega), xof_blk T hT _ _ (by omega), Nat.mul_comm]
  by_cases h0 : wordAt m 1216 = 0
  · -- the refills
    have F3 : keccakF (pw L (Fin4 T H 3)) = pw (4 * L + 0 + 1) S0 := by
      have := pw_congr L _ _ (ent h0 3 (by decide))
      rw [← pw_add] at this
      rw [keccakF_seq _ _ this, show L + L * 3 = 4 * L by omega]; rfl
    obtain ⟨o0, c0, r0⟩ := X.ref1 (readMem m 1248 800) (fun k => pw L (Fin4 T H k)) (Q.rm_length _ _ _) (by
        intro v hv
        obtain ⟨x, _, rfl⟩ := List.mem_map.mp hv
        exact M.lt _) (fun i => pw_lt _ _ (Fin4_lt T H hTb 3) i) (by
        intro i hi k hk
        have e : wordAt (fun x => (readMem m 1248 800).getD x 0) (0 + 32 * i) = wordAt m (1248 + 32 * i) := by
          rw [wordAt_eq, wordAt_eq]
          exact wordN_shift _ _ _ _ _ fun t ht => by
            show (readMem m 1248 800).getD _ 0 = _
            rw [Q.rm_getD _ _ _ _ (by omega), show 1248 + (0 + 32 * i + t) = 1248 + 32 * i + t by omega]
        rw [e]; exact M.st i hi k hk)
    have r0 : Ref (keccakF (pw L (Fin4 T H 3))) o0 := r0
    rw [F3] at r0
    let g : Nat → List Nat := fun R => (X.ref2 (pw (4 * L + R + 1) S0) (fun i => pw_lt _ _ hS0 i)).choose
    have gs : ∀ R, E.toEnv.call a (2 :: encState (pw (4 * L + R + 1) S0)) = some (g R) ∧ Ref (pw (4 * L + (R + 1) + 1) S0) (g R) := fun R =>
      (X.ref2 (pw (4 * L + R + 1) S0) (fun i => pw_lt _ _ hS0 i)).choose_spec
    let A : Nat → List Nat := fun R => match R with | 0 => o0 | R + 1 => g R
    have rA : ∀ R, Ref (pw (4 * L + R + 1) S0) (A R) := by
      intro R
      cases R with
      | zero => exact r0
      | succ R => exact (gs R).2
    refine ⟨_, _, _, A, hc, HA, M.differ, fun _ => ⟨c0, ?_, fun R _ => (rA R).len, fun R _ => (rA R).lt, ?_⟩⟩
    · intro R _
      rw [(rA R).st]; exact (gs R).1
    · intro R _ u hu
      rw [(rA R).cand hT u hu]
      congr 1; omega
  · exact ⟨_, _, _, fun _ => [], hc, HA, M.differ, fun h => absurd h h0⟩

end Falcon4x
