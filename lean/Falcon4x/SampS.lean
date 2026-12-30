/- SPDX-License-Identifier: MIT
   The call of the helper by the sampler, and the whole of the sampler from there to RETURN. -/
import Falcon4x.SampT
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

theorem wordAt_congr (f g : Nat → Nat) (a b : Nat) (h : ∀ i, i < 32 → f (a + i) = g (b + i)) : wordAt f a = wordAt g b := by
  unfold wordAt
  have : ∀ (l : List Nat) (x : Nat), (∀ i ∈ l, i < 32) → l.foldl (fun acc i => acc * 256 + f (a + i)) x = l.foldl (fun acc i => acc * 256 + g (b + i)) x := by
    intro l
    induction l with
    | nil => intro x _; rfl
    | cons i l ih => intro x hl; rw [List.foldl_cons, List.foldl_cons, h i (hl i (by simp)), ih _ fun j hj => hl j (by simp [hj])]
  exact this _ _ fun i hi => List.mem_range.mp hi

/-- The first answer of the helper: the word d (0 when the hint is right), a state, then the blocks with the candidates from the end. -/
structure HAns (tot : Nat) (cand : Nat → Nat) (st ans : List Nat) (d : Nat) : Prop where
  len : ans.length = 832 + tot
  byt : ∀ a ∈ ans, a < 256
  wd : wordAt (fun i => ans.getD i 0) 0 = d
  st : st.length = 800 ∧ ∀ i, i < 800 → ans.getD (32 + i) 0 = st.getD i 0
  blk : d = 0 → ∀ t, 2 * t + 2 ≤ tot → ans.getD (832 + tot - 2 * t - 2) 0 * 256 + ans.getD (832 + tot - 2 * t - 1) 0 = cand t

section
variable {I : Img} {P : SP} {st kp : List Sl} (H : HWalk I P st kp)
  {F : Nat → Nat} {E : Env3} (hI : I.Ok F E) (hf : I.nf = 1) {s1 x nrm sz out : Nat} (hbd : ∀ a ∈ st, a.bd 5)
  {stv kpv : List Nat} (hst : Sim.vals (rl (F 0) [0, s1, nrm, sz]) st = stv) (hkp : ∀ ρ : Nat → Nat, ρ 3 = nrm → Sim.vals ρ kp = kpv)
  (hX : ∀ ρ : Nat → Nat, ρ 3 = nrm → (P.X 3).val ρ = x) (hE : ∀ y, P.exv nrm y = P.exv x y)
  {T : List Nat} {m : Nat → Nat} (hm : ∀ a, m a < 256) (h64 : wordAt m 64 = out) (ho : out + P.tot + 4096 < 2^64) (ho1 : 160 + sz ≤ out)
  {cand : Nat → Nat} {s0 ans : List Nat} {d : Nat} (hc : E.toEnv.call (F 0) (readMem m 160 sz) = some ans) (hA : HAns P.tot cand s0 ans d)
  {rds : Nat} {buf : List Nat}
include h64 ho ho1 hc hA

/-- The memory after the call. -/
theorem play_H (dd : Bool) (hd : bif dd then d ≠ 0 else d = 0) {Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop} {es : List MLDSA.KS.H4.Sim.Ev}
    (hq : ∀ ρ : Nat → Nat, ρ 0 = F 0 → ρ 2 = s1 → ρ 3 = nrm → ρ 5 = out → ρ 6 = out + 832 →
      Play E Q es 15 ρ (writeMem (mstore m 64 (out + (1824 + P.tot))) out ans) ans.length ans) :
    Play E Q (.jz (.v 1) true :: (evH P dd ++ es)) 5 (rl (F 0) [0, s1, nrm, sz]) m rds buf := by
  refine ⟨rfl, ?_⟩
  intro v5 h5
  have h5 : v5 = out := h5.trans h64
  subst h5
  intro v6 h6
  have h6 : v6 = v5 + 832 := by rw [h6.trans (pv_wadd E v5 832 _ _)]; show (v5 + 832) % 2^256 = _; omega
  intro v7 h7
  have h7 : v7 = v5 + (1824 + P.tot) := by rw [h7.trans (pv_wadd E v5 _ _ _)]; show (v5 + (1824 + P.tot)) % 2^256 = _; omega
  refine ⟨trivial, ?_⟩
  intro m1 hm1
  have hm1 := hm1.trans (wmem82 E 64 v7 m buf)
  intro v8 _
  have hr : readMem m1 160 sz = readMem m 160 sz := by
    refine readMem_congr _ _ _ _ _ fun i _ => ?_
    rw [hm1]; unfold mstore; exact ite_eq_right (by omega)
  refine ⟨ans, (congrArg _ hr).trans hc, ?_⟩
  intro m2 hm2
  have hm2 : m2 = writeMem (mstore m 64 (v5 + (1824 + P.tot))) v5 ans := by
    rw [hm2, hm1, h7]
    show writeMem _ v5 (ans.take (832 + P.tot)) = _
    rw [List.take_of_length_le (by rw [hA.len]; omega)]
  intro v9 h9
  have h9 : v9 = 832 + P.tot := h9.trans hA.len
  intro v10 h10
  have h10 : v10 = 1 := by rw [h10.trans (pv_weq E v9 _ _ _)]; exact ite_eq_left h9
  intro v11 h11
  have h11 : v11 = 1 := by rw [h11.trans (pv_wand E v10 1 _ _), h10]; rfl
  intro v12 h12
  refine ⟨by show v12 = 0; rw [h12]; show (if v11 = 0 then 1 else 0) = 0; rw [h11]; rfl, ?_⟩
  intro v13 h13
  have h13 : v13 = d := by
    have h13 : v13 = wordAt m2 v5 := h13
    rw [h13, ← hA.wd]
    refine wordAt_congr _ _ _ _ fun i hi => ?_
    rw [hm2, writeMem_in _ _ _ _ (by rw [hA.len]; omega), Nat.zero_add]
  intro v14 h14
  refine ⟨?_, ?_⟩
  · have h14 : v14 = if v13 = 0 then 1 else 0 := h14
    cases dd with
    | true => show v14 = 0; have hd : d ≠ 0 := hd; rw [h14, h13]; exact ite_eq_right hd
    | false => show v14 ≠ 0; have hd : d = 0 := hd; rw [h14, h13, hd]; decide
  subst hm2
  exact hq _ rfl rfl rfl rfl h6

include H hI hf hbd hst hkp

/-- A wrong hint: the sampler gives 2^256 - 1. -/
theorem head1 (hd : d ≠ 0) : ∃ m' r', Run E ⟨P.p0, stv ++ T, m, rds⟩ buf ⟨P.out, P.exv nrm (2^256 - 1) ++ kpv ++ T, m', r'⟩ ans := by
  refine ⟨writeMem (mstore m 64 (out + (1824 + P.tot))) out ans, ans.length, seg (b := P.exv nrm (2^256 - 1) ++ kpv) hI hf H.h0 (by decide) hbd [0, s1, nrm, sz] hst ?_⟩
  have := play_H (s1 := s1) (nrm := nrm) h64 ho ho1 hc hA (rds := rds) (buf := buf) true hd (es := [])
    (Q := fun ρ' m' r' buf' => Sim.vals ρ' (P.ex (.v 3) (.c (2^256 - 1)) ++ kp) = P.exv nrm (2^256 - 1) ++ kpv ∧
      m' = writeMem (mstore m 64 (out + (1824 + P.tot))) out ans ∧ r' = ans.length ∧ buf' = ans) ?_
  · rw [List.append_nil] at this; exact this
  · intro ρ _ _ h3 _ _
    refine ⟨?_, rfl, rfl, rfl⟩
    show List.map _ (_ ++ _) = _
    rw [List.map_append]
    refine congr (congrArg _ ?_) (hkp ρ h3)
    exact (SP.ex_val P (.v 3) (.c (2^256 - 1)) ρ).trans (by rw [show (Sl.v 3).val ρ = nrm from h3]; rfl)

include hX hm in
/-- A right hint: the head of the loop. -/
theorem head0 (hd : d = 0) {s1r : Nat} {ci : Nat → Nat} {A : Nat → List Nat} (Z : Strm E (F 0) P.tot cand s0 A)
    (h96 : 96 ≤ s1r) (hs : s1r + 2 * P.n ≤ out) (hci : ∀ i, i < P.n → m (s1r + 2 * (P.n - 1 - i)) * 256 + m (s1r + 2 * (P.n - 1 - i) + 1) = ci i) :
    ∃ m' r', Inv E (F 0) P.tot P.n out s1r cand ci A m' (out + 31) 0 0 ∧
      Run E ⟨P.p0, stv ++ T, m, rds⟩ buf ⟨P.lp, [out + 31, out, out + 832, out + 832 + P.tot - 32, P.n, F 0, s1, x, P.n * 37748736] ++ (kpv ++ T), m', r'⟩ ans := by
  generalize hm2 : writeMem (mstore m 64 (out + (1824 + P.tot))) out ans = m2
  have len := hA.len
  have bm : ∀ a, mstore m 64 (out + (1824 + P.tot)) a < 256 := by
    intro a; unfold mstore; split
    · exact Nat.mod_lt _ (by decide)
    · exact hm a
  have b2 : ∀ a, m2 a < 256 := by rw [← hm2]; exact writeMem_byte bm hA.byt _
  have b3 : ∀ a, writeMem m2 (out + 31) [1] a < 256 := writeMem_byte b2 (by simp) _
  have in2 : ∀ i, i < 832 + P.tot → m2 (out + i) = ans.getD i 0 := fun i hi => by rw [← hm2]; exact writeMem_in _ _ _ _ (by omega)
  have lo2 : ∀ a, a < out → 96 ≤ a → m2 a = m a := by
    intro a h1 h2
    rw [← hm2, Evm2.writeMem_out _ _ _ _ (Or.inl h1)]; unfold mstore; exact ite_eq_right (by omega)
  have o3 : ∀ a, a ≠ out + 31 → writeMem m2 (out + 31) [1] a = m2 a := fun a ha =>
    Evm2.writeMem_out _ _ _ _ (by show a < out + 31 ∨ out + 31 + 1 ≤ a; omega)
  refine ⟨writeMem m2 (out + 31) [1], ans.length, ⟨b3, by omega, by omega, ?_, ?_, ?_⟩, ?_⟩
  · intro t ht
    rw [← hA.blk hd t (by omega), o3 _ (by omega), o3 _ (by omega), show out + 832 + P.tot - 2 * t - 2 = out + (832 + P.tot - 2 * t - 2) by omega,
      show out + 832 + P.tot - 2 * t - 1 = out + (832 + P.tot - 2 * t - 1) by omega, in2 _ (by omega), in2 _ (by omega)]
  · intro _
    have q : readMem (writeMem m2 (out + 31) [1]) (out + 31) 801 = 1 :: s0.take 800 := by
      refine readMem_cons _ _ 800 _ _ (writeMem_in m2 (out + 31) [1] 0 (by decide)) (by have := hA.st.1; omega) ?_
      intro i hi
      rw [o3 _ (by omega), ← hA.st.2 i hi, show out + 31 + 1 + i = out + (32 + i) by omega]
      exact in2 _ (by omega)
    rw [q, List.take_of_length_le (by have := hA.st.1; omega)]
    exact Z.c0
  · intro i hi
    rw [← hci i hi, o3 _ (by omega), o3 _ (by omega), lo2 _ (by omega) (by omega), lo2 _ (by omega) (by omega)]
  · have := play_H (s1 := s1) (nrm := nrm) h64 ho ho1 hc hA (rds := rds) (buf := buf) false hd (es := [.pu 1 [.v 5, .c 31], .wr 83 [.v 15, .c 1], .pu 1 [.v 5, .c (800 + P.tot)]])
      (Q := fun ρ' m' r' buf' => Sim.vals ρ' ([.v 15, .v 5, .v 6, .v 16, .c P.n, .v 0, .v 2, P.X 3, .c (P.n * 37748736)] ++ kp) =
        [out + 31, out, out + 832, out + 832 + P.tot - 32, P.n, F 0, s1, x, P.n * 37748736] ++ kpv ∧
        m' = writeMem m2 (out + 31) [1] ∧ r' = ans.length ∧ buf' = ans) ?_
    · have w := seg (T := T) (b := [out + 31, out, out + 832, out + 832 + P.tot - 32, P.n, F 0, s1, x, P.n * 37748736] ++ kpv)
        (m2 := writeMem m2 (out + 31) [1]) (r2 := ans.length) (buf2 := ans) hI hf H.h1 (by decide) hbd [0, s1, nrm, sz] hst this
      rw [List.append_assoc] at w
      exact w
    · intro ρ h0 h2 h3 h5 h6
      intro v15 h15
      have h15 : v15 = out + 31 := by rw [h15.trans (pv_wadd E (ρ 5) 31 _ _), h5]; show (out + 31) % 2^256 = _; omega
      refine ⟨trivial, ?_⟩
      intro m' hm'
      intro v16 h16
      have h16 : v16 = out + 832 + P.tot - 32 := by rw [h16.trans (pv_wadd E (ρ 5) _ _ _), h5]; show (out + (800 + P.tot)) % 2^256 = _; omega
      refine ⟨?_, ?_, rfl, rfl⟩
      · show List.map _ (_ ++ _) = _
        rw [List.map_append]
        refine congr (congrArg _ ?_) (hkp _ h3)
        simp only [List.map_cons, List.map_nil]
        rw [hX _ (show upd (upd ρ 15 v15) 16 v16 3 = nrm from h3), ← h15, ← h16, ← h0, ← h2, ← h6, ← h5]
        rfl
      · rw [hm', hm2]; show writeMem m2 v15 [1 % 256] = _; rw [h15]
end

end Falcon4x
