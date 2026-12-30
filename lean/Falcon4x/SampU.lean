/- SPDX-License-Identifier: MIT
   From the end of the arithmetic to the end of the frame. -/
import Falcon4x.SampS
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The code that reverts, at P.rev. -/
structure RWalk (I : Img) (P : SP) : Prop where
  w : walk I (P.rev + 3) 400 P.rev [] 5 [] = some ([], P.rev + 3, [.c 0, .c 0])
  c : isEf I (P.rev + 3) 0xfd = true

theorem rev_run {I : Img} {P : SP} (Y : RWalk I P) {F : Nat → Nat} {E : Env3} (hI : I.Ok F E) (hf : I.nf = 1) {T : List Nat} {m : Nat → Nat} {r : Nat}
    {buf : List Nat} : RunEnd E ⟨P.rev, T, m, r⟩ buf (.rev []) := by
  have h := seg (T := T) (a := []) (b := [0, 0]) (m := m) (r := r) (buf := buf) hI hf Y.w (by decide) (by simp) [] rfl ⟨rfl, rfl, rfl, rfl⟩
  have c := MLDSA.KS.H4.Sim.mv1_sound I F E hI (P.rev + 3) [] F (fun _ _ => rfl) T m r 0 buf
  have c : E.toEnv.code (P.rev + 3) = 0xfd := by
    have hc := Y.c
    unfold isEf at hc
    split at hc
    · rename_i x h; rw [h] at c; exact c.trans (Nat.eq_of_beq_eq_true hc)
    · cases hc
  intro g
  obtain ⟨g1, h⟩ := h g
  obtain ⟨g2, e⟩ := step_rev E _ c 0 0 T m r g1 buf
  exact ⟨g2, buf, reach4_trans h (reach4_step e)⟩

/-- n accepted candidates in the first k words of 16. -/
def Enough (cand : Nat → Nat) (n k : Nat) : Prop := n ≤ (accd cand k).length

theorem accd_prefix (cand : Nat → Nat) (k : Nat) : ∀ j, ∃ l, accd cand (k + j) = accd cand k ++ l
  | 0 => ⟨[], by simp⟩
  | j + 1 => by
    obtain ⟨l, h⟩ := accd_prefix cand k j
    exact ⟨_, by rw [← Nat.add_assoc, accd_succ, h, List.append_assoc]⟩

/-- Coefficient i of the point: the accepted candidate number i. -/
def IsPt (cand : Nat → Nat) (n : Nat) (c : Nat → Nat) : Prop := ∀ k, Enough cand n k → ∀ i, i < n → (accd cand k).getD i 0 = c i

section
variable {I : Img} {P : SP} {st kp kq R : List Sl} (H : HWalk I P st kp) (W : SWalk I P) (V : RWalk I P)
  {B rpc : Nat} {sel : Option Nat} (Y : TWalk I P B sel rpc st kq R)
  {F : Nat → Nat} {E : Env3} (hI : I.Ok F E) (hf : I.nf = 1) {b s1 x nrm sz out : Nat}
  (hst : ∀ a ∈ st ++ R, a.bd 5) (hkq : ∀ a ∈ kq ++ R, a.bd 5)
  {stv kpv Rv : List Nat} (h1 : Sim.vals (rl (F 0) [b, s1, nrm, sz]) st = stv) (h2 : ∀ ρ : Nat → Nat, ρ 3 = nrm → Sim.vals ρ kp = kpv)
  (h3 : ∀ ρ, Sim.vals ρ R = Rv) (h4 : ∀ y, Sim.vals (rl (F 0) [nrm, y]) kq = kpv)
  (hX : ∀ ρ : Nat → Nat, ρ 3 = nrm → (P.X 3).val ρ = x) (hE : ∀ y, P.exv nrm y = P.exv x y) (hx : P.okx x)
  {T : List Nat} {m : Nat → Nat} {rds : Nat} {buf : List Nat}
  (hB : B < 2^64) (hn : nrm < 2^64) {s : Nat}
  (hs : match sel with | some s' => wand s' FAILW = s | none => wand (wand (cdword E.toEnv.cd 0) FAILW) FAILW = s)

include Y hI hf hst h1 h3 in
/-- A field out of range: refused without a call of the helper. -/
theorem rest_bad (hb : b ≠ 0) : RunEnd E ⟨P.p0, stv ++ Rv ++ T, m, rds⟩ buf (.ret (w32 FAILW)) :=
  bad_run Y hI hf (l := [b, s1, nrm, sz]) hb hst (by show List.map _ (_ ++ _) = _; rw [List.map_append]; exact congr (congrArg _ h1) (h3 _))

variable (hb : b = 0) (hm : ∀ a, m a < 256) (h64 : wordAt m 64 = out) (ho : out + P.tot + 4096 < 2^64) (ho1 : 160 + sz ≤ out)
  {cand : Nat → Nat} {s0 ans : List Nat} {d : Nat} (hc : E.toEnv.call (F 0) (readMem m 160 sz) = some ans) (hA : HAns P.tot cand s0 ans d)

include H Y hI hf hst h1 h3 h2 h4 hkq hE hB hn hs hb hm h64 ho ho1 hc hA in
theorem rest_hint (hd : d ≠ 0) : RunEnd E ⟨P.p0, stv ++ Rv ++ T, m, rds⟩ buf (.ret (w32 FAILW)) := by
  subst hb
  obtain ⟨m', r', q⟩ := head1 (T := Rv ++ T) (rds := rds) (buf := buf) H hI hf (fun a ha => hst a (by simp [ha])) h1 h2 h64 ho ho1 hc hA hd
  have t := tail_run Y hI hf (x := nrm) (y := 2^256 - 1) (Rv := kpv ++ Rv) hB hn hkq
    (by show List.map _ (_ ++ _) = _; rw [List.map_append]; exact congr (congrArg _ (h4 _)) (h3 _)) hs (T := T) (m := m') (rds := r') (buf := ans)
  rw [show ansW B nrm (2^256 - 1) s = FAILW from ite_eq_right (by omega)] at t
  rw [List.append_assoc]
  refine run_end q ?_
  rw [List.append_assoc]; rw [List.append_assoc, List.append_assoc] at t; exact t

include H W V Y hI hf hst h1 h3 h2 h4 hkq hX hE hx hB hn hs hb hm h64 ho ho1 hc hA in
theorem rest_ok (hd : d = 0) {s1r : Nat} {ci : Nat → Nat} {A : Nat → List Nat} (Z : Strm E (F 0) P.tot cand s0 A)
    (h96 : 96 ≤ s1r) (hsr : s1r + 2 * P.n ≤ out) (hc1 : ∀ i, i < P.n → m (s1r + 2 * (P.n - 1 - i)) * 256 + m (s1r + 2 * (P.n - 1 - i) + 1) = ci i)
    (ht : 2 ∣ P.tot) (hga : ∀ r, 0 < r → r ≤ P.n → wadd (wadd s1 (wshl 1 r)) P.off = s1r + 2 * r - 32) (hci : ∀ i, i < P.n → ci i ≤ 24578)
    (hn0 : 0 < P.n) (hn1 : P.n ≤ 1024) {c : Nat → Nat} (hp : IsPt cand P.n c) :
    (Enough cand P.n ((P.tot + 816) / 32) →
      RunEnd E ⟨P.p0, stv ++ Rv ++ T, m, rds⟩ buf (.ret (w32 (ansW B nrm (P.n * 37748736 - rsum (fun i => cen (c i) (ci i)) P.n) s)))) ∧
    (¬ Enough cand P.n ((P.tot + 816) / 32) → RunEnd E ⟨P.p0, stv ++ Rv ++ T, m, rds⟩ buf (.rev [])) := by
  subst hb
  obtain ⟨m', r', V0, q⟩ := head0 (T := Rv ++ T) (rds := rds) (buf := buf) H hI hf (fun a ha => hst a (by simp [ha])) h1 h2 hX hm h64 ho ho1 hc hA hd Z h96 hsr hc1
  have e0 : accd cand 0 = [] := rfl
  have g := samp_run W hI hf hx (T := kpv ++ (Rv ++ T)) Z hsr (by omega) ht ho hga hci hn1 (P.tot + 816) 0 0 m' (out + 31) r' ans (by omega) V0 (by rw [e0]; exact hn0)
  rw [List.append_assoc]
  simp only [e0, List.length_nil, Nat.sub_zero, Nat.mul_zero, Nat.zero_add, Nat.mul_one] at g
  rcases g with ⟨k, a1, a2, m2, r2, b2, w⟩ | ⟨k, a1, a2, l, m2, r2, b2, w⟩
  · have en : Enough cand P.n (k + 1) := a1
    have en' : Enough cand P.n ((P.tot + 816) / 32) := by
      obtain ⟨l, hl⟩ := accd_prefix cand (k + 1) ((P.tot + 816) / 32 - (k + 1))
      rw [show k + 1 + ((P.tot + 816) / 32 - (k + 1)) = (P.tot + 816) / 32 by omega] at hl
      unfold Enough at en ⊢
      rw [hl, List.length_append]; omega
    refine ⟨fun _ => ?_, fun h => absurd en' h⟩
    have es : ssum (accd cand (k + 1)) ci P.n = rsum (fun i => cen (c i) (ci i)) P.n := by
      unfold ssum
      exact rsum_congr _ fun i hi => by simp only [hp _ en i hi]
    rw [es, ← hE] at w
    have t := tail_run Y hI hf (x := nrm) (y := P.n * 37748736 - rsum (fun i => cen (c i) (ci i)) P.n) (Rv := kpv ++ Rv) hB hn hkq
      (by show List.map _ (_ ++ _) = _; rw [List.map_append]; exact congr (congrArg _ (h4 _)) (h3 _)) hs (T := T) (m := m2) (rds := r2) (buf := b2)
    refine run_end q (run_end w ?_)
    rw [List.append_assoc, List.append_assoc] at t; exact t
  · refine ⟨fun h => absurd h ?_, fun _ => run_end q (run_end w (rev_run V hI hf))⟩
    intro h
    obtain ⟨l, hl⟩ := accd_prefix cand ((P.tot + 816) / 32) (k - (P.tot + 816) / 32)
    rw [show (P.tot + 816) / 32 + (k - (P.tot + 816) / 32) = k by omega] at hl
    unfold Enough at h
    rw [hl, List.length_append] at a1; omega
end

end Falcon4x
