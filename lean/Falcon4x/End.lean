/- SPDX-License-Identifier: MIT
   From the start of the arithmetic to the answer, with the answers of the helper: the verifier against the specification. -/
import Falcon4x.Core
import Falcon4x.HLink
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

theorem accd_agree (cand : Nat → Nat) (n a b i : Nat) (ha : Enough cand n a) (hb : Enough cand n b) (hi : i < n) :
    (accd cand a).getD i 0 = (accd cand b).getD i 0 := by
  have key : ∀ a b, a ≤ b → Enough cand n a → (accd cand a).getD i 0 = (accd cand b).getD i 0 := by
    intro a b hab ha
    obtain ⟨l, h⟩ := accd_prefix cand a (b - a)
    rw [show a + (b - a) = b by omega] at h
    have : i < (accd cand a).length := Nat.lt_of_lt_of_le hi ha
    rw [h, List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_append_left this]
  rcases Nat.le_total a b with h | h
  · exact key a b h ha
  · exact (key b a h hb).symm

theorem pt_exists (cand : Nat → Nat) (n : Nat) : ∃ c, IsPt cand n c := by
  by_cases h : ∃ k, Enough cand n k
  · obtain ⟨k, hk⟩ := h
    exact ⟨fun i => (accd cand k).getD i 0, fun j hj i hi => accd_agree cand n j k i hj hk hi⟩
  · exact ⟨fun _ => 0, fun j hj => absurd ⟨j, hj⟩ h⟩

theorem kept_accd' (s : Nat → Nat) (k : Nat) : Spec.kept s (16 * k) = (accd (Spec.cand s) k).map (· % 12289) :=
  kept_accd s (Spec.cand s) (16 * k) k (fun _ _ => rfl) (Nat.le_refl _)

/-- The point of a stream that has enough candidates. -/
theorem pt_h2p (s : Nat → Nat) (n k : Nat) (hE : Enough (Spec.cand s) n k) (c' : Nat → Nat) (hp : IsPt (Spec.cand s) n c') :
    Spec.HashToPoint s n fun i => ((c' i % 12289 : Nat) : Int) := by
  refine ⟨16 * k, by rw [kept_accd', List.length_map]; exact hE, fun i hi => ?_⟩
  have : i < (accd (Spec.cand s) k).length := Nat.lt_of_lt_of_le hi hE
  show ((c' i % 12289 : Nat) : Int) = _
  rw [kept_accd', ← hp k hE i hi, List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_eq_getElem this]
  rfl

theorem norm2_congr (n : Nat) (c c' h s : Nat → Int) (hc : ∀ i, i < n → c i = c' i) : Spec.norm2 n c h s = Spec.norm2 n c' h s := by
  unfold Spec.norm2
  congr 1
  apply ss_eq
  intro i hi
  unfold Spec.s1
  rw [hc i hi]

/-- The candidates that the contract draws, 16 at a time, over 4 L + 6 blocks, hold the n coefficients. False with a probability
    below 2^-100: the contract then reverts. -/
def Drawn (n L : Nat) (T : List Nat) : Prop := n ≤ (Spec.kept (Spec.xof T) (16 * ((544 * L + 816) / 32))).length

/-- What the signature must be: s2 the fields of 12 bits, H the hint, T the salt and the message. -/
structure Accept (n L : Nat) (T H : List Nat) (F : Prop) (h s2 : Nat → Int) : Prop where
  fields : F
  hint : H = hintF L T
  verify : Spec.Verify n (Spec.xof T) h s2

open Classical in
/-- The answer of a verifier. -/
noncomputable def answer (ok : Nat) (P : Prop) : List Nat := w32 (if P then ok else FAILW)

section
variable {C : Cf} {I : Img} {P : SP} {f : Nat} {s0 : S} {t0 : Tt} {r : List Pc} {ks ps : List Nat} {st : List Falcon4x.V} {lok s1o : Nat}
  {stH kp : List Sl} {kpv : Nat → List Nat} {x : Nat → Nat} (K : Kit C I P f s0 t0 r ks ps st lok s1o stH kp kpv x)
  {B : Nat} {sel : Option Nat} {rpc : Nat} {kq R : List Sl} {Rv : List Nat} (Y : Tail I P B sel rpc stH kq R kpv Rv)
  {E : Env3} {ρ0 : Va} (hB : Bas E ρ0) (hI : ∀ F : Nat → Nat, F 0 = ρ0.n 0 → I.Ok F E)
  {Tl : List Nat} {m0 mem : Nat → Nat} {rds : Nat} {buf : List Nat} (hr : rds < 2^256)
  (hR : ∀ ρ : Va, ρ.b = ρ0.b → (∀ i, i < C.n0 → ρ.n i = ρ0.n i) → Rel ρ m0 s0 mem ∧ Falcon4x.vals ρ s0.st = Falcon4x.vals ρ0 s0.st)
  (h160 : 160 + ρ0.n 1 ≤ ρ0.b 0)
  (HE : HAll E (ρ0.n 0)) {L : Nat} (hL : L = 2 ∨ L = 4) (htot : P.tot = 544 * L) (hBd : (B : Int) = Spec.bound P.n)
  {H T : List Nat} (hH : H.length = 600) (hHb : ∀ v ∈ H, v < 256) (hTb : ∀ v ∈ T, v < 256) (hT : T.length < 128)
  (hio : readMem m0 160 (ρ0.n 1) = (16 + L) :: H ++ T)
  {h : Nat → Int} (hK : Fields C E.toEnv.cd (ρ0.b 1) (ρ0.b 2) → KeyOf C E ρ0 h)
include K Y hB hI hr hR h160 HE hL htot hBd hH hHb hTb hT hio hK

theorem end_run :
    ((Fields C E.toEnv.cd (ρ0.b 1) (ρ0.b 2) → H = hintF L T → Drawn P.n L T) →
      RunEnd E ⟨s0.pc, Falcon4x.vals ρ0 s0.st ++ (Rv ++ Tl), mem, rds⟩ buf
        (.ret (answer (okW E sel) (Accept P.n L T H (Fields C E.toEnv.cd (ρ0.b 1) (ρ0.b 2)) h (s2 E.toEnv.cd (ρ0.b 1)))))) ∧
    (Fields C E.toEnv.cd (ρ0.b 1) (ρ0.b 2) → H = hintF L T → ¬ Drawn P.n L T →
      RunEnd E ⟨s0.pc, Falcon4x.vals ρ0 s0.st ++ (Rv ++ Tl), mem, rds⟩ buf (.rev [])) := by
  by_cases hF : Fields C E.toEnv.cd (ρ0.b 1) (ρ0.b 2)
  · obtain ⟨ans, d, a0, A, c1, c2, c3, c4⟩ := helper_ans HE L hL H T hH hHb hTb hT
    rw [← hio] at c1
    rw [← htot] at c2 c4
    by_cases hd : d = 0
    · obtain ⟨c', hp⟩ := pt_exists (Spec.cand (Spec.xof T)) P.n
      have hh := c3.mp hd
      have dr : Drawn P.n L T ↔ Enough (Spec.cand (Spec.xof T)) P.n ((P.tot + 816) / 32) := by
        unfold Drawn Enough; rw [kept_accd', List.length_map, htot]
      letI := Classical.propDecidable (Spec.norm2 P.n (fun i => ((c' i % 12289 : Nat) : Int)) h (s2 E.toEnv.cd (ρ0.b 1)) ≤ B)
      have G := Kit.ok K Y hB hI (T := Tl) (buf := buf) hr hR h160 c1 c2 hF hd (c4 hd) (hK hF) hp (c := fun i => ((c' i % 12289 : Nat) : Int))
        (fun i _ => ⟨(c' i / 12289 : Nat), by omega⟩)
      refine ⟨fun hw => ?_, fun _ _ hn => G.2 fun e => hn (dr.mpr e)⟩
      have hE := dr.mp (hw hF hh)
      have g := G.1 hE
      have hpt := pt_h2p _ _ _ hE c' hp
      have e : Accept P.n L T H (Fields C E.toEnv.cd (ρ0.b 1) (ρ0.b 2)) h (s2 E.toEnv.cd (ρ0.b 1)) ↔
          Spec.norm2 P.n (fun i => ((c' i % 12289 : Nat) : Int)) h (s2 E.toEnv.cd (ρ0.b 1)) ≤ B := by
        rw [hBd]
        constructor
        · rintro ⟨_, _, c, a, b⟩
          rwa [norm2_congr _ _ c _ _ (h2p_unique hpt a)]
        · intro b; exact ⟨hF, hh, _, hpt, b⟩
      unfold answer
      by_cases hb : Spec.norm2 P.n (fun i => ((c' i % 12289 : Nat) : Int)) h (s2 E.toEnv.cd (ρ0.b 1)) ≤ B
      · rw [if_pos hb] at g; rw [if_pos (e.mpr hb)]; exact g
      · rw [if_neg hb] at g; rw [if_neg (fun h => hb (e.mp h))]; exact g
    · have hn : H ≠ hintF L T := fun h => hd (c3.mpr h)
      refine ⟨fun _ => ?_, fun _ h => absurd h hn⟩
      unfold answer
      rw [if_neg (fun h => hn h.hint)]
      exact Kit.hint K Y hB hI hr hR h160 c1 c2 hF hd
  · refine ⟨fun _ => ?_, fun h => absurd h hF⟩
    unfold answer
    rw [if_neg (fun h => hF h.fields)]
    exact Kit.bad K Y hB hI hr hR hF
end

end Falcon4x
