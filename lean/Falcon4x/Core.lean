/- SPDX-License-Identifier: MIT
   One verifier from the start of its arithmetic to the end of its frame, against the specification. -/
import Falcon4x.SpecA
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- What is checked on the bytecode of one verifier. st, lo: the stack and the free pointer after the arithmetic; stH: the same stack
    for the walk of the sampler; s1o: the place of s1 after the free pointer. -/
structure Kit (C : Cf) (I : Img) (P : SP) (f : Nat) (s0 : S) (t0 : Tt) (r : List Pc) (ks ps : List Nat) (st : List Falcon4x.V) (lok s1o : Nat)
    (stH kp : List Sl) (kpv : Nat → List Nat) (x : Nat → Nat) : Prop where
  cert : Cert C I P.p0 f s0 t0 r ks ps st (.p 0 lok)
  H : HWalk I P stH kp
  W : SWalk I P
  V : RWalk I P
  nf : I.nf = 1
  stv : ∀ (h : Nat) (ρ : Va), Sim.vals (rl h [ρ.n C.bad, ρ.b 0 + s1o, ρ.n C.norm, ρ.n 1]) stH = Falcon4x.vals ρ st
  kpe : ∀ ρ : Nat → Nat, Sim.vals ρ kp = kpv (ρ 3)
  xe : ∀ ρ : Nat → Nat, (P.X 3).val ρ = x (ρ 3)
  exe : ∀ u y, P.exv u y = P.exv (x u) y
  okx : ∀ u, P.okx (x u)
  n : P.n = 8 * C.M
  n0 : 2 ≤ C.n0
  n0k : C.st = true → 2 + C.M ≤ C.n0
  M0 : 0 < C.M
  ga : ∀ b r, b + B20 < 2^64 → 0 < r → r ≤ P.n → wadd (wadd (b + s1o) (wshl 1 r)) P.off = b + 32 * C.c0 + 2 * r - 32
  tot : 2 ∣ P.tot
  fit : lok + P.tot + 4096 ≤ B20
  s1 : 32 * C.c0 + 2 * P.n ≤ lok
  c0 : 3 ≤ C.c0

/-- The same for one entry point: R the return addresses under the stack, B the bound, sel the word of an accepting answer. -/
structure Tail (I : Img) (P : SP) (B : Nat) (sel : Option Nat) (rpc : Nat) (stH kq R : List Sl) (kpv : Nat → List Nat) (Rv : List Nat) : Prop where
  Y : TWalk I P B sel rpc stH kq R
  b1 : ∀ a ∈ stH ++ R, a.bd 5
  b2 : ∀ a ∈ kq ++ R, a.bd 5
  R : ∀ ρ, Sim.vals ρ R = Rv
  kq : ∀ h u y, Sim.vals (rl h [u, y]) kq = kpv u
  B : B < 2^64

def bdB (n : Nat) : Sl → Bool | .v i => Nat.blt i n | .c _ => true

theorem bd_all {n : Nat} {l : List Sl} (h : l.all (bdB n) = true) : ∀ a ∈ l, a.bd n := by
  intro a ha
  have := List.all_eq_true.mp h a ha
  cases a with
  | v i => exact Nat.blt_eq.mp this
  | c k => trivial

/-- The word of an accepting answer: a constant of the code, or the selector of the calldata. -/
def okW (E : Env3) : Option Nat → Nat
  | some s => wand s FAILW
  | none => wand (wand (cdword E.toEnv.cd 0) FAILW) FAILW

/-- The fields that the verifier accepts. -/
def Fields (C : Cf) (cd : Nat → UInt8) (sp kp : Nat) : Prop :=
  (∀ i, i < 8 * C.M → sF cd sp i ≠ 0) ∧ (C.st = false → ∀ i, i < 8 * C.M → kF cd kp i ≤ 12288)

/-- The words of the key are the transform of h; for the stored key, with the products by the zetas. -/
structure KeyOf (C : Cf) (E : Env3) (ρ : Va) (h : Nat → Int) : Prop where
  le : ∀ i, i < 8 * C.M → kL C.st E ρ 0 i ≤ 12288 ∧ kL C.st E ρ 1 i ≤ 12288
  k0 : ∀ w v, w < C.M → v < 8 → Mq (kL C.st E ρ 0 (kix w v)) (ss C.M fun l => (C.zs.getD w 0 : Int) ^ l * h (8 * l + v))
  k1 : C.st = true → ∀ w v, w < C.M → v < 8 → Mq (kL C.st E ρ 1 (kix w v)) (C.zs.getD w 0 * kL C.st E ρ 0 (kix w v))

section
variable {C : Cf} {I : Img} {P : SP} {f : Nat} {s0 : S} {t0 : Tt} {r : List Pc} {ks ps : List Nat} {st : List Falcon4x.V} {lok s1o : Nat}
  {stH kp : List Sl} {kpv : Nat → List Nat} {x : Nat → Nat} (K : Kit C I P f s0 t0 r ks ps st lok s1o stH kp kpv x)
  {B : Nat} {sel : Option Nat} {rpc : Nat} {kq R : List Sl} {Rv : List Nat} (Y : Tail I P B sel rpc stH kq R kpv Rv)
  {E : Env3} {ρ0 : Va} (hB : Bas E ρ0) (hI : ∀ F : Nat → Nat, F 0 = ρ0.n 0 → I.Ok F E)
  {T : List Nat} {m0 mem : Nat → Nat} {rds : Nat} {buf : List Nat} (hr : rds < 2^256)
  (hR : ∀ ρ : Va, ρ.b = ρ0.b → (∀ i, i < C.n0 → ρ.n i = ρ0.n i) → Rel ρ m0 s0 mem ∧ Falcon4x.vals ρ s0.st = Falcon4x.vals ρ0 s0.st)
include K Y hB hI hr hR

theorem Kit.bad (hF : ¬ Fields C E.toEnv.cd (ρ0.b 1) (ρ0.b 2)) :
    RunEnd E ⟨s0.pc, Falcon4x.vals ρ0 s0.st ++ (Rv ++ T), mem, rds⟩ buf (.ret (w32 FAILW)) := by
  obtain ⟨ρ, b1, b2, b3, mem', m, q, -, -, -, -, -, a, -⟩ := K.cert.run (T := Rv ++ T) (buf := buf) hB
    (fun ρ h => hI ρ.n (h 0 (by have := K.n0; omega))) hr hR
  have hh : ρ.n 0 = ρ0.n 0 := b2 0 (by have := K.n0; omega)
  refine run_end q ?_
  rw [← K.stv (ρ.n 0) ρ, ← List.append_assoc]
  refine rest_bad Y.Y (hI ρ.n hh) K.nf Y.b1 rfl Y.R fun h => hF ?_
  have := a.mp h
  rw [b1] at this
  exact this

variable (h160 : 160 + ρ0.n 1 ≤ ρ0.b 0) {cand : Nat → Nat} {a0 ans : List Nat} {d : Nat}
  (hc : E.toEnv.call (ρ0.n 0) (readMem m0 160 (ρ0.n 1)) = some ans) (hA : HAns P.tot cand a0 ans d)
  (hF : Fields C E.toEnv.cd (ρ0.b 1) (ρ0.b 2))
include h160 hc hA hF

theorem Kit.hint (hd : d ≠ 0) :
    RunEnd E ⟨s0.pc, Falcon4x.vals ρ0 s0.st ++ (Rv ++ T), mem, rds⟩ buf (.ret (w32 FAILW)) := by
  obtain ⟨ρ, b1, b2, b3, mem', m, q, -, q2, q3, q4, q5, a, -⟩ := K.cert.run (T := Rv ++ T) (buf := buf) hB
    (fun ρ h => hI ρ.n (h 0 (by have := K.n0; omega))) hr hR
  have hh : ρ.n 0 = ρ0.n 0 := b2 0 (by have := K.n0; omega)
  have h1 : ρ.n 1 = ρ0.n 1 := b2 1 (by have := K.n0; omega)
  have hb := a.mpr (by rw [b1]; exact hF)
  have hm := hB.b 0
  have hfit := K.fit
  have hnn : ρ.n C.norm < 2^64 := by
    have : C.M ≤ 128 := K.cert.M.1
    omega
  refine run_end q ?_
  rw [← K.stv (ρ.n 0) ρ, ← List.append_assoc]
  rw [h1]
  exact rest_hint K.H Y.Y (hI ρ.n hh) K.nf Y.b1 Y.b2 rfl (fun ρ' e => by rw [K.kpe, e]) Y.R (fun y => Y.kq _ _ y) (K.exe _) Y.B hnn (s := okW E sel)
    (by cases sel <;> rfl) hb q3 q2 (by show ρ.b 0 + lok + _ + _ < _; rw [b1]; omega) (by show _ ≤ ρ.b 0 + lok; rw [b1]; omega)
    (by rw [hh, ← hc]; congr 1; exact readMem_congr _ _ _ _ _ fun i hi => q4 _ (by rw [b1]; omega) (by omega)) hA hd

theorem Kit.ok (hd : d = 0) {A : Nat → List Nat} (Z : Strm E (ρ0.n 0) P.tot cand a0 A) {h : Nat → Int} (hK : KeyOf C E ρ0 h)
    {c' : Nat → Nat} (hp : IsPt cand P.n c') {c : Nat → Int} (hcc : ∀ i, i < P.n → Mq (c' i) (c i)) [Decidable (Spec.norm2 P.n c h (s2 E.toEnv.cd (ρ0.b 1)) ≤ B)] :
    (Enough cand P.n ((P.tot + 816) / 32) → RunEnd E ⟨s0.pc, Falcon4x.vals ρ0 s0.st ++ (Rv ++ T), mem, rds⟩ buf
      (.ret (w32 (if Spec.norm2 P.n c h (s2 E.toEnv.cd (ρ0.b 1)) ≤ B then okW E sel else FAILW)))) ∧
    (¬ Enough cand P.n ((P.tot + 816) / 32) → RunEnd E ⟨s0.pc, Falcon4x.vals ρ0 s0.st ++ (Rv ++ T), mem, rds⟩ buf (.rev [])) := by
  obtain ⟨ρ, b1, b2, b3, mem', m, q, qm, q2, q3, q4, q5, a, qs⟩ := K.cert.run (T := Rv ++ T) (buf := buf) hB
    (fun ρ h => hI ρ.n (h 0 (by have := K.n0; omega))) hr hR
  have hh : ρ.n 0 = ρ0.n 0 := b2 0 (by have := K.n0; omega)
  have h1 : ρ.n 1 = ρ0.n 1 := b2 1 (by have := K.n0; omega)
  have hb := a.mpr (by rw [b1]; exact hF)
  have hm := hB.b 0
  have hfit := K.fit
  have hM := K.cert.M
  have hs1 := K.s1
  have hn := K.n
  have hc0 := K.c0
  have hnn : ρ.n C.norm < 2^64 := by omega
  -- the key does not change
  have kl : ∀ e i, e < 2 → i < 8 * C.M → kL C.st E ρ e i = kL C.st E ρ0 e i := by
    intro e i he hi
    unfold kL
    cases hst : C.st with
    | false => simp only [Bool.false_eq_true, if_false, b1]
    | true => simp only [ite_true]; rw [b2 _ ?_]; have := K.n0k hst; omega
  have kx : ∀ w v, w < C.M → v < 8 → kix w v < 8 * C.M := fun w v h1 h2 => by unfold kix; omega
  have key := qs (fun i hi => by rw [kl 0 i (by decide) hi, kl 1 i (by decide) hi]; exact hK.le i hi) h
    (fun w v hw hv => by rw [kl 0 _ (by decide) (kx w v hw hv)]; exact hK.k0 w v hw hv)
    (fun hst w v hw hv => by rw [kl 0 _ (by decide) (kx w v hw hv), kl 1 _ (by decide) (kx w v hw hv)]; exact hK.k1 hst w v hw hv)
  -- the coefficients of s1 in memory
  let ci : Nat → Nat := fun i => mem' (ρ0.b 0 + 32 * C.c0 + 2 * (P.n - 1 - i)) * 256 + mem' (ρ0.b 0 + 32 * C.c0 + 2 * (P.n - 1 - i) + 1)
  have hci : ∀ i, i < P.n → ci i ≤ 24578 ∧ Mq (ci i) (- negc P.n (s2 E.toEnv.cd (ρ0.b 1)) h i) := by
    intro i hi
    obtain ⟨v, v1, v2, v3⟩ := key i (by omega)
    have e := (qm _ v v1).1
    have g := lane_bytes mem' q3 (ρ.b 0 + 32 * (C.c0 + (C.M / 2 - 1 - i / 16))) (i % 16) (Nat.mod_lt _ (by decide))
    rw [e] at g
    have g' : v / 2^(16 * (i % 16)) % 2^16 = ci i := by
      refine g.trans ?_
      show _ = mem' _ * 256 + mem' _
      rw [b1]
      congr 2
      · congr 1; omega
      · omega
    rw [g'] at v2 v3
    rw [b1] at v3
    rw [hn]
    exact ⟨v2, v3⟩
  have G := rest_ok K.H K.W K.V Y.Y (hI ρ.n hh) K.nf Y.b1 Y.b2 rfl (fun ρ' e => by rw [K.kpe, e]) Y.R (fun y => Y.kq _ _ y) (fun ρ' e => by rw [K.xe, e]) (K.exe _) (K.okx _)
    (T := T) (rds := rds) (buf := buf) (m := mem') (sz := ρ.n 1) (s1 := ρ.b 0 + s1o)
    Y.B hnn (s := okW E sel)
    (by cases sel <;> rfl) hb q3 q2 (by show ρ.b 0 + lok + _ + _ < _; rw [b1]; omega) (by show _ ≤ ρ.b 0 + lok; rw [b1]; omega)
    (by rw [hh, h1, ← hc]; congr 1; exact readMem_congr _ _ _ _ _ fun i hi => q4 _ (by rw [b1]; omega) (by omega)) hA hd (by rw [hh]; exact Z)
    (s1r := ρ0.b 0 + 32 * C.c0) (ci := ci)
    (by omega) (by show _ ≤ ρ.b 0 + lok; rw [b1]; omega) (fun i _ => rfl) K.tot (by rw [b1]; exact fun r r0 r1 => K.ga _ r hm r0 r1)
    (fun i hi => (hci i hi).1) (by have := K.M0; omega) (by omega) hp
  have g : ∀ {o : Res}, RunEnd E ⟨P.p0, Sim.vals (rl (ρ.n 0) [ρ.n C.bad, ρ.b 0 + s1o, ρ.n C.norm, ρ.n 1]) stH ++ Rv ++ T, mem', rds⟩ buf o →
      RunEnd E ⟨s0.pc, Falcon4x.vals ρ0 s0.st ++ (Rv ++ T), mem, rds⟩ buf o := by
    intro o h
    refine run_end q ?_
    rw [← K.stv (ρ.n 0) ρ, ← List.append_assoc]
    exact h
  refine ⟨fun hE => ?_, fun hE => g (G.2 hE)⟩
  rw [← ansW_eq B _ _ _ P.n c h (s2 E.toEnv.cd (ρ0.b 1)) (s2_sum P.n _ _ _ (by rw [hn, ← b1]; exact q5)) (s1_sum P.n c' ci c h _ hcc fun i hi => (hci i hi).2)]
  exact g (G.1 hE)
end

end Falcon4x
