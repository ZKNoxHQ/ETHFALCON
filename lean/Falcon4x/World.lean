/- SPDX-License-Identifier: MIT
   The four verifiers from the first instruction to the answer. -/
import Falcon4x.End
import Falcon4x.Front
import Falcon4x.Start
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- What a verifier answers. sd, kd: the place of the signature and of the key in the calldata (for the stored key, kd is not used);
    msg: the message; ok: the word of an accepted signature; Fl: the fields of the key and of s2 are in their ranges. -/
structure Answers (E : Env3) (n L o sd : Nat) (msg : List Nat) (ok : Nat) (Fl : Prop) (h : Nat → Int) : Prop where
  /-- It returns `ok` if and only if the signature is accepted, and FAIL if not. -/
  ret : (Fl → cdL E (sd + o) 600 = hintF L (cdL E sd 40 ++ msg) → Drawn n L (cdL E sd 40 ++ msg)) →
    RunEnd E ⟨0, [], fun _ => 0, 0⟩ [] (.ret (answer ok (Accept n L (cdL E sd 40 ++ msg) (cdL E (sd + o) 600) Fl h (s2 E.toEnv.cd sd))))
  /-- It reverts when the blocks that it draws do not hold the n coefficients. -/
  rev : Fl → cdL E (sd + o) 600 = hintF L (cdL E sd 40 ++ msg) → ¬ Drawn n L (cdL E sd 40 ++ msg) → RunEnd E ⟨0, [], fun _ => 0, 0⟩ [] (.rev [])

/-- What is checked on the bytecode of one verifier: the arithmetic, the sampler, the two ends, the two entries. n: 0, or the
    length of the stored key. -/
structure Ver (C : Cf) (I : Img) (P : SP) (B L KL SL o n : Nat) (s0 : S) (v1 v2 : List Sl) : Prop where
  ex : ∃ f t0 r ks ps st lok s1o stH kp kpv x, Kit C I P f s0 t0 r ks ps st lok s1o stH kp kpv x ∧
    (∃ rpc kq R Rv, Tail I P B (some (0x24ad318 * 2^224)) rpc stH kq R kpv Rv ∧ ∀ ρ : Nat → Nat, Sim.vals ρ v1 = Rv ++ [ρ 5]) ∧
    (∃ rpc kq R Rv, Tail I P B none rpc stH kq R kpv Rv ∧ ∀ ρ : Nat → Nat, Sim.vals ρ v2 = Rv)
  hL : L = 2 ∨ L = 4
  tot : P.tot = 544 * L
  bd : (B : Int) = Spec.bound P.n
  SL : SL = o + 600
  o : 40 ≤ o ∧ o < 2^16

/-- The start of the arithmetic, key in the calldata. -/
structure StW (C : Cf) (s0 : S) (s1 s2 v1 v2 : List Sl) : Prop where
  n0 : 2 ≤ C.n0
  m : s0.m = .l
  lo : s0.lo = .p 0 0
  r1 : ∀ (ρ : Nat → Nat) (r : Va), ρ 20 = r.b 2 → ρ 33 = r.b 1 → ρ 47 = 160 → ρ 46 = r.n 1 → Sim.vals ρ s1 = Falcon4x.vals r s0.st ++ Sim.vals ρ v1
  r2 : ∀ (ρ : Nat → Nat) (r : Va), ρ 23 = r.b 2 → ρ 49 = r.b 1 → ρ 64 = 160 → ρ 63 = r.n 1 → Sim.vals ρ s2 = Falcon4x.vals r s0.st ++ Sim.vals ρ v2
  bd : ∀ r : Va, (∀ j, r.b j < 2^64) → r.n 1 < 2^256 → ∀ v ∈ s0.st, v.val r < 2^256
  cg : ∀ r r' : Va, r.b = r'.b → r.n 1 = r'.n 1 → Falcon4x.vals r s0.st = Falcon4x.vals r' s0.st

/-- The abstract values at the start. -/
def va (fp sd kd a len : Nat) (w : Nat → Nat) : Va :=
  ⟨fun i => match i with | 0 => a | 1 => len | i + 2 => w i, fun j => match j with | 0 => fp | 1 => sd | _ => kd⟩

theorem okW_1 (E : Env3) : okW E (some (0x24ad318 * 2^224)) = 0x24ad318 * 2^224 := by
  show wand (0x24ad318 * 2^224) FAILW = _; decide
theorem okW_2 {E : Env3} (X : Frm E 0xde8f50a1) : okW E none = 0xde8f50a1 * 2^224 := by
  show wand (wand (cdword E.toEnv.cd 0) FAILW) FAILW = _
  have h := X.sel
  have hw := Dec.cdword_lt E.toEnv.cd 0
  generalize cdword E.toEnv.cd 0 = w at *
  rw [wshr, if_pos (by decide)] at h
  have e : FAILW = (2^32 - 1) * 2^224 := by decide
  have key : wand w FAILW = w / 2^224 * 2^224 := by
    show w &&& FAILW = _
    rw [e]
    apply Nat.eq_of_testBit_eq
    intro i
    rw [Nat.testBit_and, Nat.testBit_mul_two_pow, Nat.testBit_mul_two_pow, Nat.testBit_two_pow_sub_one, Nat.testBit_div_two_pow]
    by_cases h5 : 224 ≤ i
    · rw [show i - 224 + 224 = i by omega]
      by_cases h2 : i - 224 < 32
      · simp [h5, h2]
      · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hw (Nat.pow_le_pow_right (by decide) (by omega)))]; simp
    · simp [h5]
  rw [key, h]; decide

section wire
variable {C : Cf} {I : Img} {P : SP} {B L KL SL o q e : Nat} {s0 : S} {s1 s2 v1 v2 : List Sl}
  (V : Ver C I P B L KL SL o 0 s0 v1 v2) (W : FWalk I KL SL (16 + L) o 0 q e s1 s2) (Z : StW C s0 s1 s2 v1 v2) (hq : s0.pc = q)
  {E : Env3} {F : Nat → Nat} (hI : ∀ G : Nat → Nat, G 0 = F 0 → I.Ok G E) (hf : I.nf = 1) (hF : F 0 < 2^256) (HE : HAll E (F 0))
include V W Z hq hI hf hF HE

theorem wire_core {fp sd kd : Nat} {msg : List Nat} {sel : Nat} (X : Frm E sel) (h1 : 801 + msg.length ≤ fp) (h2 : fp < 2^33) (hs : sd < 2^33) (hk : kd < 2^33) (hml : msg.length ≤ 87)
    (hmb : ∀ v ∈ msg, v < 256) {m : Nat → Nat} (hio : Io E m fp (16 + L) sd o msg) :
    Bas E (va fp sd kd (F 0) (641 + msg.length) fun _ => 0) ∧
    (∀ ρ : Va, ρ.b = (va fp sd kd (F 0) (641 + msg.length) fun _ => 0).b → (∀ i, i < C.n0 → ρ.n i = (va fp sd kd (F 0) (641 + msg.length) fun _ => 0).n i) →
      Rel ρ m s0 m ∧ Falcon4x.vals ρ s0.st = Falcon4x.vals (va fp sd kd (F 0) (641 + msg.length) fun _ => 0) s0.st) := by
  have hb : ∀ j, (va fp sd kd (F 0) (641 + msg.length) fun _ => 0).b j < 2^33 := by
    intro j; match j with | 0 => exact h2 | 1 => exact hs | j + 2 => exact hk
  refine ⟨⟨fun j => by have := hb j; unfold B20; omega, by show 96 ≤ fp; omega, ?_, by have := X.hi; omega, X.z⟩, ?_⟩
  · intro i; match i with | 0 => exact hF | 1 => show 641 + msg.length < _; omega | i + 2 => exact Nat.two_pow_pos _
  · intro ρ b1 b2
    have e1 := b2 1 (by have := Z.n0; omega)
    refine ⟨⟨?_, ?_, hio.lt, fun _ _ _ => rfl, ?_⟩, Z.cg _ _ b1 e1⟩
    · intro i v h; rw [Z.m] at h; cases h
    · rw [Z.lo]
      show _ = ρ.b 0 + 0 ∧ ρ.b 0 + 0 < _
      rw [b1, hio.w64]
      exact ⟨rfl, by show fp + 0 < _; omega⟩
    · exact Z.bd ρ (fun j => by rw [b1]; have := hb j; omega) (by rw [e1]; show 641 + msg.length < _; omega)

/-- verify(bytes,bytes32,bytes). -/
theorem wire1 (X : Frm E 0x24ad318) {kp sp : Nat} (A : Arg E 4 kp KL) (D : Arg E 68 sp SL) {h : Nat → Int}
    (hK : Fields C E.toEnv.cd (4 + sp + 32) (4 + kp + 32) → KeyOf C E (va 864 (4 + sp + 32) (4 + kp + 32) (F 0) 673 fun _ => 0) h) :
    Answers E P.n L o (4 + sp + 32) (cdL E 36 32) (0x24ad318 * 2^224) (Fields C E.toEnv.cd (4 + sp + 32) (4 + kp + 32)) h := by
  obtain ⟨f, t0, r, ks, ps, st, lok, s1o, stH, kpp, kpv, x, K, ⟨rpc, kq, R, Rv, Y, ev⟩, _⟩ := V.ex
  have hSL := V.SL
  have ho := V.o
  have hhi := X.hi
  have fa := A.fit
  have fd := D.fit
  have hLt : 16 + L < 256 := by have := V.hL; omega
  have w := W.w1
  rw [if_pos rfl, List.append_nil] at w
  obtain ⟨ρ, m, r', b', ⟨⟨a5, a20, a33, a46, a47⟩, io, rfl, rfl⟩, R1⟩ := walk_run (T := [])
    (Q := fun ρ' m' r b => (ρ' 5 = 0x24ad318 ∧ ρ' 20 = 4 + kp + 32 ∧ ρ' 33 = 4 + sp + 32 ∧ ρ' 46 = 673 ∧ ρ' 47 = 160) ∧
      Io E m' 864 (16 + L) (4 + sp + 32) o (cdL E 36 32) ∧ r = 0 ∧ b = [])
    (hI F rfl) _ _ _ _ _ _ _ _ w (Nat.le_of_eq hf) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
      apply play_app
      apply play_hd1 X A D
      intro ρ1 c0 c5 c18 c20 c31 c33 c37 c38 c39
      refine play_tl1 (E := E) SL (16 + L) o hLt (4 + sp + 32) (by omega) _ ρ1 (fun _ => 0) (fun _ => by decide) 0 [] c31 c33 c37 (by rw [c38, if_pos rfl]) ?_
      intro ρ2 m2 d0 d5 d20 d33 d46 d47 io
      exact ⟨⟨by rw [d5, c5], by rw [d20, c20], d33, d46, d47⟩, io, rfl, rfl⟩)
  have hl32 := cdL_len E 36 32
  obtain ⟨hB, hR⟩ := wire_core V W Z hq hI hf hF HE X (fp := 864) (sd := 4 + sp + 32) (kd := 4 + kp + 32) (msg := cdL E 36 32) (by rw [hl32]; decide) (by decide) (by omega) (by omega)
    (by rw [hl32]; decide) (cdL_lt E _ _) io
  rw [hl32] at hB hR
  have hst := Z.r1 ρ (va 864 (4 + sp + 32) (4 + kp + 32) (F 0) 673 fun _ => 0) a20 a33 a47 a46
  rw [ev, a5] at hst
  have H := end_run K Y (ρ0 := va 864 (4 + sp + 32) (4 + kp + 32) (F 0) 673 fun _ => 0) hB hI (Tl := [0x24ad318]) (buf := []) (rds := 0) (Nat.two_pow_pos _) hR (by show 160 + 673 ≤ 864; decide) HE V.hL V.tot V.bd
    (H := cdL E (4 + sp + 32 + o) 600) (T := cdL E (4 + sp + 32) 40 ++ cdL E 36 32) (cdL_len E _ _) (cdL_lt E _ _)
    (by intro v hv; rcases List.mem_append.mp hv with h | h <;> exact cdL_lt E _ _ v h) (by rw [List.length_append, cdL_len, cdL_len]; decide)
    (by have := io.io; rw [hl32] at this; exact this) hK
  rw [okW_1] at H
  rw [← hq, hst, List.append_nil, List.append_nil] at R1
  exact ⟨fun h => run_end R1 (H.1 h), fun a b c => run_end R1 (H.2 a b c)⟩

/-- verify(bytes,bytes,bytes), for a message of at most 87 bytes. -/
theorem wire2 (X : Frm E 0xde8f50a1) {kp mp ml sp : Nat} (A : Arg E 4 kp KL) (M : Arg E 36 mp ml) (D : Arg E 68 sp SL) (hml : ml ≤ 87) {h : Nat → Int}
    (hK : Fields C E.toEnv.cd (4 + sp + 32) (4 + kp + 32) → KeyOf C E (va (fpm ml) (4 + sp + 32) (4 + kp + 32) (F 0) (641 + ml) fun _ => 0) h) :
    Answers E P.n L o (4 + sp + 32) (cdL E (4 + mp + 32) ml) (0xde8f50a1 * 2^224) (Fields C E.toEnv.cd (4 + sp + 32) (4 + kp + 32)) h := by
  obtain ⟨f, t0, r, ks, ps, st, lok, s1o, stH, kpp, kpv, x, K, _, ⟨rpc, kq, R, Rv, Y, ev⟩⟩ := V.ex
  have hSL := V.SL
  have ho := V.o
  have hhi := X.hi
  have fa := A.fit
  have fd := D.fit
  have hLt : 16 + L < 256 := by have := V.hL; omega
  have w := W.w2
  rw [if_pos rfl, List.append_nil] at w
  obtain ⟨ρ, m, r', b', ⟨⟨a20, a33, a46, a47⟩, io, rfl, rfl⟩, R1⟩ := walk_run (T := [])
    (Q := fun ρ' m' r b => (ρ' 23 = 4 + kp + 32 ∧ ρ' 49 = 4 + sp + 32 ∧ ρ' 63 = 641 + ml ∧ ρ' 64 = 160) ∧
      Io E m' (fpm ml) (16 + L) (4 + sp + 32) o (cdL E (4 + mp + 32) ml) ∧ r = 0 ∧ b = [])
    (hI F rfl) _ _ _ _ _ _ _ _ w (Nat.le_of_eq hf) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
      apply play_app
      apply play_hd2 X A M D
      intro ρ1 c0 c21 c23 c34 c36 c47 c49 c53 c54
      refine play_tl2 (E := E) SL (16 + L) o hLt (4 + sp + 32) (4 + mp + 32) ml (by omega) (by omega) _ ρ1 (fun _ => 0) (fun _ => by decide) 0 [] c47 c49 c34 c36 (by rw [c53, if_pos rfl]) ?_
      intro ρ2 m2 d0 d23 d49 d63 d64 io
      exact ⟨⟨by rw [d23, c23], d49, d63, d64⟩, io, rfl, rfl⟩)
  have hlm := cdL_len E (4 + mp + 32) ml
  have f1 : 801 + ml ≤ fpm ml ∧ fpm ml < 2^33 := by unfold fpm; omega
  obtain ⟨hB, hR⟩ := wire_core V W Z hq hI hf hF HE X (fp := fpm ml) (sd := 4 + sp + 32) (kd := 4 + kp + 32) (msg := cdL E (4 + mp + 32) ml) (by rw [hlm]; exact f1.1) f1.2 (by omega) (by omega)
    (by rw [hlm]; exact hml) (cdL_lt E _ _) io
  rw [hlm] at hB hR
  have hst := Z.r2 ρ (va (fpm ml) (4 + sp + 32) (4 + kp + 32) (F 0) (641 + ml) fun _ => 0) a20 a33 a47 a46
  rw [ev] at hst
  have H := end_run K Y (ρ0 := va (fpm ml) (4 + sp + 32) (4 + kp + 32) (F 0) (641 + ml) fun _ => 0) hB hI (Tl := []) (buf := []) (rds := 0) (Nat.two_pow_pos _) hR
    (by show 160 + (641 + ml) ≤ fpm ml; omega) HE V.hL V.tot V.bd
    (H := cdL E (4 + sp + 32 + o) 600) (T := cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml) (cdL_len E _ _) (cdL_lt E _ _)
    (by intro v hv; rcases List.mem_append.mp hv with h | h <;> exact cdL_lt E _ _ v h) (by rw [List.length_append, cdL_len, cdL_len]; omega)
    (by have := io.io; rw [hlm] at this; exact this) hK
  rw [okW_2 X, List.append_nil] at H
  rw [← hq, hst, List.append_nil, List.append_nil] at R1
  exact ⟨fun h => run_end R1 (H.1 h), fun a b c => run_end R1 (H.2 a b c)⟩
end wire

theorem isEf_code {I : Img} {F : Nat → Nat} {E : Env3} (hI : I.Ok F E) {pc o : Nat} (hc : isEf I pc o = true) : E.toEnv.code pc = o := by
  have c := MLDSA.KS.H4.Sim.mv1_sound I F E hI pc [] F (fun _ _ => rfl) [] (fun _ => 0) 0 0 []
  unfold isEf at hc
  split at hc
  · rename_i x h; rw [h] at c; exact c.trans (Nat.eq_of_beq_eq_true hc)
  · cases hc

section len
variable {I : Img} {KL SL tg o n q e : Nat} {s1 s2 : List Sl} (W : FWalk I KL SL tg o n q e s1 s2) {E : Env3} {F : Nat → Nat} (hI : I.Ok F E) (hf : I.nf = 1)
include W hI hf

theorem ret_at {m : Nat → Nat} {T : List Nat} (h : BadAt FAILW m) : RunEnd E ⟨e, [128, 32] ++ T, m, 0⟩ [] (.ret (w32 FAILW)) := by
  have hc : E.toEnv.code e = 0xf3 := isEf_code hI W.ret
  have := end_return E e 128 32 T m 0 [] hc
  rwa [show readMem m 128 32 = w32 FAILW from h] at this

/-- A wrong length of the key or of the signature: FAIL. -/
theorem len1 (X : Frm E 0x24ad318) {kp kl sp sl : Nat} (A : Arg E 4 kp kl) (D : Arg E 68 sp sl) (hne : ¬ (kl = KL ∧ sl = SL)) :
    RunEnd E ⟨0, [], fun _ => 0, 0⟩ [] (.ret (w32 FAILW)) := by
  by_cases hk : kl = KL
  · have hs : sl ≠ SL := fun h => hne ⟨hk, h⟩
    obtain ⟨ρ, m, r', b', ⟨a, b, rfl, rfl⟩, R1⟩ := walk_run (T := []) (Q := fun ρ' m' r b => ρ' 42 = 128 ∧ BadAt FAILW m' ∧ r = 0 ∧ b = [])
      hI _ _ _ _ _ _ _ _ W.w1s (Nat.le_of_eq hf) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
        apply play_app
        apply play_hd1 X A D
        intro ρ1 c0 c5 c18 c20 c31 c33 c37 c38 c39
        exact play_bs1 SL FAILW _ ρ1 _ 0 [] (by rw [c38, if_pos hk.symm]) (by rw [c31]; exact hs) fun ρ' m' h1 h2 => ⟨h1, h2, rfl, rfl⟩)
    refine run_end R1 ?_
    have := ret_at W hI hf (T := [ρ 5]) b
    rw [← a] at this; exact this
  · obtain ⟨ρ, m, r', b', ⟨a, b, rfl, rfl⟩, R1⟩ := walk_run (T := []) (Q := fun ρ' m' r b => ρ' 40 = 128 ∧ BadAt FAILW m' ∧ r = 0 ∧ b = [])
      hI _ _ _ _ _ _ _ _ W.w1k (Nat.le_of_eq hf) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
        apply play_app
        apply play_hd1 X A D
        intro ρ1 c0 c5 c18 c20 c31 c33 c37 c38 c39
        have c38 : ρ1 38 = 0 := by rw [c38, if_neg (fun h => hk h.symm)]
        exact play_bk1 FAILW _ ρ1 _ 0 [] c38 (by rw [c39, if_pos c38]) fun ρ' m' h1 h2 => ⟨h1, h2, rfl, rfl⟩)
    refine run_end R1 ?_
    have := ret_at W hI hf (T := [ρ 5]) b
    rw [← a] at this; exact this

theorem len2 (X : Frm E 0xde8f50a1) {kp kl mp ml sp sl : Nat} (A : Arg E 4 kp kl) (M : Arg E 36 mp ml) (D : Arg E 68 sp sl) (hne : ¬ (kl = KL ∧ sl = SL)) :
    RunEnd E ⟨0, [], fun _ => 0, 0⟩ [] (.ret (w32 FAILW)) := by
  by_cases hk : kl = KL
  · have hs : sl ≠ SL := fun h => hne ⟨hk, h⟩
    obtain ⟨ρ, m, r', b', ⟨a, b, rfl, rfl⟩, R1⟩ := walk_run (T := []) (Q := fun ρ' m' r b => ρ' 57 = 128 ∧ BadAt FAILW m' ∧ r = 0 ∧ b = [])
      hI _ _ _ _ _ _ _ _ W.w2s (Nat.le_of_eq hf) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
        apply play_app
        apply play_hd2 X A M D
        intro ρ1 c0 c21 c23 c34 c36 c47 c49 c53 c54
        exact play_bs2 SL FAILW _ ρ1 _ 0 [] (by rw [c53, if_pos hk.symm]) (by rw [c47]; exact hs) fun ρ' m' h1 h2 => ⟨h1, h2, rfl, rfl⟩)
    refine run_end R1 ?_
    have := ret_at W hI hf (T := []) b
    rw [← a] at this; exact this
  · obtain ⟨ρ, m, r', b', ⟨a, b, rfl, rfl⟩, R1⟩ := walk_run (T := []) (Q := fun ρ' m' r b => ρ' 55 = 128 ∧ BadAt FAILW m' ∧ r = 0 ∧ b = [])
      hI _ _ _ _ _ _ _ _ W.w2k (Nat.le_of_eq hf) nofun F (fun _ => 0) 0 [] (fun _ _ => rfl) (by
        apply play_app
        apply play_hd2 X A M D
        intro ρ1 c0 c21 c23 c34 c36 c47 c49 c53 c54
        have c53 : ρ1 53 = 0 := by rw [c53, if_neg (fun h => hk h.symm)]
        exact play_bk2 FAILW _ ρ1 _ 0 [] c53 (by rw [c54, if_pos c53]) fun ρ' m' h1 h2 => ⟨h1, h2, rfl, rfl⟩)
    refine run_end R1 ?_
    have := ret_at W hI hf (T := []) b
    rw [← a] at this; exact this
end len

end Falcon4x
