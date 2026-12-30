/- SPDX-License-Identifier: MIT
   The final theorems: what a call to `verify` of each of the four deployed bytecodes answers, against Falcon. -/
import Falcon4x.Key
import Falcon4x.Kit512
import Falcon4x.Kit1024
import Falcon4x.Kit512p
import Falcon4x.Kit1024p
import Falcon4x.Fr512
import Falcon4x.Fr1024
import Falcon4x.Fr512p
import Falcon4x.Fr1024p
import Falcon4x.HRunx
import Falcon4x.HRung
set_option autoImplicit false
set_option maxRecDepth 8000

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-! The four bytecodes. -/

theorem ver512 : Ver F512.cf F512.img F512.sp 34034726 2 896 1408 808 0 start512 [.c 1462, .c 230, .c 32, .v 5] [.c 1679, .c 230, .c 32] where
  ex := ⟨_, _, _, _, _, _, _, _, _, _, _, _, F512.kit, ⟨_, _, _, _, F512.tail1, fun _ => rfl⟩, ⟨_, _, _, _, F512.tail2, fun _ => rfl⟩⟩
  hL := .inl rfl
  tot := by decide
  bd := by decide
  SL := rfl
  o := by decide

theorem ver1024 : Ver F1024.cf F1024.img F1024.sp 70265242 4 1792 2176 1576 0 start1024 [.c 1462, .c 230, .c 32, .v 5] [.c 1679, .c 230, .c 32] where
  ex := ⟨_, _, _, _, _, _, _, _, _, _, _, _, F1024.kit, ⟨_, _, _, _, F1024.tail1, fun _ => rfl⟩, ⟨_, _, _, _, F1024.tail2, fun _ => rfl⟩⟩
  hL := .inr rfl
  tot := by decide
  bd := by decide
  SL := rfl
  o := by decide

theorem ver512p : Ver F512p.cf F512p.img F512p.sp 34034726 2 20 1408 808 (32 * 64) start512p [.c 1197, .c 215, .c 32, .v 5] [.c 1528, .c 215, .c 32] where
  ex := ⟨_, _, _, _, _, _, _, _, _, _, _, _, F512p.kit, ⟨_, _, _, _, F512p.tail1, fun _ => rfl⟩, ⟨_, _, _, _, F512p.tail2, fun _ => rfl⟩⟩
  hL := .inl rfl
  tot := by decide
  bd := by decide
  SL := rfl
  o := by decide

theorem ver1024p : Ver F1024p.cf F1024p.img F1024p.sp 70265242 4 20 2176 1576 (32 * 128) start1024p [.c 1197, .c 215, .c 32, .v 5] [.c 1528, .c 215, .c 32] where
  ex := ⟨_, _, _, _, _, _, _, _, _, _, _, _, F1024p.kit, ⟨_, _, _, _, F1024p.tail1, fun _ => rfl⟩, ⟨_, _, _, _, F1024p.tail2, fun _ => rfl⟩⟩
  hL := .inr rfl
  tot := by decide
  bd := by decide
  SL := rfl
  o := by decide

theorem stw512 : StW F512.cf start512 [.v 20, .v 47, .v 33, .v 46, .c 1462, .c 230, .c 32, .v 5] [.v 23, .v 64, .v 49, .v 63, .c 1679, .c 230, .c 32]
    [.c 1462, .c 230, .c 32, .v 5] [.c 1679, .c 230, .c 32] where
  n0 := by decide
  m := rfl
  lo := rfl
  r1 ρ r a b c d := by show ρ 20 :: ρ 47 :: ρ 33 :: ρ 46 :: _ = _; rw [a, b, c, d]; rfl
  r2 ρ r a b c d := by show ρ 23 :: ρ 64 :: ρ 49 :: ρ 63 :: _ = _; rw [a, b, c, d]; rfl
  bd r h1 h2 v hv := by
    have b1 := h1 1; have b2 := h1 2
    simp only [start512, List.mem_cons, List.not_mem_nil, or_false] at hv
    rcases hv with rfl | rfl | rfl | rfl
    · show r.b 2 + 0 < _; omega
    · show 160 < _; decide
    · show r.b 1 + 0 < _; omega
    · exact h2
  cg r r' h1 h2 := by show [r.b 2 + 0, 160, r.b 1 + 0, r.n 1] = [r'.b 2 + 0, 160, r'.b 1 + 0, r'.n 1]; rw [h1, h2]

theorem stw1024 : StW F1024.cf start1024 [.v 33, .v 47, .v 20, .v 46, .c 1462, .c 230, .c 32, .v 5] [.v 49, .v 64, .v 23, .v 63, .c 1679, .c 230, .c 32]
    [.c 1462, .c 230, .c 32, .v 5] [.c 1679, .c 230, .c 32] where
  n0 := by decide
  m := rfl
  lo := rfl
  r1 ρ r a b c d := by show ρ 33 :: ρ 47 :: ρ 20 :: ρ 46 :: _ = _; rw [a, b, c, d]; rfl
  r2 ρ r a b c d := by show ρ 49 :: ρ 64 :: ρ 23 :: ρ 63 :: _ = _; rw [a, b, c, d]; rfl
  bd r h1 h2 v hv := by
    have b1 := h1 1; have b2 := h1 2
    simp only [start1024, List.mem_cons, List.not_mem_nil, or_false] at hv
    rcases hv with rfl | rfl | rfl | rfl
    · show r.b 1 + 0 < _; omega
    · show 160 < _; decide
    · show r.b 2 + 0 < _; omega
    · exact h2
  cg r r' h1 h2 := by show [r.b 1 + 0, 160, r.b 2 + 0, r.n 1] = [r'.b 1 + 0, 160, r'.b 2 + 0, r'.n 1]; rw [h1, h2]

theorem sts512 : StS F512p.cf 64 start512p [.v 33, .c 40, .v 51, .c 1785, .v 47, .v 46, .c 1197, .c 215, .c 32, .v 5]
    [.v 49, .c 40, .v 68, .c 1785, .v 64, .v 63, .c 1528, .c 215, .c 32] [.c 1197, .c 215, .c 32, .v 5] [.c 1528, .c 215, .c 32] where
  n0 := rfl
  hk := by decide
  m := rfl
  lo := rfl
  r1 ρ r a b c d := by show ρ 33 :: 40 :: ρ 51 :: 1785 :: ρ 47 :: ρ 46 :: _ = _; rw [a, b, c, d]; rfl
  r2 ρ r a b c d := by show ρ 49 :: 40 :: ρ 68 :: 1785 :: ρ 64 :: ρ 63 :: _ = _; rw [a, b, c, d]; rfl
  bd r h1 h2 v hv := by
    have b1 := h1 1; have b0 := h1 0
    simp only [start512p, List.mem_cons, List.not_mem_nil, or_false] at hv
    rcases hv with rfl | rfl | rfl | rfl | rfl | rfl
    · show r.b 1 + 0 < _; omega
    · show 40 < _; decide
    · show r.b 0 + 0 < _; omega
    · show 1785 < _; decide
    · show 160 < _; decide
    · exact h2
  cg r r' h1 h2 := by show [r.b 1 + 0, 40, r.b 0 + 0, 1785, 160, r.n 1] = [r'.b 1 + 0, 40, r'.b 0 + 0, 1785, 160, r'.n 1]; rw [h1, h2]

theorem sts1024 : StS F1024p.cf 128 start1024p [.v 33, .c 40, .v 51, .c 1785, .v 47, .v 46, .c 1197, .c 215, .c 32, .v 5]
    [.v 49, .c 40, .v 68, .c 1785, .v 64, .v 63, .c 1528, .c 215, .c 32] [.c 1197, .c 215, .c 32, .v 5] [.c 1528, .c 215, .c 32] where
  n0 := rfl
  hk := by decide
  m := rfl
  lo := rfl
  r1 := sts512.r1
  r2 := sts512.r2
  bd := sts512.bd
  cg := sts512.cg

/-! The world of a call. -/

/-- What a verifier finds around it: E runs its bytecode (I), its two immutables are the address a, and the account a runs the
    helper of Osaka or the one of Bogota. Nothing is assumed on Keccak: the answers are those of the code of the helper. -/
structure World (I : Img) (E : Env3) (a : Nat) : Prop where
  code : I.Ok (fun _ => a) E
  lt : a < 2^256
  helper : (∃ hf hs, HWorld E a HX.N HX.size HX.dests hf hs) ∨ (∃ hf hs, HWorld E a HG.N HG.size HG.dests hf hs)
  ext : ∀ b i, E.extcode b i < 256

theorem World.all {I : Img} {E : Env3} {a : Nat} (X : World I E a) : HAll E a := by
  rcases X.helper with ⟨_, _, h⟩ | ⟨_, _, h⟩
  · exact HX.answers h
  · exact HG.answers h

theorem World.ok {I : Img} {E : Env3} {a : Nat} (X : World I E a) (hi : (I.im.all fun e => Nat.beq e.2 0) = true) :
    ∀ G : Nat → Nat, G 0 = a → I.Ok G E := by
  intro G hG
  refine ⟨X.code.code, X.code.jd, fun e he => ?_⟩
  have h := Nat.eq_of_beq_eq_true (List.all_eq_true.mp hi e he)
  have := X.code.imm e he
  rw [h, hG]; exact this

/-- A call of `verify` ends with r. -/
def Ends (E : Env3) (r : Res) : Prop := RunEnd E ⟨0, [], fun _ => 0, 0⟩ [] r

theorem ends_unique {E : Env3} {r r' : Res} (h : Ends E r) (h' : Ends E r') (x : Evm4.Halted r) (x' : Evm4.Halted r') : r = r' := by
  obtain ⟨m1, b1, h⟩ := h 0
  obtain ⟨m2, b2, h'⟩ := h' 0
  exact reach4_end_unique E _ _ _ _ _ _ _ h h' x x'

theorem w32_inj {a b : Nat} (ha : a < 2^256) (hb : b < 2^256) (h : w32 a = w32 b) : a = b := by
  have e : ∀ x, x < 2^256 → wordAt (fun i => (w32 x).getD i 0) 0 = x := by
    intro x hx
    have := congrArg (fun l => wordAt (fun i => l.getD i 0) 0) (w32_mem (fun _ => 0) 0 x)
    refine Eq.trans ?_ (w_same (fun _ => 0) 0 x hx)
    refine Rec.wordAt_congr _ _ _ fun j hj => ?_
    rw [← w32_mem (fun _ => 0) 0 x, Q.rm_getD _ _ _ _ (by omega), Nat.zero_add]
  rw [← e a ha, ← e b hb, h]

section
variable {E : Env3} {n L o sd ok : Nat} {msg : List Nat} {Fl : Prop} {h : Nat → Int} (A : Answers E n L o sd msg ok Fl h) (hok : ok < 2^256) (hne : ok ≠ FAILW)
include A hok hne

theorem answers_iff (hd : Drawn n L (cdL E sd 40 ++ msg)) :
    Ends E (.ret (w32 ok)) ↔ Accept n L (cdL E sd 40 ++ msg) (cdL E (sd + o) 600) Fl h (Falcon4x.s2 E.toEnv.cd sd) := by
  have r := A.ret fun _ _ => hd
  constructor
  · intro e
    by_cases p : Accept n L (cdL E sd 40 ++ msg) (cdL E (sd + o) 600) Fl h (Falcon4x.s2 E.toEnv.cd sd)
    · exact p
    · rw [answer, if_neg p] at r
      have := ends_unique e r trivial trivial
      exact absurd (w32_inj hok (by decide) (Res.ret.inj this)) hne
  · intro p
    rw [answer, if_pos p] at r
    exact r

/-- What the verifier accepts, Falcon accepts, without any hypothesis on the draw. -/
theorem answers_sound (e : Ends E (.ret (w32 ok))) :
    Accept n L (cdL E sd 40 ++ msg) (cdL E (sd + o) 600) Fl h (Falcon4x.s2 E.toEnv.cd sd) := by
  by_cases hd : Drawn n L (cdL E sd 40 ++ msg)
  · exact (answers_iff A hok hne hd).mp e
  · by_cases hF : Fl ∧ cdL E (sd + o) 600 = hintF L (cdL E sd 40 ++ msg)
    · have := ends_unique e (A.rev hF.1 hF.2 hd) trivial trivial
      cases this
    · have r := A.ret fun a b => absurd ⟨a, b⟩ hF
      rw [answer, if_neg fun p => hF ⟨p.fields, p.hint⟩] at r
      have := ends_unique e r trivial trivial
      exact absurd (w32_inj hok (by decide) (Res.ret.inj this)) hne

/-- It always ends: the success word, FAIL, or (when the draw is too short) a revert. -/
theorem answers_total : Ends E (.ret (w32 ok)) ∨ Ends E (.ret (w32 FAILW)) ∨ (¬ Drawn n L (cdL E sd 40 ++ msg) ∧ Ends E (.rev [])) := by
  by_cases hd : Drawn n L (cdL E sd 40 ++ msg) ∨ ¬ (Fl ∧ cdL E (sd + o) 600 = hintF L (cdL E sd 40 ++ msg))
  · have r := A.ret fun a b => hd.resolve_right fun k => k ⟨a, b⟩
    by_cases p : Accept n L (cdL E sd 40 ++ msg) (cdL E (sd + o) 600) Fl h (Falcon4x.s2 E.toEnv.cd sd)
    · rw [answer, if_pos p] at r; exact .inl r
    · rw [answer, if_neg p] at r; exact .inr (.inl r)
  · have h1 : ¬ Drawn n L (cdL E sd 40 ++ msg) := fun k => hd (.inl k)
    have h2 : Fl ∧ cdL E (sd + o) 600 = hintF L (cdL E sd 40 ++ msg) := Classical.byContradiction fun k => hd (.inr k)
    exact .inr (.inr ⟨h1, A.rev h2.1 h2.2 h1⟩)
end

/-! ZKNOX_falcon512_shake4x, the key in the calldata. -/
namespace F512

section
variable {E : Env3} {a kp sp : Nat} (X : World img E a) (H : Frm E 0x24ad318) (A : Arg E 4 kp 896) (D : Arg E 68 sp 1408)
include X H A D
theorem digest : Answers E 512 2 808 (4 + sp + 32) (cdL E 36 32) (0x24ad318 * 2^224) (Fields cf E.toEnv.cd (4 + sp + 32) (4 + kp + 32))
    (wireH 64 192 zeta512 E.toEnv.cd (4 + kp + 32)) :=
  wire1 ver512 fw stw512 rfl (F := fun _ => a) (X.ok (by decide)) rfl X.lt X.all H A D (key_wire z512 rfl rfl)

/-- **verify(bytes,bytes32,bytes) answers the success word if and only if the signature is a Falcon-512 signature of the 32 bytes under h,
    and the 600 bytes after it are the hint.** -/
theorem digest_iff (hd : Drawn 512 2 (cdL E (4 + sp + 32) 40 ++ cdL E 36 32)) :
    Ends E (.ret (w32 (0x24ad318 * 2^224))) ↔
      Accept 512 2 (cdL E (4 + sp + 32) 40 ++ cdL E 36 32) (cdL E (4 + sp + 32 + 808) 600) (Fields cf E.toEnv.cd (4 + sp + 32) (4 + kp + 32)) (wireH 64 192 zeta512 E.toEnv.cd (4 + kp + 32)) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_iff (digest X H A D) (by decide) (by decide) hd

/-- What it accepts, Falcon accepts. -/
theorem digest_sound (e : Ends E (.ret (w32 (0x24ad318 * 2^224)))) :
    Accept 512 2 (cdL E (4 + sp + 32) 40 ++ cdL E 36 32) (cdL E (4 + sp + 32 + 808) 600) (Fields cf E.toEnv.cd (4 + sp + 32) (4 + kp + 32)) (wireH 64 192 zeta512 E.toEnv.cd (4 + kp + 32)) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_sound (digest X H A D) (by decide) (by decide) e

end
section
variable {E : Env3} {a kp sp mp ml : Nat} (X : World img E a) (H : Frm E 0xde8f50a1) (A : Arg E 4 kp 896) (D : Arg E 68 sp 1408) (M : Arg E 36 mp ml) (hml : ml ≤ 87)
include X H A D M hml
theorem bytes : Answers E 512 2 808 (4 + sp + 32) (cdL E (4 + mp + 32) ml) (0xde8f50a1 * 2^224) (Fields cf E.toEnv.cd (4 + sp + 32) (4 + kp + 32))
    (wireH 64 192 zeta512 E.toEnv.cd (4 + kp + 32)) :=
  wire2 ver512 fw stw512 rfl (F := fun _ => a) (X.ok (by decide)) rfl X.lt X.all H A M D hml (key_wire z512 rfl rfl)

/-- **The same for verify(bytes,bytes,bytes)** and a message of at most 87 bytes; the success word is the selector. -/
theorem bytes_iff (hd : Drawn 512 2 (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml)) :
    Ends E (.ret (w32 (0xde8f50a1 * 2^224))) ↔
      Accept 512 2 (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml) (cdL E (4 + sp + 32 + 808) 600) (Fields cf E.toEnv.cd (4 + sp + 32) (4 + kp + 32)) (wireH 64 192 zeta512 E.toEnv.cd (4 + kp + 32)) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_iff (bytes X H A D M hml) (by decide) (by decide) hd

theorem bytes_sound (e : Ends E (.ret (w32 (0xde8f50a1 * 2^224)))) :
    Accept 512 2 (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml) (cdL E (4 + sp + 32 + 808) 600) (Fields cf E.toEnv.cd (4 + sp + 32) (4 + kp + 32)) (wireH 64 192 zeta512 E.toEnv.cd (4 + kp + 32)) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_sound (bytes X H A D M hml) (by decide) (by decide) e

end

/-- Another length of the key or of the signature: FAIL. -/
theorem digest_len {E : Env3} {a kp sp kl sl : Nat} (X : World img E a) (H : Frm E 0x24ad318) (A : Arg E 4 kp kl) (D : Arg E 68 sp sl)
    (hne : ¬ (kl = 896 ∧ sl = 1408)) : Ends E (.ret (w32 FAILW)) := len1 fw X.code rfl H A D hne

theorem bytes_len {E : Env3} {a kp sp mp kl ml sl : Nat} (X : World img E a) (H : Frm E 0xde8f50a1) (A : Arg E 4 kp kl) (M : Arg E 36 mp ml) (D : Arg E 68 sp sl)
    (hne : ¬ (kl = 896 ∧ sl = 1408)) : Ends E (.ret (w32 FAILW)) := len2 fw X.code rfl H A M D hne

end F512

/-! ZKNOX_falcon1024_shake4x, the key in the calldata. -/
namespace F1024

section
variable {E : Env3} {a kp sp : Nat} (X : World img E a) (H : Frm E 0x24ad318) (A : Arg E 4 kp 1792) (D : Arg E 68 sp 2176)
include X H A D
theorem digest : Answers E 1024 4 1576 (4 + sp + 32) (cdL E 36 32) (0x24ad318 * 2^224) (Fields cf E.toEnv.cd (4 + sp + 32) (4 + kp + 32))
    (wireH 128 96 zeta1024 E.toEnv.cd (4 + kp + 32)) :=
  wire1 ver1024 fw stw1024 rfl (F := fun _ => a) (X.ok (by decide)) rfl X.lt X.all H A D (key_wire z1024 rfl rfl)

/-- **verify(bytes,bytes32,bytes) answers the success word if and only if the signature is a Falcon-1024 signature of the 32 bytes under h,
    and the 600 bytes after it are the hint.** -/
theorem digest_iff (hd : Drawn 1024 4 (cdL E (4 + sp + 32) 40 ++ cdL E 36 32)) :
    Ends E (.ret (w32 (0x24ad318 * 2^224))) ↔
      Accept 1024 4 (cdL E (4 + sp + 32) 40 ++ cdL E 36 32) (cdL E (4 + sp + 32 + 1576) 600) (Fields cf E.toEnv.cd (4 + sp + 32) (4 + kp + 32)) (wireH 128 96 zeta1024 E.toEnv.cd (4 + kp + 32)) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_iff (digest X H A D) (by decide) (by decide) hd

/-- What it accepts, Falcon accepts. -/
theorem digest_sound (e : Ends E (.ret (w32 (0x24ad318 * 2^224)))) :
    Accept 1024 4 (cdL E (4 + sp + 32) 40 ++ cdL E 36 32) (cdL E (4 + sp + 32 + 1576) 600) (Fields cf E.toEnv.cd (4 + sp + 32) (4 + kp + 32)) (wireH 128 96 zeta1024 E.toEnv.cd (4 + kp + 32)) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_sound (digest X H A D) (by decide) (by decide) e

end
section
variable {E : Env3} {a kp sp mp ml : Nat} (X : World img E a) (H : Frm E 0xde8f50a1) (A : Arg E 4 kp 1792) (D : Arg E 68 sp 2176) (M : Arg E 36 mp ml) (hml : ml ≤ 87)
include X H A D M hml
theorem bytes : Answers E 1024 4 1576 (4 + sp + 32) (cdL E (4 + mp + 32) ml) (0xde8f50a1 * 2^224) (Fields cf E.toEnv.cd (4 + sp + 32) (4 + kp + 32))
    (wireH 128 96 zeta1024 E.toEnv.cd (4 + kp + 32)) :=
  wire2 ver1024 fw stw1024 rfl (F := fun _ => a) (X.ok (by decide)) rfl X.lt X.all H A M D hml (key_wire z1024 rfl rfl)

/-- **The same for verify(bytes,bytes,bytes)** and a message of at most 87 bytes; the success word is the selector. -/
theorem bytes_iff (hd : Drawn 1024 4 (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml)) :
    Ends E (.ret (w32 (0xde8f50a1 * 2^224))) ↔
      Accept 1024 4 (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml) (cdL E (4 + sp + 32 + 1576) 600) (Fields cf E.toEnv.cd (4 + sp + 32) (4 + kp + 32)) (wireH 128 96 zeta1024 E.toEnv.cd (4 + kp + 32)) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_iff (bytes X H A D M hml) (by decide) (by decide) hd

theorem bytes_sound (e : Ends E (.ret (w32 (0xde8f50a1 * 2^224)))) :
    Accept 1024 4 (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml) (cdL E (4 + sp + 32 + 1576) 600) (Fields cf E.toEnv.cd (4 + sp + 32) (4 + kp + 32)) (wireH 128 96 zeta1024 E.toEnv.cd (4 + kp + 32)) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_sound (bytes X H A D M hml) (by decide) (by decide) e

end

/-- Another length of the key or of the signature: FAIL. -/
theorem digest_len {E : Env3} {a kp sp kl sl : Nat} (X : World img E a) (H : Frm E 0x24ad318) (A : Arg E 4 kp kl) (D : Arg E 68 sp sl)
    (hne : ¬ (kl = 1792 ∧ sl = 2176)) : Ends E (.ret (w32 FAILW)) := len1 fw X.code rfl H A D hne

theorem bytes_len {E : Env3} {a kp sp mp kl ml sl : Nat} (X : World img E a) (H : Frm E 0xde8f50a1) (A : Arg E 4 kp kl) (M : Arg E 36 mp ml) (D : Arg E 68 sp sl)
    (hne : ¬ (kl = 1792 ∧ sl = 2176)) : Ends E (.ret (w32 FAILW)) := len2 fw X.code rfl H A M D hne

end F1024

/-! ZKNOX_falcon512p_shake4x, the key prepared in an account. -/
namespace F512p

section
variable {E : Env3} {a kp sp : Nat} (X : World img E a) (P : Prepared 64 zeta512 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) (H : Frm E 0x24ad318)
  (A : Arg E 4 kp 20) (D : Arg E 68 sp 1408)
include X P H A D
theorem digest : Answers E 512 2 808 (4 + sp + 32) (cdL E 36 32) (0x24ad318 * 2^224) (Fields cf E.toEnv.cd (4 + sp + 32) 0)
    (storedH 64 192 zeta512 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) :=
  st1 ver512p fw sts512 (by decide) rfl (F := fun _ => a) (X.ok (by decide)) rfl X.lt X.all X.ext H A D fun _ => key_stored z512 rfl rfl P

/-- **verify(bytes,bytes32,bytes) answers the success word if and only if the signature is a Falcon-512 signature of the 32 bytes under h,
    and the 600 bytes after it are the hint.** -/
theorem digest_iff (hd : Drawn 512 2 (cdL E (4 + sp + 32) 40 ++ cdL E 36 32)) :
    Ends E (.ret (w32 (0x24ad318 * 2^224))) ↔
      Accept 512 2 (cdL E (4 + sp + 32) 40 ++ cdL E 36 32) (cdL E (4 + sp + 32 + 808) 600) (Fields cf E.toEnv.cd (4 + sp + 32) 0) (storedH 64 192 zeta512 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_iff (digest X P H A D) (by decide) (by decide) hd

/-- What it accepts, Falcon accepts. -/
theorem digest_sound (e : Ends E (.ret (w32 (0x24ad318 * 2^224)))) :
    Accept 512 2 (cdL E (4 + sp + 32) 40 ++ cdL E 36 32) (cdL E (4 + sp + 32 + 808) 600) (Fields cf E.toEnv.cd (4 + sp + 32) 0) (storedH 64 192 zeta512 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_sound (digest X P H A D) (by decide) (by decide) e

end
section
variable {E : Env3} {a kp sp mp ml : Nat} (X : World img E a) (P : Prepared 64 zeta512 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) (H : Frm E 0xde8f50a1)
  (A : Arg E 4 kp 20) (D : Arg E 68 sp 1408) (M : Arg E 36 mp ml) (hml : ml ≤ 87)
include X P H A D M hml
theorem bytes : Answers E 512 2 808 (4 + sp + 32) (cdL E (4 + mp + 32) ml) (0xde8f50a1 * 2^224) (Fields cf E.toEnv.cd (4 + sp + 32) 0)
    (storedH 64 192 zeta512 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) :=
  st2 ver512p fw sts512 (by decide) rfl (F := fun _ => a) (X.ok (by decide)) rfl X.lt X.all X.ext H A M D hml fun _ => key_stored z512 rfl rfl P

/-- **The same for verify(bytes,bytes,bytes)** and a message of at most 87 bytes; the success word is the selector. -/
theorem bytes_iff (hd : Drawn 512 2 (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml)) :
    Ends E (.ret (w32 (0xde8f50a1 * 2^224))) ↔
      Accept 512 2 (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml) (cdL E (4 + sp + 32 + 808) 600) (Fields cf E.toEnv.cd (4 + sp + 32) 0) (storedH 64 192 zeta512 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_iff (bytes X P H A D M hml) (by decide) (by decide) hd

theorem bytes_sound (e : Ends E (.ret (w32 (0xde8f50a1 * 2^224)))) :
    Accept 512 2 (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml) (cdL E (4 + sp + 32 + 808) 600) (Fields cf E.toEnv.cd (4 + sp + 32) 0) (storedH 64 192 zeta512 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_sound (bytes X P H A D M hml) (by decide) (by decide) e

end

/-- Another length of the key or of the signature: FAIL. -/
theorem digest_len {E : Env3} {a kp sp kl sl : Nat} (X : World img E a) (H : Frm E 0x24ad318) (A : Arg E 4 kp kl) (D : Arg E 68 sp sl)
    (hne : ¬ (kl = 20 ∧ sl = 1408)) : Ends E (.ret (w32 FAILW)) := len1 fw X.code rfl H A D hne

theorem bytes_len {E : Env3} {a kp sp mp kl ml sl : Nat} (X : World img E a) (H : Frm E 0xde8f50a1) (A : Arg E 4 kp kl) (M : Arg E 36 mp ml) (D : Arg E 68 sp sl)
    (hne : ¬ (kl = 20 ∧ sl = 1408)) : Ends E (.ret (w32 FAILW)) := len2 fw X.code rfl H A M D hne

end F512p

/-! ZKNOX_falcon1024p_shake4x, the key prepared in an account. -/
namespace F1024p

section
variable {E : Env3} {a kp sp : Nat} (X : World img E a) (P : Prepared 128 zeta1024 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) (H : Frm E 0x24ad318)
  (A : Arg E 4 kp 20) (D : Arg E 68 sp 2176)
include X P H A D
theorem digest : Answers E 1024 4 1576 (4 + sp + 32) (cdL E 36 32) (0x24ad318 * 2^224) (Fields cf E.toEnv.cd (4 + sp + 32) 0)
    (storedH 128 96 zeta1024 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) :=
  st1 ver1024p fw sts1024 (by decide) rfl (F := fun _ => a) (X.ok (by decide)) rfl X.lt X.all X.ext H A D fun _ => key_stored z1024 rfl rfl P

/-- **verify(bytes,bytes32,bytes) answers the success word if and only if the signature is a Falcon-1024 signature of the 32 bytes under h,
    and the 600 bytes after it are the hint.** -/
theorem digest_iff (hd : Drawn 1024 4 (cdL E (4 + sp + 32) 40 ++ cdL E 36 32)) :
    Ends E (.ret (w32 (0x24ad318 * 2^224))) ↔
      Accept 1024 4 (cdL E (4 + sp + 32) 40 ++ cdL E 36 32) (cdL E (4 + sp + 32 + 1576) 600) (Fields cf E.toEnv.cd (4 + sp + 32) 0) (storedH 128 96 zeta1024 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_iff (digest X P H A D) (by decide) (by decide) hd

/-- What it accepts, Falcon accepts. -/
theorem digest_sound (e : Ends E (.ret (w32 (0x24ad318 * 2^224)))) :
    Accept 1024 4 (cdL E (4 + sp + 32) 40 ++ cdL E 36 32) (cdL E (4 + sp + 32 + 1576) 600) (Fields cf E.toEnv.cd (4 + sp + 32) 0) (storedH 128 96 zeta1024 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_sound (digest X P H A D) (by decide) (by decide) e

end
section
variable {E : Env3} {a kp sp mp ml : Nat} (X : World img E a) (P : Prepared 128 zeta1024 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) (H : Frm E 0xde8f50a1)
  (A : Arg E 4 kp 20) (D : Arg E 68 sp 2176) (M : Arg E 36 mp ml) (hml : ml ≤ 87)
include X P H A D M hml
theorem bytes : Answers E 1024 4 1576 (4 + sp + 32) (cdL E (4 + mp + 32) ml) (0xde8f50a1 * 2^224) (Fields cf E.toEnv.cd (4 + sp + 32) 0)
    (storedH 128 96 zeta1024 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) :=
  st2 ver1024p fw sts1024 (by decide) rfl (F := fun _ => a) (X.ok (by decide)) rfl X.lt X.all X.ext H A M D hml fun _ => key_stored z1024 rfl rfl P

/-- **The same for verify(bytes,bytes,bytes)** and a message of at most 87 bytes; the success word is the selector. -/
theorem bytes_iff (hd : Drawn 1024 4 (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml)) :
    Ends E (.ret (w32 (0xde8f50a1 * 2^224))) ↔
      Accept 1024 4 (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml) (cdL E (4 + sp + 32 + 1576) 600) (Fields cf E.toEnv.cd (4 + sp + 32) 0) (storedH 128 96 zeta1024 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_iff (bytes X P H A D M hml) (by decide) (by decide) hd

theorem bytes_sound (e : Ends E (.ret (w32 (0xde8f50a1 * 2^224)))) :
    Accept 1024 4 (cdL E (4 + sp + 32) 40 ++ cdL E (4 + mp + 32) ml) (cdL E (4 + sp + 32 + 1576) 600) (Fields cf E.toEnv.cd (4 + sp + 32) 0) (storedH 128 96 zeta1024 E (wshr 96 (cdword E.toEnv.cd (4 + kp + 32)))) (Falcon4x.s2 E.toEnv.cd (4 + sp + 32)) :=
  answers_sound (bytes X P H A D M hml) (by decide) (by decide) e

end

/-- Another length of the key or of the signature: FAIL. -/
theorem digest_len {E : Env3} {a kp sp kl sl : Nat} (X : World img E a) (H : Frm E 0x24ad318) (A : Arg E 4 kp kl) (D : Arg E 68 sp sl)
    (hne : ¬ (kl = 20 ∧ sl = 2176)) : Ends E (.ret (w32 FAILW)) := len1 fw X.code rfl H A D hne

theorem bytes_len {E : Env3} {a kp sp mp kl ml sl : Nat} (X : World img E a) (H : Frm E 0xde8f50a1) (A : Arg E 4 kp kl) (M : Arg E 36 mp ml) (D : Arg E 68 sp sl)
    (hne : ¬ (kl = 20 ∧ sl = 2176)) : Ends E (.ret (w32 FAILW)) := len2 fw X.code rfl H A M D hne

end F1024p

end Falcon4x
