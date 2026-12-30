/- SPDX-License-Identifier: MIT
   The entries of the four verifiers, from the first instruction to the start of the arithmetic: the checks of the ABI,
   the lengths, and the call data of the helper put in memory.

   The events are the same in the four contracts, up to the lengths. K: length of the key; S: of the signature; tg: the
   first byte for the helper (16 + L); o: the place of the hint in the signature. -/
import Falcon4x.SampT
import H4.SimT
set_option autoImplicit false

namespace Falcon4x
open MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

def M64 : Nat := 0xffffffffffffffff
def M4 : Nat := 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc
def M32 : Nat := 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0

/-- verify(bytes,bytes32,bytes), up to the test of the lengths. -/
def hd1 (K : Nat) : List Sim.Ev := [.wr 82 [.c 64, .c 128], .pu 54 [], .pu 16 [.v 1, .c 4], .pu 21 [.v 2], .jz (.v 3) false,
  .pu 53 [.c 0], .pu 28 [.c 224, .v 4], .pu 20 [.c 0x24ad318, .v 5], .jz (.v 6) false, .pu 52 [], .jz (.v 7) true,
  .pu 54 [], .pu 1 [.v 8, .c M4], .pu 18 [.v 9, .c 96], .jz (.v 10) true, .pu 53 [.c 4], .pu 17 [.v 11, .c M64], .jz (.v 12) true,
  .pu 54 [], .pu 1 [.c 4, .v 11], .pu 1 [.v 14, .c 31], .pu 18 [.v 15, .v 13], .pu 21 [.v 16], .jz (.v 17) true,
  .pu 53 [.v 14], .pu 17 [.v 18, .c M64], .jz (.v 19) true, .pu 1 [.v 14, .c 32], .pu 1 [.v 14, .v 18], .pu 1 [.v 21, .c 32], .pu 17 [.v 22, .v 13], .jz (.v 23) true,
  .pu 53 [.c 68], .pu 17 [.v 24, .c M64], .jz (.v 25) true, .pu 54 [], .pu 1 [.c 4, .v 24], .pu 1 [.v 27, .c 31], .pu 18 [.v 28, .v 26], .pu 21 [.v 29], .jz (.v 30) true,
  .pu 53 [.v 27], .pu 17 [.v 31, .c M64], .jz (.v 32) true, .pu 1 [.v 27, .c 32], .pu 1 [.v 27, .v 31], .pu 1 [.v 34, .c 32], .pu 17 [.v 35, .v 26], .jz (.v 36) true,
  .pu 53 [.c 36], .pu 20 [.c K, .v 18], .pu 21 [.v 38]]

/-- Then the lengths are right. -/
def tl1 (S tg o : Nat) : List Sim.Ev := [.jz (.v 38) false, .pu 20 [.v 31, .c S], .pu 21 [.v 40], .jz (.v 41) true,
  .pu 81 [.c 64], .wr 82 [.v 42, .c 32], .pu 1 [.v 42, .c 673], .wr 82 [.v 43, .v 37], .pu 1 [.v 42, .c 736], .wr 82 [.c 64, .v 44],
  .pu 81 [.v 42], .pu 1 [.v 45, .c 641], .pu 1 [.v 42, .c 32], .wr 83 [.v 47, .c tg], .pu 1 [.v 33, .c o], .pu 1 [.v 42, .c 33],
  .wr 55 [.v 49, .v 48, .c 600], .pu 1 [.v 42, .c 633], .wr 55 [.v 50, .v 33, .c 40]]

/-- For the stored key: its bytes, after the free pointer. -/
def tp1 (n : Nat) : List Sim.Ev := [.pu 81 [.c 64], .pu 1 [.v 51, .c n], .wr 82 [.c 64, .v 52], .pu 53 [.v 20], .pu 28 [.c 96, .v 53], .wr 60 [.v 54, .v 51, .c 1, .c n]]

/-- A wrong length: the word of a failure at the free pointer. -/
def bk1 (f : Nat) : List Sim.Ev := [.jz (.v 38) true, .jz (.v 39) false, .pu 81 [.c 64], .pu 22 [.c f, .c f], .wr 82 [.v 40, .v 41]]
def bs1 (S f : Nat) : List Sim.Ev := [.jz (.v 38) false, .pu 20 [.v 31, .c S], .pu 21 [.v 40], .jz (.v 41) false, .pu 81 [.c 64], .pu 22 [.c f, .c f], .wr 82 [.v 42, .v 43]]

/-- verify(bytes,bytes,bytes), up to the test of the lengths. -/
def hd2 (K : Nat) : List Sim.Ev := [.wr 82 [.c 64, .c 128], .pu 54 [], .pu 16 [.v 1, .c 4], .pu 21 [.v 2], .jz (.v 3) false,
  .pu 53 [.c 0], .pu 28 [.c 224, .v 4], .pu 20 [.c 0x24ad318, .v 5], .jz (.v 6) true, .pu 20 [.c 0x218ebfa3, .v 5], .jz (.v 7) true,
  .pu 20 [.c 0x63b0e66a, .v 5], .jz (.v 8) true, .pu 20 [.c 0xde8f50a1, .v 5], .jz (.v 9) false, .pu 52 [], .jz (.v 10) true,
  .pu 54 [], .pu 1 [.v 11, .c M4], .pu 18 [.v 12, .c 96], .jz (.v 13) true, .pu 53 [.c 4], .pu 17 [.v 14, .c M64], .jz (.v 15) true,
  .pu 54 [], .pu 1 [.c 4, .v 14], .pu 1 [.v 17, .c 31], .pu 18 [.v 18, .v 16], .pu 21 [.v 19], .jz (.v 20) true,
  .pu 53 [.v 17], .pu 17 [.v 21, .c M64], .jz (.v 22) true, .pu 1 [.v 17, .c 32], .pu 1 [.v 17, .v 21], .pu 1 [.v 24, .c 32], .pu 17 [.v 25, .v 16], .jz (.v 26) true,
  .pu 53 [.c 36], .pu 17 [.v 27, .c M64], .jz (.v 28) true, .pu 54 [], .pu 1 [.c 4, .v 27], .pu 1 [.v 30, .c 31], .pu 18 [.v 31, .v 29], .pu 21 [.v 32], .jz (.v 33) true,
  .pu 53 [.v 30], .pu 17 [.v 34, .c M64], .jz (.v 35) true, .pu 1 [.v 30, .c 32], .pu 1 [.v 30, .v 34], .pu 1 [.v 37, .c 32], .pu 17 [.v 38, .v 29], .jz (.v 39) true,
  .pu 53 [.c 68], .pu 17 [.v 40, .c M64], .jz (.v 41) true, .pu 54 [], .pu 1 [.c 4, .v 40], .pu 1 [.v 43, .c 31], .pu 18 [.v 44, .v 42], .pu 21 [.v 45], .jz (.v 46) true,
  .pu 53 [.v 43], .pu 17 [.v 47, .c M64], .jz (.v 48) true, .pu 1 [.v 43, .c 32], .pu 1 [.v 43, .v 47], .pu 1 [.v 50, .c 32], .pu 17 [.v 51, .v 42], .jz (.v 52) true,
  .pu 20 [.c K, .v 21], .pu 21 [.v 53]]

def tl2 (S tg o : Nat) : List Sim.Ev := [.jz (.v 53) false, .pu 20 [.v 47, .c S], .pu 21 [.v 55], .jz (.v 56) true,
  .pu 81 [.c 64], .wr 82 [.v 57, .v 34], .pu 1 [.v 57, .c 673], .wr 55 [.v 58, .v 36, .v 34], .pu 1 [.v 57, .v 34], .pu 1 [.v 59, .c 736], .pu 22 [.v 60, .c M32],
  .wr 82 [.c 64, .v 61], .pu 81 [.v 57], .pu 1 [.v 62, .c 641], .pu 1 [.v 57, .c 32], .wr 83 [.v 64, .c tg], .pu 1 [.v 49, .c o], .pu 1 [.v 57, .c 33],
  .wr 55 [.v 66, .v 65, .c 600], .pu 1 [.v 57, .c 633], .wr 55 [.v 67, .v 49, .c 40]]
def tp2 (n : Nat) : List Sim.Ev := [.pu 81 [.c 64], .pu 1 [.v 68, .c n], .wr 82 [.c 64, .v 69], .pu 53 [.v 23], .pu 28 [.c 96, .v 70], .wr 60 [.v 71, .v 68, .c 1, .c n]]
def bk2 (f : Nat) : List Sim.Ev := [.jz (.v 53) true, .jz (.v 54) false, .pu 81 [.c 64], .pu 22 [.c f, .c f], .wr 82 [.v 55, .v 56]]
def bs2 (S f : Nat) : List Sim.Ev := [.jz (.v 53) false, .pu 20 [.v 47, .c S], .pu 21 [.v 55], .jz (.v 56) false, .pu 81 [.c 64], .pu 22 [.c f, .c f], .wr 82 [.v 57, .v 58]]

/-! Events one part after the other. -/

def npu : List Sim.Ev → Nat
  | [] => 0
  | .pu _ _ :: l => npu l + 1
  | _ :: l => npu l

theorem play_app (E : Env3) (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (l2 : List Sim.Ev) :
    ∀ (l1 : List Sim.Ev) (nv : Nat) (ρ m : Nat → Nat) (rds : Nat) (buf : List Nat),
      Play E (fun ρ' m' r' b' => Play E Q l2 (nv + npu l1) ρ' m' r' b') l1 nv ρ m rds buf → Play E Q (l1 ++ l2) nv ρ m rds buf
  | [], _, _, _, _, _, h => h
  | .pu o a :: l1, nv, ρ, m, rds, buf, h => fun w hw => play_app E Q l2 l1 _ _ _ _ _ (by
      have := h w hw
      rwa [show nv + npu (.pu o a :: l1) = nv + 1 + npu l1 by show nv + (npu l1 + 1) = _; omega] at this)
  | .wr _ _ :: l1, nv, ρ, m, rds, buf, h => ⟨h.1, fun m' hm' => play_app E Q l2 l1 _ _ _ _ _ (h.2 m' hm')⟩
  | .jz _ _ :: l1, nv, ρ, m, rds, buf, h => ⟨h.1, play_app E Q l2 l1 _ _ _ _ _ h.2⟩
  | .ca _ _ _ _ _ :: l1, nv, ρ, m, rds, buf, h => by
      obtain ⟨out, h1, h2⟩ := h
      exact ⟨out, h1, fun m' hm' => play_app E Q l2 l1 _ _ _ _ _ (h2 m' hm')⟩

/-! The ABI. -/

/-- The frame of a call without value whose calldata is shorter than 2^32 bytes. -/
structure Frm (E : Env3) (sel : Nat) : Prop where
  cv : E.callvalue = 0
  lo : 100 ≤ E.cdsize
  hi : E.cdsize < 2^32
  z : ∀ x, E.cdsize ≤ x → (E.toEnv.cd x).toNat = 0
  sel : wshr 224 (cdword E.toEnv.cd 0) = sel

/-- A `bytes` argument whose head is at a: its offset p, its length l; its bytes start at 4 + p + 32. -/
structure Arg (E : Env3) (a p l : Nat) : Prop where
  hd : cdword E.toEnv.cd a = p
  len : cdword E.toEnv.cd (4 + p) = l
  fit : 4 + p + l + 32 ≤ E.cdsize

section
variable {E : Env3} {sel : Nat} (X : Frm E sel)
include X

theorem Frm.f1 : (if E.cdsize < 4 then 1 else 0) = 0 := by rw [if_neg]; have := X.lo; omega
theorem Frm.f2 : wslt (wadd E.cdsize M4) 96 = 0 := by
  have h1 := X.lo; have h2 := X.hi
  have : wadd E.cdsize M4 = E.cdsize - 4 := by
    show (E.cdsize + M4) % 2^256 = _
    unfold M4; omega
  rw [this, Host.wslt_small _ _ (by omega) (by decide), if_neg (by omega)]

variable {a p l : Nat} (A : Arg E a p l)
include A

theorem Arg.a1 : (if M64 < p then 1 else 0) = 0 := by rw [if_neg]; have := X.hi; have := A.fit; unfold M64; omega
theorem Arg.a2 : wadd 4 p = 4 + p := by have := X.hi; have := A.fit; show (4 + p) % 2^256 = _; omega
theorem Arg.a3 : wslt (wadd (4 + p) 31) E.cdsize = 1 := by
  have h1 := X.hi; have h2 := A.fit
  have : wadd (4 + p) 31 = 4 + p + 31 := by show (4 + p + 31) % 2^256 = _; omega
  rw [this, Host.wslt_small _ _ (by omega) (by omega), if_pos (by omega)]
theorem Arg.a4 : (if M64 < l then 1 else 0) = 0 := by rw [if_neg]; have := X.hi; have := A.fit; unfold M64; omega
theorem Arg.a5 : wadd (4 + p) 32 = 4 + p + 32 := by have := X.hi; have := A.fit; show (4 + p + 32) % 2^256 = _; omega
theorem Arg.a6 : (if E.cdsize < wadd (wadd (4 + p) l) 32 then 1 else 0) = 0 := by
  have h1 := X.hi; have h2 := A.fit
  have e1 : wadd (4 + p) l = 4 + p + l := by show (4 + p + l) % 2^256 = _; omega
  have e2 : wadd (4 + p + l) 32 = 4 + p + l + 32 := by show (4 + p + l + 32) % 2^256 = _; omega
  rw [e1, e2, if_neg (by omega)]
end

theorem sel_eq (x : Nat) : (if x = x then 1 else 0) = 1 := if_pos rfl

/-- After the checks of the ABI, entry with a word. -/
theorem play_hd1 {E : Env3} (X : Frm E 0x24ad318) {kp kl sp sl : Nat} (A : Arg E 4 kp kl) (B : Arg E 68 sp sl) (K : Nat)
    (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (ρ m : Nat → Nat) (rds : Nat) (buf : List Nat)
    (h : ∀ ρ', ρ' 0 = ρ 0 → ρ' 5 = 0x24ad318 → ρ' 18 = kl → ρ' 20 = 4 + kp + 32 → ρ' 31 = sl → ρ' 33 = 4 + sp + 32 → ρ' 37 = cdword E.toEnv.cd 36 →
      ρ' 38 = (if K = kl then 1 else 0) → ρ' 39 = (if ρ' 38 = 0 then 1 else 0) → Q ρ' (mstore m 64 128) rds buf) :
    Play E Q (hd1 K) 1 ρ m rds buf := by
  play [hd1, X.f1, X.cv, X.sel, X.f2, sel_eq, A.hd, A.len, A.a1 X, A.a2 X, A.a3 X, A.a4 X, A.a5 X, A.a6 X, B.hd, B.len, B.a1 X, B.a2 X, B.a3 X, B.a4 X, B.a5 X, B.a6 X]
  apply h <;> rfl

set_option maxRecDepth 4000 in
/-- After the checks of the ABI, entry with a message. -/
theorem play_hd2 {E : Env3} (X : Frm E 0xde8f50a1) {kp kl mp ml sp sl : Nat} (A : Arg E 4 kp kl) (C : Arg E 36 mp ml) (B : Arg E 68 sp sl) (K : Nat)
    (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (ρ m : Nat → Nat) (rds : Nat) (buf : List Nat)
    (h : ∀ ρ', ρ' 0 = ρ 0 → ρ' 21 = kl → ρ' 23 = 4 + kp + 32 → ρ' 34 = ml → ρ' 36 = 4 + mp + 32 → ρ' 47 = sl → ρ' 49 = 4 + sp + 32 →
      ρ' 53 = (if K = kl then 1 else 0) → ρ' 54 = (if ρ' 53 = 0 then 1 else 0) → Q ρ' (mstore m 64 128) rds buf) :
    Play E Q (hd2 K) 1 ρ m rds buf := by
  play [hd2, X.f1, X.cv, X.sel, X.f2, sel_eq, A.hd, A.len, A.a1 X, A.a2 X, A.a3 X, A.a4 X, A.a5 X, A.a6 X, B.hd, B.len, B.a1 X, B.a2 X, B.a3 X, B.a4 X, B.a5 X, B.a6 X,
    C.hd, C.len, C.a1 X, C.a2 X, C.a3 X, C.a4 X, C.a5 X, C.a6 X]
  apply h <;> rfl

theorem gd_l (a b : List Nat) (i : Nat) (h : i < a.length) : (a ++ b).getD i 0 = a.getD i 0 := by
  rw [List.getD_eq_getElem?_getD, List.getElem?_append_left h, List.getD_eq_getElem?_getD]
theorem gd_r (a b : List Nat) (i : Nat) (h : a.length ≤ i) : (a ++ b).getD i 0 = b.getD (i - a.length) 0 := by
  rw [List.getD_eq_getElem?_getD, List.getElem?_append_right h, List.getD_eq_getElem?_getD]

/-- n bytes of the calldata. -/
def cdL (E : Env3) (s n : Nat) : List Nat := (List.range n).map fun i => (E.toEnv.cd (s + i)).toNat

theorem cdL_len (E : Env3) (s n : Nat) : (cdL E s n).length = n := by simp [cdL]
theorem cdL_get (E : Env3) (s n i : Nat) (h : i < n) : (cdL E s n).getD i 0 = (E.toEnv.cd (s + i)).toNat := by
  unfold cdL; rw [Host.getD_range_map n _ i h]
theorem cdL_lt (E : Env3) (s n : Nat) : ∀ v ∈ cdL E s n, v < 256 := by
  intro v hv
  obtain ⟨i, _, rfl⟩ := List.mem_map.mp hv
  exact UInt8.toNat_lt _

theorem wm_byte {m : Nat → Nat} (hm : ∀ x, m x < 256) (a : Nat) (l : List Nat) (hl : ∀ v ∈ l, v < 256) : ∀ x, writeMem m a l x < 256 := by
  intro x
  by_cases h : a ≤ x ∧ x < a + l.length
  · obtain ⟨i, rfl⟩ : ∃ i, x = a + i := ⟨x - a, by omega⟩
    rw [MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega), List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega)]
    exact hl _ (List.getElem_mem _)
  · rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega)]; exact hm x

/-- The memory once the call data of the helper are at 160: fp the free pointer, T the message. -/
structure Io (E : Env3) (m : Nat → Nat) (fp tg sd o : Nat) (T : List Nat) : Prop where
  lt : ∀ x, m x < 256
  w64 : wordAt m 64 = fp
  io : readMem m 160 (641 + T.length) = tg :: cdL E (sd + o) 600 ++ (cdL E sd 40 ++ T)

theorem io_mem (E : Env3) (m : Nat → Nat) (hm : ∀ x, m x < 256) (fp tg sd o : Nat) (htg : tg < 256) (T : List Nat) (hw : wordAt m 64 = fp)
    (hT : ∀ i, i < T.length → m (801 + i) = T.getD i 0) :
    Io E (writeMem (writeMem (writeMem m 160 [tg % 256]) 161 (cdL E (sd + o) 600)) 761 (cdL E sd 40)) fp tg sd o T := by
  have l1 := cdL_len E (sd + o) 600
  have l2 := cdL_len E sd 40
  have out : ∀ x, x < 160 ∨ 801 ≤ x → writeMem (writeMem (writeMem m 160 [tg % 256]) 161 (cdL E (sd + o) 600)) 761 (cdL E sd 40) x = m x := by
    intro x h
    rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by simp only [List.length_singleton]; omega)]
  refine ⟨wm_byte (wm_byte (wm_byte hm _ _ (by intro v hv; rw [List.mem_singleton.mp hv]; exact Nat.mod_lt _ (by decide))) _ _ (cdL_lt E _ _)) _ _ (cdL_lt E _ _), ?_, ?_⟩
  · rw [← hw]; exact Rec.wordAt_congr _ _ _ fun j hj => out _ (by omega)
  · refine Host.rm_of_getD _ _ _ _ (by rw [List.length_append, List.length_append, List.length_cons, l1, l2]; omega) fun i hi => ?_
    by_cases h0 : i = 0
    · subst h0
      rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by simp)]
      exact Nat.mod_eq_of_lt htg
    · by_cases h1 : i < 601
      · rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), show 160 + i = 161 + (i - 1) by omega, MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega)]
        rw [gd_l _ _ _ (by rw [List.length_cons, l1]; exact h1)]
        obtain ⟨j, rfl⟩ : ∃ j, i = j + 1 := ⟨i - 1, by omega⟩
        rw [List.getD_cons_succ]; rfl
      · rw [gd_r _ _ _ (by rw [List.length_cons, l1]; omega), List.length_cons, l1]
        by_cases h2 : i < 641
        · rw [show 160 + i = 761 + (i - 601) by omega, MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega), gd_l _ _ _ (by omega)]
        · rw [out _ (by omega), show 160 + i = 801 + (i - 641) by omega, hT _ (by omega), gd_r _ _ _ (by omega), l2, show i - 601 - 40 = i - 641 by omega]

theorem w_same (m : Nat → Nat) (a v : Nat) (hv : v < 2^256) : wordAt (mstore m a v) a = v := by rw [mstore_word, Nat.mod_eq_of_lt hv]
theorem w_other (m : Nat → Nat) (d v a : Nat) (h : a + 32 ≤ d ∨ d + 32 ≤ a) : wordAt (mstore m d v) a = wordAt m a :=
  Rec.wordAt_congr _ _ _ fun j _ => mstore_other m d v _ (by omega)

/-- The call data for a word. -/
theorem play_tl1 {E : Env3} (S tg o : Nat) (htg : tg < 256) (sd : Nat) (hsd : sd + o < 2^64)
    (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (ρ m0 : Nat → Nat) (hm : ∀ x, m0 x < 256) (rds : Nat) (buf : List Nat)
    (h31 : ρ 31 = S) (h33 : ρ 33 = sd) (h37 : ρ 37 = cdword E.toEnv.cd 36) (h38 : ρ 38 = 1)
    (h : ∀ ρ' m', ρ' 0 = ρ 0 → ρ' 5 = ρ 5 → ρ' 20 = ρ 20 → ρ' 33 = sd → ρ' 46 = 673 → ρ' 47 = 160 → Io E m' 864 tg sd o (cdL E 36 32) → Q ρ' m' rds buf) :
    Play E Q (tl1 S tg o) 40 ρ (mstore m0 64 128) rds buf := by
  have e42 : wordAt (mstore m0 64 128) 64 = 128 := w_same _ _ _ (by decide)
  have a1 : wadd 128 673 = 801 := by decide
  have a2 : wadd 128 736 = 864 := by decide
  have a3 : wadd 32 641 = 673 := by decide
  have a4 : wadd 128 32 = 160 := by decide
  have a5 : wadd sd o = sd + o := by show (sd + o) % 2^256 = _; omega
  have a6 : wadd 128 33 = 161 := by decide
  have a7 : wadd 128 633 = 761 := by decide
  have e45 : ∀ m : Nat → Nat, ∀ v, wordAt (mstore (mstore (mstore m 128 32) 801 v) 64 864) 128 = 32 := by
    intro m v
    rw [w_other _ _ _ _ (by decide), w_other _ _ _ _ (by decide), w_same _ _ _ (by decide)]
  play [tl1, h31, h33, h37, h38, e42, a1, a2, a3, a4, a5, a6, a7, e45, sel_eq]
  apply h <;> try rfl
  · exact h33
  · refine io_mem E _ (mstore_byte (mstore_byte (mstore_byte (mstore_byte hm _ _) _ _) _ _) _ _) 864 tg sd o htg _ (w_same _ _ _ (by decide)) ?_
    intro i hi
    rw [cdL_len] at hi
    rw [mstore_other _ _ _ _ (by omega), Rec.mstore_in _ _ _ _ hi, cdL_get E _ _ _ hi, Dec.cdword_bt _ _ _ hi]

/-- A round down to a multiple of 32. -/
theorem and_m32 (x : Nat) (h : x < 2^256) : wand x M32 = x / 32 * 32 := by
  have e : M32 = (2^251 - 1) * 2^5 := by decide
  show x &&& M32 = x / 2^5 * 2^5
  rw [e]
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_and, Nat.testBit_mul_two_pow, Nat.testBit_mul_two_pow, Nat.testBit_two_pow_sub_one, Nat.testBit_div_two_pow]
  by_cases h5 : 5 ≤ i
  · rw [show i - 5 + 5 = i by omega]
    by_cases h2 : i - 5 < 251
    · simp [h5, h2]
    · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le h (Nat.pow_le_pow_right (by decide) (by omega)))]; simp
  · simp [h5]

/-- The free pointer after a message of l bytes. -/
def fpm (l : Nat) : Nat := (864 + l) / 32 * 32

/-- The call data for a message. -/
theorem play_tl2 {E : Env3} (S tg o : Nat) (htg : tg < 256) (sd md ml : Nat) (hsd : sd + o < 2^64) (hml : ml < 2^32)
    (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (ρ m0 : Nat → Nat) (hm : ∀ x, m0 x < 256) (rds : Nat) (buf : List Nat)
    (h47 : ρ 47 = S) (h49 : ρ 49 = sd) (h34 : ρ 34 = ml) (h36 : ρ 36 = md) (h53 : ρ 53 = 1)
    (h : ∀ ρ' m', ρ' 0 = ρ 0 → ρ' 23 = ρ 23 → ρ' 49 = sd → ρ' 63 = 641 + ml → ρ' 64 = 160 → Io E m' (fpm ml) tg sd o (cdL E md ml) → Q ρ' m' rds buf) :
    Play E Q (tl2 S tg o) 55 ρ (mstore m0 64 128) rds buf := by
  have e57 : wordAt (mstore m0 64 128) 64 = 128 := w_same _ _ _ (by decide)
  have a1 : wadd 128 673 = 801 := by decide
  have a2 : wadd (wadd 128 ml) 736 = 864 + ml := by show ((128 + ml) % 2^256 + 736) % 2^256 = _; omega
  have a2' : wand (864 + ml) M32 = fpm ml := and_m32 _ (by omega)
  have a3 : wadd ml 641 = 641 + ml := by show (ml + 641) % 2^256 = _; omega
  have a4 : wadd 128 32 = 160 := by decide
  have a5 : wadd sd o = sd + o := by show (sd + o) % 2^256 = _; omega
  have a6 : wadd 128 33 = 161 := by decide
  have a7 : wadd 128 633 = 761 := by decide
  have fl : fpm ml < 2^256 := by unfold fpm; omega
  have e62 : ∀ (m : Nat → Nat) (l : List Nat), wordAt (mstore (writeMem (mstore m 128 ml) 801 l) 64 (fpm ml)) 128 = ml := by
    intro m l
    rw [w_other _ _ _ _ (by decide), Rec.wordAt_congr _ (mstore m 128 ml) _ (fun j hj => MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega)), w_same _ _ _ (by omega)]
  play [tl2, h47, h49, h34, h36, h53, e57, a1, a2, a2', a3, a4, a5, a6, a7, e62, sel_eq]
  apply h <;> try rfl
  · exact h49
  · have hc := cdL_len E md ml
    have g := io_mem E (mstore (writeMem (mstore (mstore m0 64 128) 128 ml) 801 (cdL E md ml)) 64 (fpm ml))
      (mstore_byte (wm_byte (mstore_byte (mstore_byte hm _ _) _ _) _ _ (cdL_lt E _ _)) _ _) (fpm ml) tg sd o htg (cdL E md ml) (w_same _ _ _ fl) (by
        intro i hi
        rw [mstore_other _ _ _ _ (by omega), MLDSA.KS.Evm2.writeMem_in _ _ _ _ hi])
    exact g

/-- The stored key after the free pointer: n bytes of the account a, without the first one. -/
structure Key (E : Env3) (m m1 : Nat → Nat) (fp n a : Nat) : Prop where
  lt : ∀ x, m1 x < 256
  w64 : wordAt m1 64 = fp + n
  low : ∀ x, 96 ≤ x → x < fp → m1 x = m x
  key : ∀ i, i < n → m1 (fp + i) = E.extcode a (1 + i)

theorem key_mem (E : Env3) (m : Nat → Nat) (hm : ∀ x, m x < 256) (fp n a : Nat) (h1 : 96 ≤ fp) (h2 : fp + n < 2^256) (he : ∀ i, E.extcode a i < 256) :
    Key E m (writeMem (mstore m 64 (fp + n)) fp ((List.range n).map fun i => E.extcode a (1 + i))) fp n a := by
  have hl : ((List.range n).map fun i => E.extcode a (1 + i)).length = n := by simp
  refine ⟨wm_byte (mstore_byte hm _ _) _ _ (by intro v hv; obtain ⟨i, _, rfl⟩ := List.mem_map.mp hv; exact he _), ?_, ?_, ?_⟩
  · rw [Rec.wordAt_congr _ (mstore m 64 (fp + n)) _ (fun j hj => MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega)), w_same _ _ _ h2]
  · intro x a b
    rw [MLDSA.KS.Evm2.writeMem_out _ _ _ _ (by omega), mstore_other _ _ _ _ (by omega)]
  · intro i hi
    rw [MLDSA.KS.Evm2.writeMem_in _ _ _ _ (by omega), Host.getD_range_map n _ i hi]

theorem play_tp1 {E : Env3} (n fp : Nat) (h1 : 96 ≤ fp) (h2 : fp + n < 2^256) (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (ρ m : Nat → Nat)
    (hm : ∀ x, m x < 256) (he : ∀ i, E.extcode (wshr 96 (cdword E.toEnv.cd (ρ 20))) i < 256) (rds : Nat) (buf : List Nat) (hw : wordAt m 64 = fp)
    (h : ∀ ρ' m', (∀ i, i < 51 → ρ' i = ρ i) → ρ' 51 = fp → Key E m m' fp n (wshr 96 (cdword E.toEnv.cd (ρ 20))) → Q ρ' m' rds buf) :
    Play E Q (tp1 n) 51 ρ m rds buf := by
  have a1 : wadd fp n = fp + n := Nat.mod_eq_of_lt h2
  play [tp1, hw, a1]
  apply h
  · intro i hi
    simp only [upd]
    repeat rw [if_neg (by omega)]
  · rfl
  · exact key_mem E m hm fp n _ h1 h2 he

theorem play_tp2 {E : Env3} (n fp : Nat) (h1 : 96 ≤ fp) (h2 : fp + n < 2^256) (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (ρ m : Nat → Nat)
    (hm : ∀ x, m x < 256) (he : ∀ i, E.extcode (wshr 96 (cdword E.toEnv.cd (ρ 23))) i < 256) (rds : Nat) (buf : List Nat) (hw : wordAt m 64 = fp)
    (h : ∀ ρ' m', (∀ i, i < 68 → ρ' i = ρ i) → ρ' 68 = fp → Key E m m' fp n (wshr 96 (cdword E.toEnv.cd (ρ 23))) → Q ρ' m' rds buf) :
    Play E Q (tp2 n) 68 ρ m rds buf := by
  have a1 : wadd fp n = fp + n := Nat.mod_eq_of_lt h2
  play [tp2, hw, a1]
  apply h
  · intro i hi
    simp only [upd]
    repeat rw [if_neg (by omega)]
  · rfl
  · exact key_mem E m hm fp n _ h1 h2 he

/-! A wrong length: FAIL. -/

theorem and_same (f : Nat) : wand f f = f := Nat.and_self _

/-- The memory that a refused call returns: the word f at 128. -/
def BadAt (f : Nat) (m : Nat → Nat) : Prop := readMem m 128 32 = w32 f

theorem w32_mem (m : Nat → Nat) (a v : Nat) : readMem (mstore m a v) a 32 = w32 v := by
  refine Host.rm_of_getD _ _ _ _ (by rw [w32, List.length_map, List.length_range]) fun i hi => ?_
  rw [Rec.mstore_in _ _ _ _ hi, w32, Host.getD_range_map 32 _ i hi]
  exact if_pos hi

theorem bad_mem (f : Nat) (m : Nat → Nat) : BadAt f (mstore m 128 f) := w32_mem m 128 f

theorem play_bk1 {E : Env3} (f : Nat) (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (ρ m0 : Nat → Nat) (rds : Nat) (buf : List Nat)
    (h38 : ρ 38 = 0) (h39 : ρ 39 = 1) (h : ∀ ρ' m', ρ' 40 = 128 → BadAt f m' → Q ρ' m' rds buf) : Play E Q (bk1 f) 40 ρ (mstore m0 64 128) rds buf := by
  have e : wordAt (mstore m0 64 128) 64 = 128 := w_same _ _ _ (by decide)
  play [bk1, h38, h39, e, and_same]
  exact h _ _ rfl (bad_mem _ _)

theorem play_bk2 {E : Env3} (f : Nat) (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (ρ m0 : Nat → Nat) (rds : Nat) (buf : List Nat)
    (h38 : ρ 53 = 0) (h39 : ρ 54 = 1) (h : ∀ ρ' m', ρ' 55 = 128 → BadAt f m' → Q ρ' m' rds buf) : Play E Q (bk2 f) 55 ρ (mstore m0 64 128) rds buf := by
  have e : wordAt (mstore m0 64 128) 64 = 128 := w_same _ _ _ (by decide)
  play [bk2, h38, h39, e, and_same]
  exact h _ _ rfl (bad_mem _ _)

theorem play_bs1 {E : Env3} (S f : Nat) (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (ρ m0 : Nat → Nat) (rds : Nat) (buf : List Nat)
    (h38 : ρ 38 = 1) (h31 : ρ 31 ≠ S) (h : ∀ ρ' m', ρ' 42 = 128 → BadAt f m' → Q ρ' m' rds buf) : Play E Q (bs1 S f) 40 ρ (mstore m0 64 128) rds buf := by
  have e : wordAt (mstore m0 64 128) 64 = 128 := w_same _ _ _ (by decide)
  have e2 : (if ρ 31 = S then 1 else 0) = 0 := if_neg h31
  play [bs1, h38, e, e2, and_same]
  exact h _ _ rfl (bad_mem _ _)

theorem play_bs2 {E : Env3} (S f : Nat) (Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop) (ρ m0 : Nat → Nat) (rds : Nat) (buf : List Nat)
    (h38 : ρ 53 = 1) (h31 : ρ 47 ≠ S) (h : ∀ ρ' m', ρ' 57 = 128 → BadAt f m' → Q ρ' m' rds buf) : Play E Q (bs2 S f) 55 ρ (mstore m0 64 128) rds buf := by
  have e : wordAt (mstore m0 64 128) 64 = 128 := w_same _ _ _ (by decide)
  have e2 : (if ρ 47 = S then 1 else 0) = 0 := if_neg h31
  play [bs2, h38, e, e2, and_same]
  exact h _ _ rfl (bad_mem _ _)

def br1 : List Bool := [false, false, true, true, true, true, true, true, true, true, true, true]
def br2 : List Bool := [false, true, true, true, false, true, true, true, true, true, true, true, true, true, true, true, true, true, true]

/-- The walks of the entries of one contract. n = 0: the key is in the calldata; else the length of the stored key. q: the start
    of the arithmetic, with the stacks s1 and s2; e: the RETURN of a wrong length. -/
structure FWalk (I : Img) (K S tg o n q e : Nat) (s1 s2 : List Sl) : Prop where
  w1 : walk I q 3000 0 [] 1 (br1 ++ [false, true]) = some (hd1 K ++ (tl1 S tg o ++ if n = 0 then [] else tp1 n), q, s1)
  w1k : walk I e 3000 0 [] 1 (br1 ++ [true, false]) = some (hd1 K ++ bk1 FAILW, e, [.v 40, .c 32, .v 5])
  w1s : walk I e 3000 0 [] 1 (br1 ++ [false, false]) = some (hd1 K ++ bs1 S FAILW, e, [.v 42, .c 32, .v 5])
  w2 : walk I q 3000 0 [] 1 (br2 ++ [false, true]) = some (hd2 K ++ (tl2 S tg o ++ if n = 0 then [] else tp2 n), q, s2)
  w2k : walk I e 3000 0 [] 1 (br2 ++ [true, false]) = some (hd2 K ++ bk2 FAILW, e, [.v 55, .c 32])
  w2s : walk I e 3000 0 [] 1 (br2 ++ [false, false]) = some (hd2 K ++ bs2 S FAILW, e, [.v 57, .c 32])
  ret : isEf I e 0xf3 = true

end Falcon4x
