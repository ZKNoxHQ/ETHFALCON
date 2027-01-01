/- SPDX-License-Identifier: MIT
   The sampler of the hash-to-point kernel, one group of sixteen (or four) candidates: the word of the candidates loses the
   rejected fields, is stored, and the store address goes down by two bytes for each accepted one. -/
import Falcon512.H.SmpD
import Falcon4x.SampG
import Falcon1024.EvL
import Falcon1024.SmpG
set_option autoImplicit false

namespace Falcon512.H
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim
open Falcon1024 (Evt bdS_all pw_and pw_add pw_shr pw_xor pw_sub wadd_comm wxor_comm ffb_lit k8_R)

/-- The number of candidates of group g. -/
def fld (g : Nat) : Nat := if g = 4 then 4 else 16

def M7 : Nat := 57895161181645529494837117048595051142566530671229791132691030063130991362047
def CF : Nat := 7228281636833151071607978937522579248153315133396437742968199834842032705531
def H8 : Nat := 57896928055670665928733867960092856710703453994410772906766553944782138277888

def evT : List Evt := [.pu 22 [.c M7, .v 1], .pu 1 [.c CF, .v 3], .pu 22 [.v 1, .v 4], .pu 22 [.c H8, .v 5]]
def evL : List Evt := [.pu 3 [.c 0, .v 1], .pu 22 [.v 1, .v 5], .pu 24 [.v 6, .v 1], .pu 28 [.c 16, .v 7], .pu 28 [.c 16, .v 3],
  .pu 3 [.v 6, .c 1], .pu 24 [.v 9, .v 3], .pu 22 [.v 11, .v 10], .pu 24 [.v 12, .v 9], .pu 1 [.c 2, .v 2]]

theorem wFast : ∀ g, g < 5 → walk img (12325 + 228 * g) 400 (12152 + 228 * g) [.v 1, .v 2] 3 [true] =
    some (evT ++ [.jz (.v 6) true, .wr 82 [.v 2, .v 1], .pu 3 [.v 2, .c (2 * fld g)]], 12325 + 228 * g, [.v 7]) := by decide +kernel
theorem wSlow : ∀ g, g < 5 → walk img (12281 + 228 * g) 400 (12152 + 228 * g) [.v 1, .v 2] 3 [false] =
    some (evT ++ [.jz (.v 6) false, .pu 28 [.c 15, .v 6]], 12281 + 228 * g, [.v 7, .c (2^256 - 2 * fld g), .v 1, .v 2]) := by decide +kernel
theorem wLoop : ∀ g, g < 5 → walk img (12281 + 228 * g) 400 (12281 + 228 * g) [.v 1, .v 2, .v 3, .v 4] 5 [false] =
    some (evL ++ [.jz (.v 8) false], 12281 + 228 * g, [.v 8, .v 14, .v 13, .v 4]) := by decide +kernel
theorem wExit : ∀ g, g < 5 → walk img (12325 + 228 * g) 400 (12281 + 228 * g) [.v 1, .v 2, .v 3, .v 4] 5 [true] =
    some (evL ++ [.jz (.v 8) true, .wr 82 [.v 4, .v 13], .pu 1 [.v 14, .v 4]], 12325 + 228 * g, [.v 15]) := by decide +kernel
theorem bd2 : ∀ a ∈ [Sl.v 1, .v 2], a.bd 3 := bdS_all (by decide +kernel)
theorem bd4 : ∀ a ∈ [Sl.v 1, .v 2, .v 3, .v 4], a.bd 5 := bdS_all (by decide +kernel)
theorem img_nf : img.nf = 1 := rfl
theorem M7_lit : M7 = R16 0x7fff := by decide +kernel
theorem CF_lit : CF = R16 0xffb := by decide +kernel
theorem H8_lit : H8 = R16 0x8000 := by decide +kernel

/-- The mask of the fields to reject. -/
def rj (w : Nat) : Nat := wand (wand (wadd (wand w (R16 0x7fff)) (R16 0xffb)) w) (R16 0x8000)
theorem rj_lt {w : Nat} (_ : w < 2^256) : rj w < 2^256 := by unfold rj; rw [wand_comm]; exact wand_lt _ _ (by decide +kernel)

/-- The word without its lowest rejected field; b: one flag at the bottom of each rejected field. -/
def nxw (w b : Nat) : Nat := wxor (wand (wxor (wshr 16 w) w) (wsub (wand b (wsub 0 b)) 1)) (wshr 16 w)
def nxb (b : Nat) : Nat := wshr 16 (wxor (wand b (wsub 0 b)) b)

section
variable {E : Env3} (hE : HCode E sJds) {T : List Nat} {m : Nat → Nat} {r : Nat} {b : List Nat}
include hE

theorem seg_fast {g w sp : Nat} (hg : g < 5) (h0 : rj w = 0) :
    Run E ⟨12152 + 228 * g, [w, sp] ++ T, m, r⟩ b ⟨12325 + 228 * g, [wsub sp (2 * fld g)] ++ T, mstore m sp w, r⟩ b := by
  refine seg (img_ok hE) img_nf (wFast g hg) (by decide) bd2 [w, sp] rfl ?_
  intro v3 h3
  have h3 := h3.trans (pw_and E M7 w _ _)
  intro v4 h4
  have h4 := h4.trans (pw_add E CF v3 _ _)
  intro v5 h5
  have h5 := h5.trans (pw_and E w v4 _ _)
  intro v6 h6
  have h6 := h6.trans (pw_and E H8 v5 _ _)
  have e6 : v6 = rj w := by
    rw [h6, h5, h4, h3, M7_lit, CF_lit, H8_lit, wand_comm (R16 0x8000), wand_comm w, wadd_comm (R16 0xffb), wand_comm (R16 0x7fff)]; rfl
  refine ⟨e6.trans h0, trivial, ?_⟩
  intro m' hm
  intro v7 h7
  have h7 := h7.trans (pw_sub E sp (2 * fld g) _ _)
  refine ⟨?_, hm, rfl, rfl⟩
  rw [← h7]; rfl

theorem seg_slow {g w sp : Nat} (hg : g < 5) (h0 : rj w ≠ 0) :
    Run E ⟨12152 + 228 * g, [w, sp] ++ T, m, r⟩ b ⟨12281 + 228 * g, [wshr 15 (rj w), (2^256 - 2 * fld g), w, sp] ++ T, m, r⟩ b := by
  refine seg (img_ok hE) img_nf (wSlow g hg) (by decide) bd2 [w, sp] rfl ?_
  intro v3 h3
  have h3 := h3.trans (pw_and E M7 w _ _)
  intro v4 h4
  have h4 := h4.trans (pw_add E CF v3 _ _)
  intro v5 h5
  have h5 := h5.trans (pw_and E w v4 _ _)
  intro v6 h6
  have h6 := h6.trans (pw_and E H8 v5 _ _)
  have e6 : v6 = rj w := by
    rw [h6, h5, h4, h3, M7_lit, CF_lit, H8_lit, wand_comm (R16 0x8000), wand_comm w, wadd_comm (R16 0xffb), wand_comm (R16 0x7fff)]; rfl
  refine ⟨fun h => h0 (e6.symm.trans h), ?_⟩
  intro v7 h7
  have h7 := h7.trans (pw_shr E 15 v6 _ _)
  refine ⟨?_, rfl, rfl, rfl⟩
  rw [← e6, ← h7]; rfl

theorem seg_loop {g f c w sp : Nat} (hg : g < 5) (h0 : nxb f ≠ 0) :
    Run E ⟨12281 + 228 * g, [f, c, w, sp] ++ T, m, r⟩ b ⟨12281 + 228 * g, [nxb f, wadd 2 c, nxw w f, sp] ++ T, m, r⟩ b := by
  refine seg (img_ok hE) img_nf (wLoop g hg) (by decide) bd4 [f, c, w, sp] rfl ?_
  intro v5 h5
  have h5 := h5.trans (pw_sub E 0 f _ _)
  intro v6 h6
  have h6 := h6.trans (pw_and E f v5 _ _)
  intro v7 h7
  have h7 := h7.trans (pw_xor E v6 f _ _)
  intro v8 h8
  have h8 := h8.trans (pw_shr E 16 v7 _ _)
  intro v9 h9
  have h9 := h9.trans (pw_shr E 16 w _ _)
  intro v10 h10
  have h10 := h10.trans (pw_sub E v6 1 _ _)
  intro v11 h11
  have h11 := h11.trans (pw_xor E v9 w _ _)
  intro v12 h12
  have h12 := h12.trans (pw_and E v11 v10 _ _)
  intro v13 h13
  have h13 := h13.trans (pw_xor E v12 v9 _ _)
  intro v14 h14
  have h14 := h14.trans (pw_add E 2 c _ _)
  have e8 : v8 = nxb f := by rw [h8, h7, h6, h5]; rfl
  have e13 : v13 = nxw w f := by rw [h13, h12, h11, h10, h9, h6, h5]; rfl
  refine ⟨fun h => h0 (e8.symm.trans h), ?_, rfl, rfl, rfl⟩
  rw [← e8, ← e13, ← h14]; rfl

theorem seg_exit {g f c w sp : Nat} (hg : g < 5) (h0 : nxb f = 0) :
    Run E ⟨12281 + 228 * g, [f, c, w, sp] ++ T, m, r⟩ b ⟨12325 + 228 * g, [wadd (wadd 2 c) sp] ++ T, mstore m sp (nxw w f), r⟩ b := by
  refine seg (img_ok hE) img_nf (wExit g hg) (by decide) bd4 [f, c, w, sp] rfl ?_
  intro v5 h5
  have h5 := h5.trans (pw_sub E 0 f _ _)
  intro v6 h6
  have h6 := h6.trans (pw_and E f v5 _ _)
  intro v7 h7
  have h7 := h7.trans (pw_xor E v6 f _ _)
  intro v8 h8
  have h8 := h8.trans (pw_shr E 16 v7 _ _)
  intro v9 h9
  have h9 := h9.trans (pw_shr E 16 w _ _)
  intro v10 h10
  have h10 := h10.trans (pw_sub E v6 1 _ _)
  intro v11 h11
  have h11 := h11.trans (pw_xor E v9 w _ _)
  intro v12 h12
  have h12 := h12.trans (pw_and E v11 v10 _ _)
  intro v13 h13
  have h13 := h13.trans (pw_xor E v12 v9 _ _)
  intro v14 h14
  have h14 := h14.trans (pw_add E 2 c _ _)
  have e8 : v8 = nxb f := by rw [h8, h7, h6, h5]; rfl
  have e13 : v13 = nxw w f := by rw [h13, h12, h11, h10, h9, h6, h5]; rfl
  refine ⟨e8.trans h0, trivial, ?_⟩
  intro m' hm
  intro v15 h15
  have h15 := h15.trans (pw_add E v14 sp _ _)
  refine ⟨?_, hm.trans ?_, rfl, rfl⟩
  · rw [← h14, ← h15]; rfl
  · rw [← e13]; rfl

end

end Falcon512.H
