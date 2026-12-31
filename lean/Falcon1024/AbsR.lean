/- SPDX-License-Identifier: MIT
   _absorbState from its entry to the start of the sampler. -/
import Falcon1024.AbsP
set_option autoImplicit false

namespace Falcon1024
open MLDSA.KS.Q (rm_getD rm_length rm_ext wm_in wm_out)
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim MLDSA.KS.Host

theorem wU : walk img 7438 900 7424 stB 9 [] = some ([], 7438, [.c 0, .v 5, .v 7, .c 0, .v 6, .c 38654705664, .c 1344, .v 8, .v 0]) := by decide +kernel

section
variable {F : Nat → Nat} {E : Env3} (hI : img.Ok F E) (hs : E.cdsize < 2^64) (hz : ∀ x, E.cdsize ≤ x → (E.toEnv.cd x).toNat = 0) {T : List Nat} (hF : F 0 < 2^256)
  (hP : PermH E (F 0))
include hI hs hF hz hP

theorem absorb_run {p n2 X : Nat} {salt msg : List Nat} {m : Nat → Nat} {r : Nat} {b : List Nat} (hm : ∀ a, m a < 256) (hr : r < 2^256) (hX : X < 2^41) (hml : msg.length < 2^33)
    (h64 : wordAt m 64 = X) (hp : wordAt m p = 64) (M : MsgM m salt msg) (hlo : 4416 + msg.length ≤ X) (hpX : p + 32 ≤ X) (hn2 : n2 < 2^64) :
    ∃ m' r' b', r' < 2^256 ∧ Run E ⟨7222, [p, n2, 4288, 1344, 4384, F 0] ++ T, m, r⟩ b
        ⟨7438, [0, p, X, 0, n2, 38654705664, 1344, X + 96, F 0] ++ T, m', r'⟩ b' ∧
      (∀ a, m' a < 256) ∧ StAt m' (X + 96) (absorb keccakF (salt ++ msg)) ∧ (∀ x, 96 ≤ x → x < X → m' x = m x) := by
  obtain ⟨l1, l2, sl, b1, b2⟩ := M
  obtain ⟨m1, r1, G⟩ : ∃ m1, Run E ⟨7222, [p, n2, 4288, 1344, 4384, F 0] ++ T, m, r⟩ b
        ⟨7416, blS (F 0) (X + 928) (X + 608) ((40 + msg.length) / 136 + 1) 0 p n2 X (X + 96) ++ T, m1, r⟩ b ∧ GP m m1 X msg.length (136 * ((40 + msg.length) / 136 + 1)) salt msg := by
    have pl := prel_play hI hs hz hF (E := E) (F := F) (p := p) (n2 := n2) (r := r) (b := b) hm hX hml h64 hp l1 l2 sl rfl b1 b2 hlo rfl rfl
      (Q := fun ρ' m1 r' buf' => Sim.vals ρ' [.v 41, .v 56, .v 18, .c 0, .v 1, .v 2, .v 5, .c 1344, .v 12, .v 0] =
        blS (F 0) (X + 928) (X + 608) ((40 + msg.length) / 136 + 1) 0 p n2 X (X + 96) ∧ GP m m1 X msg.length (136 * ((40 + msg.length) / 136 + 1)) salt msg ∧ r' = r ∧ buf' = b)
      (fun ρ m' a c5 c12 c18 c41 c56 g => ⟨by
        show [ρ 41, ρ 56, ρ 18, 0, ρ 1, ρ 2, ρ 5, 1344, ρ 12, ρ 0] = _
        rw [c5, c12, c18, c41, c56, a 0 (by decide), a 1 (by decide), a 2 (by decide)]; rfl, g, rfl, rfl⟩)
    obtain ⟨ρ', m1, r1, b1', ⟨q, g, rfl, rfl⟩, w⟩ := walk_run (T := T) hI _ _ _ _ _ _ _ _ wA (by decide) bA _ m r b (fun i hi => by have hi : i < 1 := hi; rw [show i = 0 by omega]; rfl) pl
    rw [q] at w
    exact ⟨m1, w, g⟩
  have hl : (salt ++ msg).length = 40 + msg.length := by rw [List.length_append, sl]
  obtain ⟨m2, r2, b2', h2, R2, hm2, st2, f2⟩ := blocks_step hI hs (T := T) hF hP (nb := (40 + msg.length) / 136 + 1) (s1 := p) (n2 := n2) (buf := X) (by omega) (by omega) hn2 (by omega)
    ((40 + msg.length) / 136 + 1) (ptr := X + 928) (i := 0) (b := b) (Nat.zero_add _) (by omega) G.b hr (fun _ => Nat.two_pow_pos _) G.z (by omega)
  refine ⟨m2, r2, b2', h2, run_trans r1 (run_trans R2 ?_), hm2, ?_, fun x h1 h2 => (f2 x (by omega)).trans (G.f x h1 h2)⟩
  · exact seg hI rfl wU (by decide) bB [X + 928 + 136 * ((40 + msg.length) / 136 + 1), X + 608, (40 + msg.length) / 136 + 1, (40 + msg.length) / 136 + 1, p, n2, X, X + 96] rfl ⟨rfl, rfl, rfl, rfl⟩
  · have e := absorb_mem (M := m1) (ptr := X + 928) (I := salt ++ msg) (by rw [hl]; exact G.t) (by rw [hl]; exact G.p)
    rw [hl] at e
    rw [← e]; exact st2
end

end Falcon1024
