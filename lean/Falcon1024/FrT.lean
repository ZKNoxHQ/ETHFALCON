/- SPDX-License-Identifier: MIT
   The entry, after the checks of the ABI: the lengths, and the copy of the arguments. -/
import Falcon1024.FrW
set_option autoImplicit false

namespace Falcon1024
open Falcon4x MLDSA MLDSA.KS MLDSA.KS.Evm MLDSA.KS.Evm2 MLDSA.KS.Evm3 MLDSA.KS.Evm4 MLDSA.KS.H4 MLDSA.KS.H4.Sim

/-- The free pointer after the copies, for a message of n bytes. -/
def fpB (n : Nat) : Nat := 4416 + (31 + n) / 32 * 32

section
variable {E : Env3} (hi : E.cdsize < 2^32) {hp hl tp zp kp : Nat} (fh : 4 + hp + hl + 32 ≤ E.cdsize) (ft : 4 + tp + 40 + 32 ≤ E.cdsize)
include hi fh ft

theorem play_tl {Q : (Nat → Nat) → (Nat → Nat) → Nat → List Nat → Prop} {ρ m : Nat → Nat} (hm : ∀ x, m x < 256) {r : Nat} {b : List Nat}
    (c18 : ρ 18 = hl) (c20 : ρ 20 = 4 + hp + 32) (c31 : ρ 31 = 40) (c33 : ρ 33 = 4 + tp + 32) (c44 : ρ 44 = 64) (c46 : ρ 46 = 4 + zp + 32) (c58 : ρ 58 = 64) (c60 : ρ 60 = 4 + kp + 32) (c66 : ρ 66 = 0)
    (h : ∀ ρ', ρ' 0 = ρ 0 → ρ' 5 = ρ 5 → ρ' 70 = 128 → ρ' 78 = 2208 → ρ' 91 = 4288 → ρ' 108 = 4384 →
      Q ρ' (memF m (cdL E E.cdsize 2048) (cdL E (4 + zp + 32) 2048) (cdL E (4 + kp + 32) 2048) (cdL E (4 + tp + 32) 40) (cdL E (4 + hp + 32) hl) (fpB hl)) r b) :
    Play E Q fTl 67 ρ (mstore m 64 128) r b := by
  have FM := memF_ok (m := m) hm (O := cdL E E.cdsize 2048) (Z := cdL E (4 + zp + 32) 2048) (K := cdL E (4 + kp + 32) 2048) (S := cdL E (4 + tp + 32) 40) (H := cdL E (4 + hp + 32) hl)
    (B := 4416 + ((31 + hl) / 32 * 32)) (cdL_len E _ _) (cdL_len E _ _) (cdL_len E _ _) (cdL_len E _ _) (cdL_lt E _ _) (cdL_lt E _ _) (cdL_lt E _ _) (cdL_lt E _ _) (cdL_lt E _ _) (by omega) (by rw [cdL_len]; omega)
  obtain ⟨m1, g1⟩ : ∃ m1, m1 = mstore m 64 128 := ⟨_, rfl⟩
  rw [← g1]
  refine ⟨c66, ?_⟩
  intro w67 h67
  have h67 : w67 = 0 := (h67.trans (pw_sub E (ρ 31) 40 _ _)).trans (by rw [c31]; decide)
  refine ⟨h67, ?_⟩
  intro w68 h68
  have h68 : w68 = 0 := (h68.trans (pw_sub E 64 (ρ 44) _ _)).trans (by rw [c44]; decide)
  refine ⟨h68, ?_⟩
  intro w69 h69
  have h69 : w69 = 0 := (h69.trans (pw_sub E 64 (ρ 58) _ _)).trans (by rw [c58]; decide)
  refine ⟨h69, ?_⟩
  intro w70 h70
  have h70 : w70 = 128 := (h70.trans (pw_mload E 64 _ _)).trans (by rw [g1]; exact w_same _ _ _ (by decide))
  intro w71 h71
  have h71 : w71 = 2080 := (h71.trans (pw_and E 2111 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 _ _)).trans (by decide)
  intro w72 h72
  have h72 : w72 = 2208 := (h72.trans (pw_add E w70 w71 _ _)).trans (by rw [h70, h71]; decide)
  intro w73 h73
  have h73 : w73 = 0 := (h73.trans (pw_lt E w72 w70 _ _)).trans (by rw [h72, h70]; decide)
  intro w74 h74
  have h74 : w74 = 0 := (h74.trans (pw_gt E w72 18446744073709551615 _ _)).trans (by rw [h72]; decide)
  intro w75 h75
  have h75 : w75 = 0 := (h75.trans (pw_or E w74 w73 _ _)).trans (by rw [h74, h73]; decide)
  refine ⟨h75, ?_⟩
  refine ⟨trivial, ?_⟩
  intro m2 g2
  have g2 : m2 = mstore m1 64 w72 := g2
  rw [h72] at g2
  have g2 : m2 = mstore m1 64 2208 := g2
  refine ⟨trivial, ?_⟩
  intro m3 g3
  have g3 : m3 = mstore m2 w70 64 := g3
  rw [h70] at g3
  have g3 : m3 = mstore m2 128 64 := g3
  intro w76 h76
  have h76 : w76 = 160 := (h76.trans (pw_add E w70 32 _ _)).trans (by rw [h70]; decide)
  intro w77 h77
  have h77 : w77 = E.cdsize := (h77.trans (pw_size E _ _)).trans (rfl)
  refine ⟨fun h => absurd h (by decide), ?_⟩
  intro m4 g4
  have g4 : m4 = writeMem m3 w76 (cdL E w77 2048) := g4
  rw [h76, h77] at g4
  have g4 : m4 = writeMem m3 160 (cdL E E.cdsize 2048) := g4
  have M4 : m4 = writeMem (mstore (mstore (mstore m 64 128) 64 2208) 128 64) 160 (cdL E E.cdsize 2048) := by rw [g4, g3, g2, g1]
  intro w78 h78
  have h78 : w78 = 2208 := (h78.trans (pw_mload E 64 _ _)).trans (by rw [M4]; exact read1 (cdL_len E _ _))
  intro w79 h79
  have h79 : w79 = 2080 := (h79.trans (pw_and E 2111 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 _ _)).trans (by decide)
  intro w80 h80
  have h80 : w80 = 4288 := (h80.trans (pw_add E w78 w79 _ _)).trans (by rw [h78, h79]; decide)
  intro w81 h81
  have h81 : w81 = 0 := (h81.trans (pw_lt E w80 w78 _ _)).trans (by rw [h80, h78]; decide)
  intro w82 h82
  have h82 : w82 = 0 := (h82.trans (pw_gt E w80 18446744073709551615 _ _)).trans (by rw [h80]; decide)
  intro w83 h83
  have h83 : w83 = 0 := (h83.trans (pw_or E w82 w81 _ _)).trans (by rw [h82, h81]; decide)
  refine ⟨h83, ?_⟩
  refine ⟨trivial, ?_⟩
  intro m5 g5
  have g5 : m5 = mstore m4 64 w80 := g5
  rw [h80] at g5
  have g5 : m5 = mstore m4 64 4288 := g5
  refine ⟨trivial, ?_⟩
  intro m6 g6
  have g6 : m6 = mstore m5 w78 64 := g6
  rw [h78] at g6
  have g6 : m6 = mstore m5 2208 64 := g6
  intro w84 h84
  have h84 : w84 = 2240 := (h84.trans (pw_add E w78 32 _ _)).trans (by rw [h78]; decide)
  intro w85 h85
  have h85 : w85 = E.cdsize := (h85.trans (pw_size E _ _)).trans (rfl)
  refine ⟨fun h => absurd h (by decide), ?_⟩
  intro m7 g7
  have g7 : m7 = writeMem m6 w84 (cdL E w85 2048) := g7
  rw [h84, h85] at g7
  have g7 : m7 = writeMem m6 2240 (cdL E E.cdsize 2048) := g7
  refine ⟨fun h => absurd h (by decide), ?_⟩
  intro m8 g8
  have g8 : m8 = writeMem m7 w76 (cdL E (ρ 46) 2048) := g8
  rw [h76, c46] at g8
  have g8 : m8 = writeMem m7 160 (cdL E (4 + zp + 32) 2048) := g8
  refine ⟨fun h => absurd h (by decide), ?_⟩
  intro m9 g9
  have g9 : m9 = writeMem m8 w84 (cdL E (ρ 60) 2048) := g9
  rw [h84, c60] at g9
  have g9 : m9 = writeMem m8 2240 (cdL E (4 + kp + 32) 2048) := g9
  have M9 : m9 = memA m (cdL E E.cdsize 2048) (cdL E (4 + zp + 32) 2048) (cdL E (4 + kp + 32) 2048) := by rw [g9, g8, g7, g6, g5, M4]; rfl
  intro w86 h86
  have h86 : w86 = E.cdsize := (h86.trans (pw_size E _ _)).trans (rfl)
  intro w87 h87
  have h87 : w87 = 0 := (h87.trans (pw_gt E (ρ 31) 18446744073709551615 _ _)).trans (by rw [c31]; decide)
  refine ⟨h87, ?_⟩
  intro w88 h88
  have h88 : w88 = 71 := (h88.trans (pw_add E 31 (ρ 31) _ _)).trans (by rw [c31]; decide)
  intro w89 h89
  have h89 : w89 = 64 := (h89.trans (pw_and E 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 w88 _ _)).trans (by rw [h88]; decide)
  intro w90 h90
  have h90 : w90 = 96 := (h90.trans (pw_add E 32 w89 _ _)).trans (by rw [h89]; decide)
  intro w91 h91
  have h91 : w91 = 4288 := (h91.trans (pw_mload E 64 _ _)).trans (by rw [M9]; exact (memA_words (cdL_len E _ _) (cdL_len E _ _) (cdL_len E _ _)).1)
  intro w92 h92
  have h92 : w92 = 127 := (h92.trans (pw_add E w90 31 _ _)).trans (by rw [h90]; decide)
  intro w93 h93
  have h93 : w93 = 96 := (h93.trans (pw_and E w92 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 _ _)).trans (by rw [h92]; decide)
  intro w94 h94
  have h94 : w94 = 4384 := (h94.trans (pw_add E w91 w93 _ _)).trans (by rw [h91, h93]; decide)
  intro w95 h95
  have h95 : w95 = 0 := (h95.trans (pw_lt E w94 w91 _ _)).trans (by rw [h94, h91]; decide)
  intro w96 h96
  have h96 : w96 = 0 := (h96.trans (pw_gt E w94 18446744073709551615 _ _)).trans (by rw [h94]; decide)
  intro w97 h97
  have h97 : w97 = 0 := (h97.trans (pw_or E w96 w95 _ _)).trans (by rw [h96, h95]; decide)
  refine ⟨h97, ?_⟩
  refine ⟨trivial, ?_⟩
  intro m10 g10
  have g10 : m10 = mstore m9 64 w94 := g10
  rw [h94] at g10
  have g10 : m10 = mstore m9 64 4384 := g10
  refine ⟨trivial, ?_⟩
  intro m11 g11
  have g11 : m11 = mstore m10 w91 (ρ 31) := g11
  rw [h91, c31] at g11
  have g11 : m11 = mstore m10 4288 40 := g11
  intro w98 h98
  have h98 : w98 = 4 + tp + 32 + 40 := (h98.trans (pw_add E (ρ 33) (ρ 31) _ _)).trans (by rw [c33, c31, add_eq]; omega)
  intro w99 h99
  have h99 : w99 = 0 := (h99.trans (pw_gt E w98 w86 _ _)).trans (by rw [h98, h86]; exact if_neg (by omega))
  refine ⟨h99, ?_⟩
  intro w100 h100
  have h100 : w100 = 4320 := (h100.trans (pw_add E w91 32 _ _)).trans (by rw [h91]; decide)
  refine ⟨fun h => absurd h (by decide), ?_⟩
  intro m12 g12
  have g12 : m12 = writeMem m11 w100 (cdL E (ρ 33) (ρ 31)) := g12
  rw [h100, c33, c31] at g12
  have g12 : m12 = writeMem m11 4320 (cdL E (4 + tp + 32) 40) := g12
  intro w101 h101
  have h101 : w101 = 4328 := (h101.trans (pw_add E w91 (ρ 31) _ _)).trans (by rw [h91, c31]; decide)
  intro w102 h102
  have h102 : w102 = 4360 := (h102.trans (pw_add E w101 32 _ _)).trans (by rw [h101]; decide)
  refine ⟨trivial, ?_⟩
  intro m13 g13
  have g13 : m13 = mstore m12 w102 0 := g13
  rw [h102] at g13
  have g13 : m13 = mstore m12 4360 0 := g13
  have M13 : m13 = memB m9 (cdL E (4 + tp + 32) 40) := by rw [g13, g12, g11, g10]; rfl
  intro w103 h103
  have h103 : w103 = E.cdsize := (h103.trans (pw_size E _ _)).trans (rfl)
  intro w104 h104
  have h104 : w104 = 0 := (h104.trans (pw_gt E (ρ 18) 18446744073709551615 _ _)).trans (by rw [c18]; exact if_neg (by omega))
  refine ⟨h104, ?_⟩
  intro w105 h105
  have h105 : w105 = 31 + hl := (h105.trans (pw_add E 31 (ρ 18) _ _)).trans (by rw [c18, add_eq]; omega)
  intro w106 h106
  have h106 : w106 = ((31 + hl) / 32 * 32) := (h106.trans (pw_and E 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 w105 _ _)).trans (by rw [h105, wand_comm]; exact and_m32 _ (by omega))
  intro w107 h107
  have h107 : w107 = 32 + ((31 + hl) / 32 * 32) := (h107.trans (pw_add E 32 w106 _ _)).trans (by rw [h106, add_eq]; omega)
  intro w108 h108
  have h108 : w108 = 4384 := (h108.trans (pw_mload E 64 _ _)).trans (by rw [M13]; exact memB_64 (cdL_len E _ _))
  intro w109 h109
  have h109 : w109 = 63 + ((31 + hl) / 32 * 32) := (h109.trans (pw_add E w107 31 _ _)).trans (by rw [h107, add_eq]; omega)
  intro w110 h110
  have h110 : w110 = 32 + ((31 + hl) / 32 * 32) := (h110.trans (pw_and E w109 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0 _ _)).trans (by rw [h109]; refine (and_m32 _ (by omega)).trans ?_; omega)
  intro w111 h111
  have h111 : w111 = 4416 + ((31 + hl) / 32 * 32) := (h111.trans (pw_add E w108 w110 _ _)).trans (by rw [h108, h110, add_eq]; omega)
  intro w112 h112
  have h112 : w112 = 0 := (h112.trans (pw_lt E w111 w108 _ _)).trans (by rw [h111, h108]; exact if_neg (by omega))
  intro w113 h113
  have h113 : w113 = 0 := (h113.trans (pw_gt E w111 18446744073709551615 _ _)).trans (by rw [h111]; exact if_neg (by omega))
  intro w114 h114
  have h114 : w114 = 0 := (h114.trans (pw_or E w113 w112 _ _)).trans (by rw [h113, h112]; decide)
  refine ⟨h114, ?_⟩
  refine ⟨trivial, ?_⟩
  intro m14 g14
  have g14 : m14 = mstore m13 64 w111 := g14
  rw [h111] at g14
  have g14 : m14 = mstore m13 64 (4416 + ((31 + hl) / 32 * 32)) := g14
  refine ⟨trivial, ?_⟩
  intro m15 g15
  have g15 : m15 = mstore m14 w108 (ρ 18) := g15
  rw [h108, c18] at g15
  have g15 : m15 = mstore m14 4384 (cdL E (4 + hp + 32) hl).length := by rw [cdL_len]; exact g15
  intro w115 h115
  have h115 : w115 = 4 + hp + 32 + hl := (h115.trans (pw_add E (ρ 20) (ρ 18) _ _)).trans (by rw [c20, c18, add_eq]; omega)
  intro w116 h116
  have h116 : w116 = 0 := (h116.trans (pw_gt E w115 w103 _ _)).trans (by rw [h115, h103]; exact if_neg (by omega))
  refine ⟨h116, ?_⟩
  intro w117 h117
  have h117 : w117 = 4416 := (h117.trans (pw_add E w108 32 _ _)).trans (by rw [h108]; decide)
  refine ⟨fun h => absurd h (by decide), ?_⟩
  intro m16 g16
  have g16 : m16 = writeMem m15 w117 (cdL E (ρ 20) (ρ 18)) := g16
  rw [h117, c20, c18] at g16
  have g16 : m16 = writeMem m15 4416 (cdL E (4 + hp + 32) hl) := g16
  intro w118 h118
  have h118 : w118 = 4384 + hl := (h118.trans (pw_add E w108 (ρ 18) _ _)).trans (by rw [h108, c18, add_eq]; omega)
  intro w119 h119
  have h119 : w119 = 4416 + hl := (h119.trans (pw_add E w118 32 _ _)).trans (by rw [h118, add_eq]; omega)
  refine ⟨trivial, ?_⟩
  intro m17 g17
  have g17 : m17 = mstore m16 w119 0 := g17
  rw [h119] at g17
  have g17 : m17 = mstore m16 (4416 + (cdL E (4 + hp + 32) hl).length) 0 := by rw [cdL_len]; exact g17
  have M17 : m17 = memF m (cdL E E.cdsize 2048) (cdL E (4 + zp + 32) 2048) (cdL E (4 + kp + 32) 2048) (cdL E (4 + tp + 32) 40) (cdL E (4 + hp + 32) hl) (4416 + ((31 + hl) / 32 * 32)) := by
    rw [g17, g16, g15, g14, M13, M9]; rfl
  intro w120 h120
  have h120 : w120 = 64 := (h120.trans (pw_mload E w70 _ _)).trans (by rw [h70, M17]; exact FM.1.l1)
  intro w121 h121
  have h121 : w121 = 1 := (h121.trans (pw_eq E w120 64 _ _)).trans (by rw [h120]; decide)
  intro w122 h122
  have h122 : w122 = 0 := (h122.trans (pw_iszero E w121 _ _)).trans (by rw [h121]; decide)
  refine ⟨show w121 ≠ 0 by rw [h121]; decide, ?_⟩
  intro w123 h123
  have h123 : w123 = 64 := (h123.trans (pw_mload E w78 _ _)).trans (by rw [h78, M17]; exact FM.1.l2)
  intro w124 h124
  have h124 : w124 = 1 := (h124.trans (pw_eq E w123 64 _ _)).trans (by rw [h123]; decide)
  intro w125 h125
  have h125 : w125 = 0 := (h125.trans (pw_iszero E w124 _ _)).trans (by rw [h124]; decide)
  refine ⟨h125, ?_⟩
  rw [M17]
  exact h _ rfl rfl h70 h78 h91 h108
end

end Falcon1024
