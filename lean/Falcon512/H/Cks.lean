/- SPDX-License-Identifier: MIT
   The checks of the absorption together. -/
import Falcon512.H.T0
import Falcon512.H.T1
import Falcon512.H.T2
import Falcon512.H.T3
import Falcon512.H.T4
import Falcon512.H.T5
import Falcon512.H.T6
import Falcon512.H.T7
import Falcon512.H.S0
import Falcon512.H.S1
import Falcon512.H.S2
import Falcon512.H.S3
import Falcon512.H.S4
import Falcon512.H.S5
import Falcon512.H.F0
set_option autoImplicit false

namespace Falcon512.H
theorem tail_all (r : Nat) (h : r < 136) : chkTail r = true :=
  match r, h with
  | 0, _ => tail0
  | 1, _ => tail1
  | 2, _ => tail2
  | 3, _ => tail3
  | 4, _ => tail4
  | 5, _ => tail5
  | 6, _ => tail6
  | 7, _ => tail7
  | 8, _ => tail8
  | 9, _ => tail9
  | 10, _ => tail10
  | 11, _ => tail11
  | 12, _ => tail12
  | 13, _ => tail13
  | 14, _ => tail14
  | 15, _ => tail15
  | 16, _ => tail16
  | 17, _ => tail17
  | 18, _ => tail18
  | 19, _ => tail19
  | 20, _ => tail20
  | 21, _ => tail21
  | 22, _ => tail22
  | 23, _ => tail23
  | 24, _ => tail24
  | 25, _ => tail25
  | 26, _ => tail26
  | 27, _ => tail27
  | 28, _ => tail28
  | 29, _ => tail29
  | 30, _ => tail30
  | 31, _ => tail31
  | 32, _ => tail32
  | 33, _ => tail33
  | 34, _ => tail34
  | 35, _ => tail35
  | 36, _ => tail36
  | 37, _ => tail37
  | 38, _ => tail38
  | 39, _ => tail39
  | 40, _ => tail40
  | 41, _ => tail41
  | 42, _ => tail42
  | 43, _ => tail43
  | 44, _ => tail44
  | 45, _ => tail45
  | 46, _ => tail46
  | 47, _ => tail47
  | 48, _ => tail48
  | 49, _ => tail49
  | 50, _ => tail50
  | 51, _ => tail51
  | 52, _ => tail52
  | 53, _ => tail53
  | 54, _ => tail54
  | 55, _ => tail55
  | 56, _ => tail56
  | 57, _ => tail57
  | 58, _ => tail58
  | 59, _ => tail59
  | 60, _ => tail60
  | 61, _ => tail61
  | 62, _ => tail62
  | 63, _ => tail63
  | 64, _ => tail64
  | 65, _ => tail65
  | 66, _ => tail66
  | 67, _ => tail67
  | 68, _ => tail68
  | 69, _ => tail69
  | 70, _ => tail70
  | 71, _ => tail71
  | 72, _ => tail72
  | 73, _ => tail73
  | 74, _ => tail74
  | 75, _ => tail75
  | 76, _ => tail76
  | 77, _ => tail77
  | 78, _ => tail78
  | 79, _ => tail79
  | 80, _ => tail80
  | 81, _ => tail81
  | 82, _ => tail82
  | 83, _ => tail83
  | 84, _ => tail84
  | 85, _ => tail85
  | 86, _ => tail86
  | 87, _ => tail87
  | 88, _ => tail88
  | 89, _ => tail89
  | 90, _ => tail90
  | 91, _ => tail91
  | 92, _ => tail92
  | 93, _ => tail93
  | 94, _ => tail94
  | 95, _ => tail95
  | 96, _ => tail96
  | 97, _ => tail97
  | 98, _ => tail98
  | 99, _ => tail99
  | 100, _ => tail100
  | 101, _ => tail101
  | 102, _ => tail102
  | 103, _ => tail103
  | 104, _ => tail104
  | 105, _ => tail105
  | 106, _ => tail106
  | 107, _ => tail107
  | 108, _ => tail108
  | 109, _ => tail109
  | 110, _ => tail110
  | 111, _ => tail111
  | 112, _ => tail112
  | 113, _ => tail113
  | 114, _ => tail114
  | 115, _ => tail115
  | 116, _ => tail116
  | 117, _ => tail117
  | 118, _ => tail118
  | 119, _ => tail119
  | 120, _ => tail120
  | 121, _ => tail121
  | 122, _ => tail122
  | 123, _ => tail123
  | 124, _ => tail124
  | 125, _ => tail125
  | 126, _ => tail126
  | 127, _ => tail127
  | 128, _ => tail128
  | 129, _ => tail129
  | 130, _ => tail130
  | 131, _ => tail131
  | 132, _ => tail132
  | 133, _ => tail133
  | 134, _ => tail134
  | 135, _ => tail135
  | _ + 136, h => absurd h (by omega)

theorem short_all (n : Nat) (h : 40 ≤ n) (h' : n < 136) : chkShort n = true := by
  obtain ⟨m, rfl⟩ := Nat.exists_eq_add_of_le h
  have h' : m < 96 := by omega
  clear h
  exact match m, h' with
  | 0, _ => short40
  | 1, _ => short41
  | 2, _ => short42
  | 3, _ => short43
  | 4, _ => short44
  | 5, _ => short45
  | 6, _ => short46
  | 7, _ => short47
  | 8, _ => short48
  | 9, _ => short49
  | 10, _ => short50
  | 11, _ => short51
  | 12, _ => short52
  | 13, _ => short53
  | 14, _ => short54
  | 15, _ => short55
  | 16, _ => short56
  | 17, _ => short57
  | 18, _ => short58
  | 19, _ => short59
  | 20, _ => short60
  | 21, _ => short61
  | 22, _ => short62
  | 23, _ => short63
  | 24, _ => short64
  | 25, _ => short65
  | 26, _ => short66
  | 27, _ => short67
  | 28, _ => short68
  | 29, _ => short69
  | 30, _ => short70
  | 31, _ => short71
  | 32, _ => short72
  | 33, _ => short73
  | 34, _ => short74
  | 35, _ => short75
  | 36, _ => short76
  | 37, _ => short77
  | 38, _ => short78
  | 39, _ => short79
  | 40, _ => short80
  | 41, _ => short81
  | 42, _ => short82
  | 43, _ => short83
  | 44, _ => short84
  | 45, _ => short85
  | 46, _ => short86
  | 47, _ => short87
  | 48, _ => short88
  | 49, _ => short89
  | 50, _ => short90
  | 51, _ => short91
  | 52, _ => short92
  | 53, _ => short93
  | 54, _ => short94
  | 55, _ => short95
  | 56, _ => short96
  | 57, _ => short97
  | 58, _ => short98
  | 59, _ => short99
  | 60, _ => short100
  | 61, _ => short101
  | 62, _ => short102
  | 63, _ => short103
  | 64, _ => short104
  | 65, _ => short105
  | 66, _ => short106
  | 67, _ => short107
  | 68, _ => short108
  | 69, _ => short109
  | 70, _ => short110
  | 71, _ => short111
  | 72, _ => short112
  | 73, _ => short113
  | 74, _ => short114
  | 75, _ => short115
  | 76, _ => short116
  | 77, _ => short117
  | 78, _ => short118
  | 79, _ => short119
  | 80, _ => short120
  | 81, _ => short121
  | 82, _ => short122
  | 83, _ => short123
  | 84, _ => short124
  | 85, _ => short125
  | 86, _ => short126
  | 87, _ => short127
  | 88, _ => short128
  | 89, _ => short129
  | 90, _ => short130
  | 91, _ => short131
  | 92, _ => short132
  | 93, _ => short133
  | 94, _ => short134
  | 95, _ => short135
  | _ + 96, h => absurd h (by omega)

end Falcon512.H
