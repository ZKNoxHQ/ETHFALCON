/- SPDX-License-Identifier: MIT
   lake env lean Audit512.lean: the axioms of every theorem of Falcon512. -/
import Falcon512.V.Jd
import Falcon512.V.Vac
import Falcon512.V.Kat
import Falcon512.HashH
import Falcon512.HashK
open Lean

/-- The axioms that the constants reach, each constant visited once. -/
partial def reach (env : Environment) (todo : List Name) (seen : NameSet) (ax : NameSet) : NameSet × NameSet :=
  match todo with
  | [] => (seen, ax)
  | c :: l =>
    if seen.contains c then reach env l seen ax else
    let seen := seen.insert c
    match env.find? c with
    | none => reach env l seen ax
    | some i =>
      let ax := match i with | .axiomInfo _ => ax.insert c | _ => ax
      let u := i.type.getUsedConstants ++ (match i.value? (allowOpaque := true) with | some v => v.getUsedConstants | none => #[])
      reach env (u.toList ++ l) seen ax

run_cmd do
  let env ← getEnv
  let mut ts : List Name := []
  for (n, i) in env.constants.map₁.toList do
    if let some k := env.getModuleIdxFor? n then
      if env.header.moduleNames[k.toNat]!.getRoot == `Falcon512 then
        if let .thmInfo _ := i then ts := n :: ts
        if let .axiomInfo _ := i then throwError "axiom {n}"
  let (_, ax) := reach env ts {} {}
  logInfo m!"{ts.length} theorems, axioms: {ax.toList}"
  for a in ax.toList do
    unless a ∈ [``propext, ``Classical.choice, ``Quot.sound] do throwError "axiom {a}"
