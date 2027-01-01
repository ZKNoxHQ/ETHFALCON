-- SPDX-License-Identifier: MIT
-- Copyright (C) 2026 - ZKNOX
import Words1024
import Emit1024
import Symbolic

/-! The two arithmetic kernels against the Verity word functions.

    `forwardSpec` and `inverseSpec` describe each kernel as a composition of
    the functions of Words1024.lean, compiled by Verity to Yul and evaluated on
    symbolic words. The bytes emitted by Emit1024.lean are executed on the same
    symbolic words (Symbolic.lean). The runtimes are written only when every
    returned word is the same value on both sides.

    The description also carries the range of every word, so each recovery is
    bounded here from the description itself, independently of the bounds the
    emitter checked while scheduling the stack. Last, the combination tables of
    the two groups are compared with three butterfly layers on the unit vectors.

    Build1024.lean runs `main`; Mutate1024.lean changes the runtimes one byte at
    a time and expects `checkKernel` to refuse each of them. -/
namespace Check1024
open Symbolic Falcon1024
open Compiler.CompilationModel Compiler.Yul

/-! Verity functions as Yul, evaluated on symbolic words. -/

structure Fn where
  name : String
  params : List String
  body : List YulStmt

def compileFn (fn : FunctionSpec) : Except String Fn := do
  let params := fn.params.map (·.name)
  let body ← compileStmtList [] (isInternal := true) (internalRetNames := ["outWord"])
    (inScopeNames := params) (stmts := fn.body)
  return ⟨fn.name, params, body⟩

partial def evalExpr (env : List (String × Val)) : YulExpr → SymM Val
  | .lit n => pure (num n)
  | .hex n => pure (num n)
  | .ident s =>
    match env.lookup s with
    | some v => pure v
    | none => throw s!"unbound word {s}"
  | .call op args => do apply op (← args.mapM (evalExpr env))
  | .str _ => throw "string in a word function"

def Fn.call (f : Fn) (args : List Val) : SymM Val := do
  unless args.length == f.params.length do throw s!"{f.name}: wrong argument count"
  let mut env := f.params.zip args
  for s in f.body do
    match s with
    | .let_ name value => env := (name, ← evalExpr env value) :: env
    | .assign "outWord" value => return ← evalExpr env value
    | _ => throw s!"{f.name}: unexpected control flow"
  throw s!"{f.name}: missing return"

structure Words where
  recover : Fn
  phase : Fn
  phaseDown : Fn
  difference : Fn
  rangeAcc : Fn
  rangeFlag : Fn
  centre : Fn
  evenFields : Fn
  oddFields : Fn
  complement : Fn
  join : Fn
  rotate128 : Fn
  exchange : Fn
  dot : Fn
  spread14 : Fn
  spreadStep : Fn
  lowHalf : Fn
  highHalf : Fn
  lowProduct : Fn
  highProduct : Fn
  pieces : Fn

def words : Except String Words := do
  return {
    recover := ← compileFn Words1024.recover_model
    phase := ← compileFn Words1024.phase_model
    phaseDown := ← compileFn Words1024.phaseDown_model
    difference := ← compileFn Words1024.difference_model
    rangeAcc := ← compileFn Words1024.rangeAcc_model
    rangeFlag := ← compileFn Words1024.rangeFlag_model
    centre := ← compileFn Words1024.centre_model
    evenFields := ← compileFn Words1024.evenFields_model
    oddFields := ← compileFn Words1024.oddFields_model
    complement := ← compileFn Words1024.complement_model
    join := ← compileFn Words1024.join_model
    rotate128 := ← compileFn Words1024.rotate128_model
    exchange := ← compileFn Words1024.exchange_model
    dot := ← compileFn Words1024.dot_model
    spread14 := ← compileFn Words1024.spread14_model
    spreadStep := ← compileFn Words1024.spreadStep_model
    lowHalf := ← compileFn Words1024.lowHalf_model
    highHalf := ← compileFn Words1024.highHalf_model
    lowProduct := ← compileFn Words1024.lowProduct_model
    highProduct := ← compileFn Words1024.highProduct_model
    pieces := ← compileFn Words1024.pieces_model }

def Words.all (w : Words) : List Fn :=
  [w.recover, w.phase, w.phaseDown, w.difference, w.rangeAcc, w.rangeFlag, w.centre, w.evenFields,
   w.oddFields, w.complement, w.join, w.rotate128, w.exchange, w.dot, w.spread14, w.spreadStep,
   w.lowHalf, w.highHalf, w.lowProduct, w.highProduct, w.pieces]

/-! Words with the range of their lanes, for inputs that the kernels do not
    flag: fields of s2 and of the key below q, words of the forward kernel
    below q, candidates of the hash on 16 bits. -/

structure Lanes where
  val : Val
  lo : Nat
  hi : Nat
  deriving Inhabited

def canonical (v : Val) : Lanes := ⟨v, 0, Q - 1⟩

def sum (a b : Lanes) : SymM Lanes := do
  unless a.hi + b.hi < 2^32 do throw "a sum leaves its lane"
  return ⟨a.val.add b.val, a.lo + b.lo, a.hi + b.hi⟩

/-- a + lift * q - b, which must stay positive: a borrow would reach the next lane. -/
def diff (w : Words) (a b : Lanes) (lift : Nat) : SymM Lanes := do
  unless a.lo + lift * Q ≥ b.hi && a.hi + lift * Q < 2^32 do throw "a difference leaves its lane"
  return ⟨← w.difference.call [a.val, b.val, num (lift * Q8)], a.lo + lift * Q - b.hi, a.hi + lift * Q - b.lo⟩

/-- A phase sum with the terms that bound its error. -/
structure Phase where
  val : Val
  terms : List Term
  bias : Nat

def Phase.start (bias : Nat) : Phase := ⟨num (bias * L8), [], bias⟩

def Phase.add (w : Words) (p : Phase) (x : Lanes) (root : Nat) (pos : Bool := true) : SymM Phase := do
  let v ← (if pos then w.phase else w.phaseDown).call [p.val, x.val, num (Cc root)]
  return ⟨v, p.terms ++ [⟨pos, x.hi, root % Q⟩], p.bias⟩

/-- The same value x in every lane. -/
def Phase.addConstant (p : Phase) (x root : Nat) : Phase :=
  ⟨p.val.add (num (x * Cc root * L8)), p.terms ++ [⟨true, x, root % Q⟩], p.bias⟩

def Phase.recover (w : Words) (tag : String) (p : Phase) : SymM Lanes := do
  let (lo, hi) := interval p.terms p.bias
  unless WINDOW_LO ≤ lo && hi < WINDOW_HI do
    throw s!"recovery {tag} leaves its window: [{lo}, {hi}]"
  return canonical (← w.recover.call [p.val, num MHI, num SCALE, num ALL, num M14])

def calldata (off : Nat) : SymM Val := atom "calldataload" [num off]

/-- Range flag of the sixteen fields of each word. -/
def rangeOf (w : Words) (xs : List Val) : SymM Val := do
  let mut acc := num 0
  for x in xs do
    acc ← w.rangeAcc.call [acc, x, num GUARD]
  w.rangeFlag.call [acc, num BIT15]

/-- Sum of y (2H - y) over sixteen values below q: `joined` holds them on 16
    bits, `even` and `odd` on eight lanes each. -/
def fieldsNorm (w : Words) (even odd joined : Val) : SymM Val := do
  let u ← w.complement.call [joined, num COMP]
  let r ← w.rotate128.call [u, num ALL]
  let r ← w.exchange.call [r, num 64, num X64, num (2^64 + 1)]
  let r ← w.exchange.call [r, num 32, num X32, num (2^32 + 1)]
  w.dot.call [even, odd, r, num M16]

def forwardGroup (w : Words) (x : Array Lanes) (t : TwF) : SymM (Array Lanes) := do
  let mut out := #[]
  for row in fwTerms t do
    let mut p := Phase.start BIAS_F
    for (i, pos, root) in row do
      p ← p.add w x[i]! root pos
    out := out.push (← p.recover w "forward")
  return out

def inverseGroup (w : Words) (x : Array Lanes) (t : TwI) : SymM (Array Lanes) := do
  let mut ops : Array Lanes := #[]
  for k in [0:4] do
    ops := ops.push (← diff w x[2 * k]! x[2 * k + 1]! 1)
  let mut halves : Array Lanes := #[]
  for h in [0:2] do
    -- a + q + b, then c + d
    let lifted : Lanes := ⟨(x[4 * h]!.val.add (num Q8)).add x[4 * h + 1]!.val,
      x[4 * h]!.lo + x[4 * h + 1]!.lo + Q, x[4 * h]!.hi + x[4 * h + 1]!.hi + Q⟩
    let other ← sum x[4 * h + 2]! x[4 * h + 3]!
    ops := ops.push (← diff w lifted other 1)
    halves := halves.push (← sum other lifted)
  ops := ops.push (← diff w halves[0]! halves[1]! 4)
  ops := ops.push (← sum halves[0]! halves[1]!)
  for k in [0:8] do
    unless ops[k]!.hi ≤ invOperandMax[k]! do throw s!"operand {k} of an inverse group exceeds its bound"
  let mut out := #[]
  for row in invTerms t do
    let mut p := Phase.start BIAS_I
    for (k, root) in row do
      p ← p.add w ops[k]! root
    out := out.push (← p.recover w "inverse")
  return out

/-- W K modulo X^8 - zeta from the two halves of the 512-bit product. -/
def productSpec (w : Words) (x k : Lanes) (zeta : Nat) : SymM Lanes := do
  let lmax := 8 * x.hi * k.hi
  let hmax := 7 * x.hi * k.hi
  unless lmax < 2^32 - 1 do throw "a lane of the product exceeds 32 bits"
  let lo ← w.lowProduct.call [x.val, k.val]
  let hi ← w.highProduct.call [x.val, k.val, lo, num ALL]
  let ph ← w.pieces.call [hi, num M16, num (Cc zeta), num (Cc (zeta * C216))]
  let pl ← w.pieces.call [lo, num M16, num (Cc 1), num (Cc C216)]
  let p : Phase := ⟨(ph.add pl).add (num (BIAS_I * L8)),
    [⟨true, 0xFFFF, 1⟩, ⟨true, lmax / 2^16, C216⟩, ⟨true, 0xFFFF, zeta % Q⟩,
     ⟨true, hmax / 2^16, zeta * C216 % Q⟩], BIAS_I⟩
  p.recover w "product"

/-! The forward kernel: calldata s2, 64 compact words; returns 128 lane words,
    the range flag and the squared norm of s2. -/
def forwardSpec (w : Words) (tb : Tables) : SymM (List Val) := do
  let fw := tb.fw
  let s2 ← (List.range 64).mapM fun c => calldata (32 * c)
  let flag ← rangeOf w s2
  let mut norm := num (NN * HALF * HALF)
  for x in s2 do
    let y ← w.centre.call [x, num H16, num GUARD, num BIT15]
    let even ← w.evenFields.call [y, num M16]
    let odd ← w.oddFields.call [y, num M16]
    norm := norm.sub (← fieldsNorm w even odd y)
  let sets := spreadSets
  let masks := [num (setMask sets[0]! 16), num (setShift sets[0]!), num (setMask sets[0]! 32),
                num (setMask sets[1]! 16), num (setShift sets[1]!), num (setMask sets[1]! 32)]
  let mut a : Array Lanes := #[]
  for x in s2 do
    a := a.push (canonical (← w.spread14.call (x :: masks)))
    a := a.push (canonical (← w.spread14.call ((← w.highHalf.call [x]) :: masks)))
  for g in [0:16] do
    let idx := (List.range 8).map fun k => g + 16 * k
    let out ← forwardGroup w (idx.map (a[·]!)).toArray ⟨fw[1]!, fw[2]!, fw[3]!, #[fw[4]!, fw[5]!, fw[6]!, fw[7]!]⟩
    for k in [0:8] do
      a := a.set! idx[k]! out[k]!
  for gg in [0:8] do
    for r in [0:2] do
      let idx := (List.range 8).map fun k => 16 * gg + r + 2 * k
      let out ← forwardGroup w (idx.map (a[·]!)).toArray
        ⟨fw[8 + gg]!, fw[16 + 2 * gg]!, fw[17 + 2 * gg]!,
         #[fw[32 + 4 * gg]!, fw[33 + 4 * gg]!, fw[34 + 4 * gg]!, fw[35 + 4 * gg]!]⟩
      for k in [0:8] do
        a := a.set! idx[k]! out[k]!
  return a.toList.map (·.val) ++ [flag, norm]

/-! The inverse kernel: calldata the 128 words of the forward kernel, the key,
    the hashed point laid backwards; returns the range flag of the key and the
    squared norm of hashed - s1. -/
def inverseSpec (w : Words) (tb : Tables) : SymM (List Val) := do
  let fw := tb.fw
  let inv := tb.inv
  let key ← (List.range 64).mapM fun u => calldata (INV_KEY + 32 * u)
  let flag ← rangeOf w key
  let mut p : Array Lanes := #[]
  for u in [0:64] do
    let z := fw[64 + u]!
    let a := canonical (← calldata (64 * u))
    let b := canonical (← calldata (64 * u + 32))
    let t ← (← (Phase.start BIAS_I).add w b z).recover w "layer7"
    let even := canonical (← w.evenFields.call [key[u]!, num M16])
    let odd := canonical (← w.oddFields.call [key[u]!, num M16])
    p := p.push (← productSpec w (← sum a t) even z)
    p := p.push (← productSpec w (← diff w a t 1) odd (neg z))
  for gg in [0:16] do
    let out ← inverseGroup w (p.extract (8 * gg) (8 * gg + 8))
      ⟨#[inv[64 + 4 * gg]!, inv[65 + 4 * gg]!, inv[66 + 4 * gg]!, inv[67 + 4 * gg]!],
       inv[32 + 2 * gg]!, inv[33 + 2 * gg]!, inv[16 + gg]!⟩
    for k in [0:8] do
      p := p.set! (8 * gg + k) out[k]!
  for hh in [0:2] do
    for g in [0:8] do
      let idx := (List.range 8).map fun k => 64 * hh + g + 8 * k
      let out ← inverseGroup w (idx.map (p[·]!)).toArray
        ⟨#[inv[8 + 4 * hh]!, inv[9 + 4 * hh]!, inv[10 + 4 * hh]!, inv[11 + 4 * hh]!],
         inv[4 + 2 * hh]!, inv[5 + 2 * hh]!, inv[2 + hh]!⟩
      for k in [0:8] do
        p := p.set! idx[k]! out[k]!
  -- last layer with the scaling by 1/128 of the seven layers, the hashed point and the offset H
  let kap := neg NAINV
  let kap1 := neg (NAINV * inv[1]!)
  let spread := fun (x : Val) => do
    let x ← w.spreadStep.call [x, num ((2^64 - 1) * 2^64), num (2^64 - 1)]
    let x ← w.spreadStep.call [x, num ((2^32 - 1) * 2^32 * (1 + 2^128)), num (2^32 - 1)]
    let x ← w.spreadStep.call [x, num (0xFFFF * 2^16 * (ALL / (2^64 - 1))), num (2^16 - 1)]
    pure (⟨x, 0, 0xFFFF⟩ : Lanes)
  let mut total := num 0
  for j in [0:32] do
    let c0 ← calldata (INV_HASH + 2016 - 32 * j)
    let c1 ← calldata (INV_HASH + 2016 - 32 * j - 1024)
    for h in [0:2] do
      let a := p[2 * j + h]!
      let b := p[2 * j + h + 64]!
      let half := fun (x : Val) => if h == 0 then w.lowHalf.call [x, num LOW128] else w.highHalf.call [x]
      let start := (Phase.start BIAS_I).addConstant HALF 1
      let y0 ← (← (← start.add w (← spread (← half c0)) 1).add w (← sum a b) kap).recover w "final"
      let y1 ← (← (← start.add w (← spread (← half c1)) 1).add w (← diff w a b 1) kap1).recover w "final"
      let joined ← w.join.call [y0.val, y1.val]
      total := total.add (← fieldsNorm w y0.val y1.val joined)
  return [flag, (num (NN * HALF * HALF)).sub total]

/-! The combination tables against the layers they stand for, on residues. -/

def ctLayers (x : Array Nat) (t : TwF) : Array Nat := Id.run do
  let bf := fun (v : Array Nat) (i j w : Nat) =>
    let p := v[j]! * w % Q
    (v.set! i ((v[i]! + p) % Q)).set! j ((v[i]! + Q - p) % Q)
  let mut v := x
  for i in [0:4] do v := bf v i (i + 4) t.al
  for i in [0:2] do v := bf v i (i + 2) t.b0
  for i in [4:6] do v := bf v i (i + 2) t.b1
  for k in [0:4] do v := bf v (2 * k) (2 * k + 1) t.g[k]!
  return v

def gsLayers (x : Array Nat) (t : TwI) : Array Nat := Id.run do
  let bf := fun (v : Array Nat) (i j w : Nat) =>
    (v.set! i ((v[i]! + v[j]!) % Q)).set! j ((v[i]! + Q - v[j]!) % Q * w % Q)
  let mut v := x
  for k in [0:4] do v := bf v (2 * k) (2 * k + 1) t.g[k]!
  for i in [0:2] do v := bf v i (i + 2) t.b0
  for i in [4:6] do v := bf v i (i + 2) t.b1
  for i in [0:4] do v := bf v i (i + 4) t.al
  return v

/-- The operands of an inverse group on the inputs, signs only. -/
def invOperandRows : Array (List Int) :=
  #[[1, -1, 0, 0, 0, 0, 0, 0], [0, 0, 1, -1, 0, 0, 0, 0], [0, 0, 0, 0, 1, -1, 0, 0],
    [0, 0, 0, 0, 0, 0, 1, -1], [1, 1, -1, -1, 0, 0, 0, 0], [0, 0, 0, 0, 1, 1, -1, -1],
    [1, 1, 1, 1, -1, -1, -1, -1], [1, 1, 1, 1, 1, 1, 1, 1]]

def checkTables (tb : Tables) : Except String Nat := do
  let fw := tb.fw
  let inv := tb.inv
  let mut fws : List TwF := [⟨fw[1]!, fw[2]!, fw[3]!, #[fw[4]!, fw[5]!, fw[6]!, fw[7]!]⟩]
  let mut invs : List TwI := []
  for gg in [0:8] do
    fws := fws ++ [⟨fw[8 + gg]!, fw[16 + 2 * gg]!, fw[17 + 2 * gg]!,
                    #[fw[32 + 4 * gg]!, fw[33 + 4 * gg]!, fw[34 + 4 * gg]!, fw[35 + 4 * gg]!]⟩]
  for gg in [0:16] do
    invs := invs ++ [⟨#[inv[64 + 4 * gg]!, inv[65 + 4 * gg]!, inv[66 + 4 * gg]!, inv[67 + 4 * gg]!],
                      inv[32 + 2 * gg]!, inv[33 + 2 * gg]!, inv[16 + gg]!⟩]
  for hh in [0:2] do
    invs := invs ++ [⟨#[inv[8 + 4 * hh]!, inv[9 + 4 * hh]!, inv[10 + 4 * hh]!, inv[11 + 4 * hh]!],
                      inv[4 + 2 * hh]!, inv[5 + 2 * hh]!, inv[2 + hh]!⟩]
  for i in [0:8] do
    let unit := (Array.replicate 8 0).set! i 1
    for t in fws do
      let expected := ctLayers unit t
      let rows := fwTerms t
      for o in [0:8] do
        let got := rows[o]!.foldl (fun acc (j, pos, root) =>
          if j == i then (acc + (if pos then root else Q - root % Q)) % Q else acc) 0
        unless got == expected[o]! do throw s!"forward table: output {o}, input {i}"
    for t in invs do
      let expected := gsLayers unit t
      let rows := invTerms t
      for o in [0:8] do
        let got := rows[o]!.foldl (fun acc (k, root) =>
          let s := (invOperandRows[k]!)[i]!
          (acc + (if s == 1 then root else if s == -1 then Q - root % Q else 0)) % Q) 0
        unless got == expected[o]! do throw s!"inverse table: output {o}, input {i}"
  -- the roots themselves: psi = 7 has order 2048 and the tables are inverse of each other
  unless powMod 7 1024 Q == Q - 1 do throw "7 is not a primitive 2048th root of unity"
  for i in [0:NN] do
    unless fw[i]! * inv[i]! % Q == 1 do throw s!"inverse root {i}"
  unless NAINV * 128 % Q == 1 do throw "scaling"
  return fws.length + invs.length

/-! Output. -/

def checkKernel (name : String) (code : List Nat) (spec : SymM (List Val)) : Except String (Nat × Nat) := do
  let both : SymM (Nat × Nat) := do
    let (out, steps) ← run code.toArray
    let expected ← spec
    unless out.length == expected.length do
      throw s!"{name}: returns {out.length} words for {expected.length}"
    for i in [0:out.length] do
      unless out[i]! == expected[i]! do
        throw s!"{name}: word {i} of the output differs from the Verity functions"
    return (steps, (← get).nodes.size)
  match both.run {} with
  | .ok (r, _) => return r
  | .error e => throw s!"{name}: {e}"

def main (args : List String) : IO Unit := do
  let dir := args.headD "generated"
  let tb := tables
  let ws ← IO.ofExcept words
  let mut report : List String := []
  let groups ← IO.ofExcept (checkTables tb)
  report := report ++ [s!"tables: {groups} sets of roots, combinations equal to three butterfly layers"]
  let mut listing : List String := []
  for f in ws.all do
    listing := listing ++ [s!"function {f.name}({", ".intercalate f.params}) -> outWord " ++ "{"] ++
      ppStmts 1 f.body ++ ["}"]
  IO.FS.writeFile s!"{dir}/words1024.yul" ("\n".intercalate listing ++ "\n")
  for (name, prog, spec) in [("forward1024", kernelForward tb, forwardSpec ws tb),
                             ("inverse1024", kernelInverse tb, inverseSpec ws tb)] do
    let (bytes, st) ← render name prog
    let (steps, terms) ← IO.ofExcept (checkKernel name bytes spec)
    IO.FS.writeFile s!"{dir}/{name}.hex" (Asm.hex bytes)
    report := report ++
      [s!"{name}: {bytes.length} bytes, {st.code.size} instructions, peak stack {st.peak}",
       s!"  equal to the Verity functions on symbolic words: {steps} steps, {terms} distinct terms"] ++
      (summary st).map ("  " ++ ·)
  IO.FS.writeFile s!"{dir}/report1024.txt" ("\n".intercalate report ++ "\n")
  for line in report do IO.println line

end Check1024
