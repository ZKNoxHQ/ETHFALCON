function recover(x, hi, scale, all, lo) -> outWord {
    outWord := and(mulmod(and(x, hi), scale, all), lo)
    leave
}
function phase(sum, x, c) -> outWord {
    outWord := add(sum, mul(x, c))
    leave
}
function phaseDown(sum, x, c) -> outWord {
    outWord := sub(sum, mul(x, c))
    leave
}
function difference(a, b, lift) -> outWord {
    outWord := sub(add(a, lift), b)
    leave
}
function rangeAcc(prior, x, guard) -> outWord {
    outWord := or(prior, or(x, add(x, guard)))
    leave
}
function rangeFlag(acc, bit15) -> outWord {
    outWord := and(acc, bit15)
    leave
}
function centre(x, half, guard, bit15) -> outWord {
    let y := add(x, half)
    outWord := sub(y, mul(shr(15, and(add(y, guard), bit15)), 12289))
    leave
}
function evenFields(y, m16) -> outWord {
    outWord := and(y, m16)
    leave
}
function oddFields(y, m16) -> outWord {
    outWord := and(shr(16, y), m16)
    leave
}
function complement(y, twice) -> outWord {
    outWord := sub(twice, y)
    leave
}
function join(even, odd) -> outWord {
    outWord := or(shl(16, odd), even)
    leave
}
function rotate128(u, all) -> outWord {
    outWord := mulmod(u, 340282366920938463463374607431768211456, all)
    leave
}
function exchange(bits, distance, selection, duplicate) -> outWord {
    let changed := and(xor(bits, shr(distance, bits)), selection)
    outWord := xor(bits, mul(changed, duplicate))
    leave
}
function dot(even, odd, ur, m16) -> outWord {
    outWord := shr(224, add(mul(odd, and(shr(16, ur), m16)), mul(even, and(ur, m16))))
    leave
}
function spread14(x, pre1, k1, post1, pre2, k2, post2) -> outWord {
    outWord := or(and(mul(and(x, pre1), k1), post1), and(mul(and(x, pre2), k2), post2))
    leave
}
function spreadStep(x, selection, factor) -> outWord {
    outWord := add(x, mul(and(x, selection), factor))
    leave
}
function lowHalf(x, low128) -> outWord {
    outWord := and(x, low128)
    leave
}
function highHalf(x) -> outWord {
    outWord := shr(128, x)
    leave
}
function lowProduct(w, k) -> outWord {
    outWord := mul(w, k)
    leave
}
function highProduct(w, k, low, all) -> outWord {
    outWord := sub(mulmod(w, k, all), low)
    leave
}
function pieces(v, m16, c0, c16) -> outWord {
    outWord := add(mul(and(v, m16), c0), mul(and(shr(16, v), m16), c16))
    leave
}
