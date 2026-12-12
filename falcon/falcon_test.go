package falcon

import (
	"bytes"
	"testing"
)

// TestSignVerify is the Go counterpart of test_falcon.js: it generates a key
// pair, signs messages of several lengths and checks that each signed message
// verifies, and that a wrong message, a tampered or truncated signed message
// and a wrong public key are rejected.
func TestSignVerify(t *testing.T) {
	pk, sk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if len(pk) != PublicKeySize || len(sk) != SecretKeySize {
		t.Fatalf("key lengths: pk %d (want %d), sk %d (want %d)",
			len(pk), PublicKeySize, len(sk), SecretKeySize)
	}
	otherPk, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}

	for _, msg := range [][]byte{nil, []byte("hello from ZKNOX!"), bytes.Repeat([]byte{0xAB}, 5000)} {
		sm, err := SignMessage(msg, sk)
		if err != nil {
			t.Fatalf("SignMessage (%d bytes): %v", len(msg), err)
		}
		if len(sm) > len(msg)+SignatureSize {
			t.Fatalf("signed message is %d bytes, more than %d", len(sm), len(msg)+SignatureSize)
		}

		if ok, err := VerifySignature(sm, msg, pk); !ok || err != nil {
			t.Fatalf("valid signature (%d-byte message) rejected: ok=%v err=%v", len(msg), ok, err)
		}
		if ok, _ := VerifySignature(sm, append([]byte("x"), msg...), pk); ok {
			t.Fatalf("signature accepted for a different message (%d bytes)", len(msg))
		}
		if ok, _ := VerifySignature(sm, msg, otherPk); ok {
			t.Fatalf("signature accepted under another public key (%d-byte message)", len(msg))
		}

		tampered := append([]byte(nil), sm...)
		tampered[len(tampered)-1] ^= 1
		if ok, _ := VerifySignature(tampered, msg, pk); ok {
			t.Fatalf("tampered signature accepted (%d-byte message)", len(msg))
		}
		if ok, _ := VerifySignature(sm[:len(sm)-1], msg, pk); ok {
			t.Fatalf("truncated signature accepted (%d-byte message)", len(msg))
		}
	}
}

// TestFreshSalt checks that signing the same message twice draws a fresh
// nonce (salt) from the OS CSPRNG, as test_falcon.js does for falcon.js.
func TestFreshSalt(t *testing.T) {
	_, sk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello from ZKNOX!")
	sm1, err := SignMessage(msg, sk)
	if err != nil {
		t.Fatal(err)
	}
	sm2, err := SignMessage(msg, sk)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(sm1[2:2+NonceSize], sm2[2:2+NonceSize]) {
		t.Fatal("two signatures of the same message share their nonce")
	}
}

func TestInvalidLengths(t *testing.T) {
	if _, err := SignMessage([]byte("m"), make([]byte, SecretKeySize-1)); err != ErrInvalidSecretKeyLength {
		t.Fatalf("short secret key: got %v, want ErrInvalidSecretKeyLength", err)
	}
	if _, err := VerifySignature(make([]byte, 100), nil, make([]byte, PublicKeySize+1)); err != ErrInvalidPublicKeyLength {
		t.Fatalf("long public key: got %v, want ErrInvalidPublicKeyLength", err)
	}
	if _, err := VerifySignature(make([]byte, 2+NonceSize), nil, make([]byte, PublicKeySize)); err != ErrSignedMessageTooShort {
		t.Fatalf("short signed message: got %v, want ErrSignedMessageTooShort", err)
	}
}
