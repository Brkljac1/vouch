package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestVouchEndToEnd(t *testing.T) {
	tmpDir := t.TempDir()

	privPath := filepath.Join(tmpDir, "priv.key")
	pubPath := filepath.Join(tmpDir, "pub.key")
	ccsPath := filepath.Join(tmpDir, "ccs.bin")
	pkPath := filepath.Join(tmpDir, "pk.bin")
	vkPath := filepath.Join(tmpDir, "vk.bin")
	attPath := filepath.Join(tmpDir, "attestation.json")

	if err := runInit(privPath, pubPath, ccsPath, pkPath, vkPath); err != nil {
		t.Fatalf("runInit nije uspeo: %v", err)
	}

	validDigest := "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	freshTS := uint64(time.Now().Unix())/3600 - 2

	// 1. Pozitivan scenario: dokazano maxCritical = 0, klaster traži <= 0
	if err := runProve(validDigest, 0, 0, freshTS, ccsPath, pkPath, privPath, attPath); err != nil {
		t.Fatalf("runProve (validan slučaj) nije uspeo: %v", err)
	}

	maxZero := uint64(0)
	if err := runVerify(attPath, validDigest, &maxZero, 336, pubPath, vkPath); err != nil {
		t.Fatalf("runVerify (validan slučaj) nije uspeo: %v", err)
	}

	// 2. Pozitivan scenario: dokazano <= 0, ali klaster dozvoljava <= 3
	maxThree := uint64(3)
	if err := runVerify(attPath, validDigest, &maxThree, 336, pubPath, vkPath); err != nil {
		t.Fatalf("runVerify sa blažom politikom klastera nije uspeo: %v", err)
	}

	// 3. Negativan scenario A: više kritičnih ranjivosti od dozvoljenog praga
	badAttPath := filepath.Join(tmpDir, "bad_attestation.json")
	if err := runProve(validDigest, 2, 0, freshTS, ccsPath, pkPath, privPath, badAttPath); err == nil {
		t.Fatal("očekivano je da runProve padne kada je critical veće od maxCritical")
	}

	// 4. Negativan scenario B: dokazano maxCritical = 2, ali klaster traži <= 0
	relaxedAttPath := filepath.Join(tmpDir, "relaxed_attestation.json")
	if err := runProve(validDigest, 2, 2, freshTS, ccsPath, pkPath, privPath, relaxedAttPath); err != nil {
		t.Fatalf("runProve (maxCritical=2) nije uspeo: %v", err)
	}
	if err := runVerify(relaxedAttPath, validDigest, &maxZero, 336, pubPath, vkPath); err == nil {
		t.Fatal("očekivano je da runVerify padne jer politika klastera traži <= 0, a dokaz ima 2")
	}

	// 5. Negativan scenario C: podmetnut pogrešan digest pri verifikaciji
	wrongDigest := "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	if err := runVerify(attPath, wrongDigest, &maxZero, 336, pubPath, vkPath); err == nil {
		t.Fatal("očekivano je da runVerify padne za pogrešan digest")
	}

	// 6. Negativan scenario D: zastarela baza skenera (400h veće od 336h)
	oldTS := uint64(time.Now().Unix())/3600 - 400
	oldAttPath := filepath.Join(tmpDir, "old_attestation.json")
	if err := runProve(validDigest, 0, 0, oldTS, ccsPath, pkPath, privPath, oldAttPath); err != nil {
		t.Fatalf("runProve za stariji timestamp nije uspeo: %v", err)
	}
	if err := runVerify(oldAttPath, validDigest, &maxZero, 336, pubPath, vkPath); err == nil {
		t.Fatal("očekivano je da runVerify padne jer je baza starija od 336h")
	}
}