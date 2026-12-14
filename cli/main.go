package main

import (
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	tedwards "github.com/consensys/gnark-crypto/ecc/twistededwards"
	cryptoEddsa "github.com/consensys/gnark-crypto/signature/eddsa"
	"github.com/consensys/gnark/frontend"
	gnarkEddsa "github.com/consensys/gnark/std/signature/eddsa"
)

type Attestation struct {
	Digest      string `json:"digest"`
	FreshnessTS uint64 `json:"freshness_ts"`
	MaxCritical uint64 `json:"max_critical"`
	Proof       []byte `json:"proof"`
}

func printUsage() {
	fmt.Printf(`vouch - Zero-Knowledge Proof CLI for container vulnerability compliance

Usage:
  vouch <command> [options]

Available Commands:
  init      Generate EdDSA keys (priv.key, pub.key) and Groth16 circuit keys (ccs.bin, pk.bin, vk.bin)
  prove     Sign a vulnerability report and generate a JSON attestation with ZKP proof
  verify    Verify a JSON attestation and validate its database freshness age
  set-dir   Set (or print) the default directory for keys and circuit files

Current default key directory: %s

Use "vouch <command> -h" for more information about a command.
`, getDefaultKeyDir())
}

func configFilePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".vouch", "default_dir"), nil
}

func getDefaultKeyDir() string {
	if envDir := strings.TrimSpace(os.Getenv("VOUCH_DIR")); envDir != "" {
		return envDir
	}
	if cfgPath, err := configFilePath(); err == nil {
		if data, err := os.ReadFile(cfgPath); err == nil {
			if saved := strings.TrimSpace(string(data)); saved != "" {
				return saved
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".vouch")
	}
	return "."
}

func resolveKeyDir(flagDir string) string {
	if strings.TrimSpace(flagDir) != "" {
		return flagDir
	}
	return getDefaultKeyDir()
}

func resolvePath(explicitPath, baseDir, defaultFilename string) string {
	if strings.TrimSpace(explicitPath) != "" {
		return explicitPath
	}
	return filepath.Join(baseDir, defaultFilename)
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "-h", "--help", "help":
		printUsage()
		os.Exit(0)

	case "set-dir":
		setDirCmd := flag.NewFlagSet("set-dir", flag.ExitOnError)
		setDirCmd.Usage = func() {
			fmt.Fprintf(os.Stderr, `Usage:
  vouch set-dir [directory]

Set the default directory where vouch stores and reads keys (priv.key, pub.key, ccs.bin, pk.bin, vk.bin).
If no directory is provided, prints the currently active directory.

Current default key directory: %s
`, getDefaultKeyDir())
		}
		setDirCmd.Parse(os.Args[2:])

		if setDirCmd.NArg() == 0 {
			fmt.Printf("Current key directory: %s\n", getDefaultKeyDir())
			os.Exit(0)
		}
		if err := runSetDir(setDirCmd.Arg(0)); err != nil {
			fmt.Fprintf(os.Stderr, "set-dir failed: %v\n", err)
			os.Exit(1)
		}

	case "init":
		initCmd := flag.NewFlagSet("init", flag.ExitOnError)
		dir := initCmd.String("dir", "", "Directory for generated keys and circuit files (overrides default)")
		privOut := initCmd.String("priv-out", "", "Output path for private key (default: <dir>/priv.key)")
		pubOut := initCmd.String("pub-out", "", "Output path for public key (default: <dir>/pub.key)")
		ccsOut := initCmd.String("ccs-out", "", "Output path for compiled constraint system (default: <dir>/ccs.bin)")
		pkOut := initCmd.String("pk-out", "", "Output path for proving key (default: <dir>/pk.bin)")
		vkOut := initCmd.String("vk-out", "", "Output path for verifying key (default: <dir>/vk.bin)")
		initCmd.Parse(os.Args[2:])

		baseDir := resolveKeyDir(*dir)
		pPriv := resolvePath(*privOut, baseDir, "priv.key")
		pPub := resolvePath(*pubOut, baseDir, "pub.key")
		pCcs := resolvePath(*ccsOut, baseDir, "ccs.bin")
		pPk := resolvePath(*pkOut, baseDir, "pk.bin")
		pVk := resolvePath(*vkOut, baseDir, "vk.bin")

		if err := runInit(pPriv, pPub, pCcs, pPk, pVk); err != nil {
			fmt.Fprintf(os.Stderr, "init failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Initialization complete: artifacts saved in %s\n", baseDir)

	case "prove":
		proveCmd := flag.NewFlagSet("prove", flag.ExitOnError)
		dir := proveCmd.String("dir", "", "Directory containing keys and circuit files (overrides default)")
		digest := proveCmd.String("digest", "", "Container image SHA-256 digest (required)")
		critical := proveCmd.Uint64("critical", 0, "Detected critical vulnerabilities count")
		maxCritical := proveCmd.Uint64("max-critical", 0, "Maximum allowed critical vulnerabilities")
		freshnessTS := proveCmd.Uint64("freshness", 0, "Scanner DB UpdatedAt timestamp in hours since Unix epoch (required)")
		ccsPath := proveCmd.String("ccs", "", "Path to compiled constraint system (default: <dir>/ccs.bin)")
		pkPath := proveCmd.String("pk", "", "Path to proving key (default: <dir>/pk.bin)")
		privKeyPath := proveCmd.String("priv-key", "", "Path to scanner private key (default: <dir>/priv.key)")
		outPath := proveCmd.String("out", "attestation.json", "Output path for generated JSON attestation")
		proveCmd.Parse(os.Args[2:])

		if strings.TrimSpace(*digest) == "" {
			fmt.Fprintln(os.Stderr, "prove failed: --digest is required")
			proveCmd.Usage()
			os.Exit(1)
		}
		if *freshnessTS == 0 {
			fmt.Fprintln(os.Stderr, "prove failed: --freshness is required and must be greater than 0 (hours since Unix epoch)")
			proveCmd.Usage()
			os.Exit(1)
		}

		baseDir := resolveKeyDir(*dir)
		pCcs := resolvePath(*ccsPath, baseDir, "ccs.bin")
		pPk := resolvePath(*pkPath, baseDir, "pk.bin")
		pPriv := resolvePath(*privKeyPath, baseDir, "priv.key")

		if err := runProve(*digest, *critical, *maxCritical, *freshnessTS, pCcs, pPk, pPriv, *outPath); err != nil {
			fmt.Fprintf(os.Stderr, "prove failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Attestation successfully generated at %s\n", *outPath)

	case "verify":
		verifyCmd := flag.NewFlagSet("verify", flag.ExitOnError)
		dir := verifyCmd.String("dir", "", "Directory containing public keys (overrides default)")
		attestationPath := verifyCmd.String("attestation", "attestation.json", "Path to JSON attestation file")
		digest := verifyCmd.String("digest", "", "Expected container image SHA-256 digest (optional, enforces match if set)")
		maxCritical := verifyCmd.Uint64("max-critical", 0, "Max allowed critical vulnerabilities by cluster policy (optional)")
		maxAgeHours := verifyCmd.Uint64("max-age", 336, "Max allowed DB age in hours (default: 336 / 2 weeks)")
		pubKeyPath := verifyCmd.String("pub-key", "", "Path to scanner public key (default: <dir>/pub.key)")
		vkPath := verifyCmd.String("vk", "", "Path to verifying key (default: <dir>/vk.bin)")
		verifyCmd.Parse(os.Args[2:])

		if strings.TrimSpace(*attestationPath) == "" {
			fmt.Fprintln(os.Stderr, "verify failed: --attestation path cannot be empty")
			os.Exit(1)
		}

		var policyMaxCritical *uint64
		verifyCmd.Visit(func(f *flag.Flag) {
			if f.Name == "max-critical" {
				policyMaxCritical = maxCritical
			}
		})

		baseDir := resolveKeyDir(*dir)
		pPub := resolvePath(*pubKeyPath, baseDir, "pub.key")
		pVk := resolvePath(*vkPath, baseDir, "vk.bin")

		if err := runVerify(*attestationPath, *digest, policyMaxCritical, *maxAgeHours, pPub, pVk); err != nil {
			fmt.Fprintf(os.Stderr, "verify failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Attestation verified successfully!")

	default:
		fmt.Fprintf(os.Stderr, "Error: unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func runSetDir(dir string) error {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("invalid path: %w", err)
	}
	if err := os.MkdirAll(absDir, 0700); err != nil {
		return fmt.Errorf("failed to create target directory: %w", err)
	}

	cfgPath, err := configFilePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(cfgPath, []byte(absDir+"\n"), 0600); err != nil {
		return err
	}

	fmt.Printf("Default key directory set to: %s\n", absDir)
	return nil
}

func runInit(privOut, pubOut, ccsOut, pkOut, vkOut string) error {
	for _, p := range []string{privOut, pubOut, ccsOut, pkOut, vkOut} {
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			return fmt.Errorf("creating directory for %s: %w", p, err)
		}
	}

	privKey, err := GenerateKeys()
	if err != nil {
		return err
	}

	if err := os.WriteFile(privOut, privKey.Bytes(), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(pubOut, privKey.Public().Bytes(), 0644); err != nil {
		return err
	}

	return SetupCircuit(ccsOut, pkOut, vkOut)
}

func runProve(digest string, critical, maxCritical, freshnessTS uint64, ccsPath, pkPath, privKeyPath, outPath string) error {
	keyBytes, err := os.ReadFile(privKeyPath)
	if err != nil {
		return fmt.Errorf("error opening priv.key: %w", err)
	}
	privKey, err := cryptoEddsa.New(tedwards.BN254, rand.Reader)
	if err != nil {
		return err
	}
	if _, err := privKey.SetBytes(keyBytes); err != nil {
		return fmt.Errorf("invalid private key format: %w", err)
	}

	digestHi, digestLo, err := SplitDigest(digest)
	if err != nil {
		return err
	}

	vulns := [4]uint64{critical, 0, 0, 0} // TODO: add high, medium, low later
	sigBytes, err := SignReport(privKey, digestHi, digestLo, freshnessTS, vulns)
	if err != nil {
		return fmt.Errorf("error creating signature: %w", err)
	}

	var sig gnarkEddsa.Signature
	sig.Assign(tedwards.BN254, sigBytes)

	var pubKey gnarkEddsa.PublicKey
	pubKey.Assign(tedwards.BN254, privKey.Public().Bytes())

	assignment := Critical{
		ImageDigestHi:   digestHi,
		ImageDigestLo:   digestLo,
		MaxCritical:     maxCritical,
		PublicKey:       pubKey,
		FreshnessTS:     freshnessTS,
		Vulnerabilities: [4]frontend.Variable{critical, 0, 0, 0},
		Signature:       sig,
	}

	proofBytes, err := GenerateProof(assignment, ccsPath, pkPath)
	if err != nil {
		return fmt.Errorf("generating proof failed (hint: check circuit rules): %w", err)
	}

	att := Attestation{
		Digest:      digest,
		FreshnessTS: freshnessTS,
		MaxCritical: maxCritical,
		Proof:       proofBytes,
	}

	attBytes, err := json.MarshalIndent(att, "", "  ")
	if err != nil {
		return fmt.Errorf("error encoding attestation JSON: %w", err)
	}

	return os.WriteFile(outPath, attBytes, 0644)
}

func runVerify(attestationPath, expectedDigest string, policyMaxCritical *uint64, maxAgeHours uint64, pubKeyPath, vkPath string) error {
	attBytes, err := os.ReadFile(attestationPath)
	if err != nil {
		return fmt.Errorf("error reading attestation file: %w", err)
	}

	var att Attestation
	if err := json.Unmarshal(attBytes, &att); err != nil {
		return fmt.Errorf("invalid attestation JSON format: %w", err)
	}

	if strings.TrimSpace(expectedDigest) != "" && expectedDigest != att.Digest {
		return fmt.Errorf("digest mismatch: attestation is for %s, expected %s", att.Digest, expectedDigest)
	}

	targetMaxCritical := att.MaxCritical
	if policyMaxCritical != nil {
		targetMaxCritical = *policyMaxCritical
	}

	now := uint64(time.Now().Unix()) / 3600
	if att.FreshnessTS > now {
		return fmt.Errorf("invalid timestamp: freshnessTS (%d) is in the future", att.FreshnessTS)
	}
	timeGap := now - att.FreshnessTS
	if timeGap > maxAgeHours {
		return fmt.Errorf("scanner database is too old (age: %d hours, max allowed: %d)", timeGap, maxAgeHours)
	}

	digestHi, digestLo, err := SplitDigest(att.Digest)
	if err != nil {
		return err
	}

	pubKeyBytes, err := os.ReadFile(pubKeyPath)
	if err != nil {
		return fmt.Errorf("error opening pub.key: %w", err)
	}
	var pubKey gnarkEddsa.PublicKey
	pubKey.Assign(tedwards.BN254, pubKeyBytes)

	publicAssignment := Critical{
		ImageDigestHi: digestHi,
		ImageDigestLo: digestLo,
		MaxCritical:   targetMaxCritical,
		PublicKey:     pubKey,
		FreshnessTS:   att.FreshnessTS,
	}

	if err := VerifyProof(publicAssignment, att.Proof, vkPath); err != nil {
		return fmt.Errorf("proof verification failed: %w", err)
	}

	return nil
}