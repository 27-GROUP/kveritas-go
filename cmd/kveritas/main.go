package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Mamadou2727/kveritas-go/internal/agenttrace"
	"github.com/Mamadou2727/kveritas-go/internal/anchor"
	"github.com/Mamadou2727/kveritas-go/internal/bundle"
	"github.com/Mamadou2727/kveritas-go/internal/client"
	"github.com/Mamadou2727/kveritas-go/internal/compute"
	"github.com/Mamadou2727/kveritas-go/internal/crypto"
	"github.com/Mamadou2727/kveritas-go/internal/hardware"
	"github.com/Mamadou2727/kveritas-go/internal/harness"
	"github.com/Mamadou2727/kveritas-go/internal/hmca"
	"github.com/Mamadou2727/kveritas-go/internal/pdf"
	"github.com/Mamadou2727/kveritas-go/internal/provenance"
	"github.com/Mamadou2727/kveritas-go/internal/runner"
	"github.com/Mamadou2727/kveritas-go/internal/session"
	"github.com/Mamadou2727/kveritas-go/internal/signer"
	"github.com/google/uuid"
	"github.com/spf13/cobra"
)

const defaultServer = "https://kveritas-api-production.up.railway.app"

// Fronts the attestation server so its host stays hidden.
const publicVerifyServer = "https://kveritas.org"

var root = &cobra.Command{
	Use:   "kveritas",
	Short: "K-Veritas: cryptographic verification for computational experiments",
	Long: `K-Veritas cryptographically binds a published result to the exact
code, hardware, and time that produced it.

Workflow:
  kveritas run -- <cmd>      Run a monitored experiment (starts a session if needed).
  kveritas <cmd>             Same, for any program on PATH: kveritas python train.py
  kveritas run --seal -- <cmd>
                             Run, then sign and write report.pdf in one step.
  kveritas shell             Recorded terminal: every command you type is a run.
  kveritas seal              Bundle and sign the session; produce a PDF report.
  kveritas seal --claim acc  Same, claiming a result at its latest value.
  kveritas verify <pdf>      Verify a signed report (no account required).
  kveritas check --claims c.json --report r.pdf
                             Check paper claims against signed results.
  kveritas generate-claims --report r.pdf
                             Generate a claims.json template from a report.
  kveritas autolog on        Find results in output and metric files when a run prints no KV lines.

History (every step is anchored; nothing is ever deleted):
  kveritas log               The session as a tree: runs, checkpoints, branches.
  kveritas checkpoint -m msg Save the project's files as a point to come back to.
  kveritas restore <id>      Put the files back as they were at a checkpoint.
  kveritas branch [name]     List branches, or start or switch to one.
  kveritas set-aside <run>   Move a run out of the main results, keeping it in the report.
  kveritas web               The same, in your browser: tree, changed files, buttons.

Other sessions (each report lists the sessions you started but never sealed):
  kveritas key               This machine's signer key and its session history.
  kveritas key link [code]   Share one history across your machines.

  kveritas status            Your branch, files changed since the checkpoint, the session.
  kveritas update            Update to the latest version.

Result lines your program prints:
  KV <name>=<number> [<name>=<number> ...] [step=<label>]
  KV claim <name>=<number> [phase=<phase>]
  KV seed <value>
  KV phase <name>
  KV model params=<int> arch=<name> precision=<fp16|bf16|fp32>
  KV workload dataset_size=<int> epochs=<float> batch_size=<int> [seq_len=<int>]
  KV artifact role=model|dataset [name=<ref>] path=<file> visibility=public|private
The KVERITAS_METRIC/PHASE/CLAIM/INPUT/MODEL/WORKLOAD lines are still accepted.
Every run also gets measured results: time, CPU, memory, GPU and energy.`,
	SilenceUsage: true,
}

var cmdClean = &cobra.Command{
	Use:   "clean [session-id]",
	Short: "Remove the session completely; it appears in no report",
	Long: `Removes the .kveritas directory and all session data, and frees this
machine for a new session. The session is erased from your history: no
later report lists it. With a session id (8 characters are enough), removes
that session wherever its folder is. Cannot be undone.`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 1 {
			return cleanByID(args[0])
		}
		if os.Getenv("KVERITAS_SHELL") != "" {
			return fmt.Errorf("exit the shell first, then run kveritas clean")
		}
		kvDir, err := session.Find()
		if err != nil {
			return fmt.Errorf("no session found to clean")
		}
		if err := cleanSession(kvDir); err != nil {
			return err
		}
		if err := os.RemoveAll(kvDir); err != nil {
			return fmt.Errorf("removing session directory: %w", err)
		}
		fmt.Println("Session removed.")
		return nil
	},
}

func shortRun() {
	if len(os.Args) < 2 || strings.HasPrefix(os.Args[1], "-") {
		return
	}
	name := os.Args[1]
	if name == "help" || name == "completion" {
		return
	}
	for _, c := range root.Commands() {
		if c.Name() == name || c.HasAlias(name) {
			return
		}
	}
	if _, err := exec.LookPath(name); err != nil {
		return
	}
	os.Args = append([]string{os.Args[0], "run", "--"}, os.Args[1:]...)
}

func main() {
	if len(os.Args) > 2 && os.Args[1] == agenttrace.ShimArg {
		err := agenttrace.Shim(os.Args[3:])
		fmt.Fprintf(os.Stderr, "kveritas: %v\n", err)
		os.Exit(127)
	}
	client.Version = version
	root.AddCommand(cmdInit, cmdRun, cmdAgent, cmdRecord, cmdSeal, cmdVerify, cmdCheck, cmdStatus, cmdGenerateClaims, cmdUpdate, cmdClean)
	root.AddCommand(cmdProve, cmdVerifyProof, cmdCheckout)
	root.AddCommand(cmdHarnessProve, cmdVerifyHarnessProof)
	root.AddCommand(cmdArchiveRecord, cmdVersion, cmdHardware, cmdAutolog, cmdShell)
	root.AddCommand(cmdCheckpoint, cmdRestore, cmdBranch, cmdSetAside, cmdLog, cmdWeb)
	root.AddCommand(cmdKey)
	shortRun()
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

var proveProject string
var proveOutput string

var cmdProve = &cobra.Command{
	Use:   "prove <report.pdf> <file> [file...]",
	Short: "Prove one or more files were part of a signed snapshot, revealing nothing else",
	Args:  cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		reportPath, files := args[0], args[1:]
		meta, err := pdf.ExtractMetadata(reportPath)
		if err != nil {
			return err
		}
		ks, err := provenance.LoadKeystore(provKeyPath(reportPath))
		if err != nil {
			return fmt.Errorf("reading proof keystore next to the report: %w", err)
		}
		project := proveProject
		if project == "" {
			project, _ = os.Getwd()
		}

		proof := &provenance.Proof{Kind: "kveritas-proof", Seal: meta.Seal}
		for _, rel := range files {
			pf, err := ks.BuildProofFile(project, rel)
			if err != nil {
				return err
			}
			proof.Files = append(proof.Files, *pf)
		}

		data, err := json.MarshalIndent(proof, "", "  ")
		if err != nil {
			return err
		}
		out := proveOutput
		if out == "" {
			out = "kveritas-proof.json"
		}
		if err := os.WriteFile(out, data, 0644); err != nil {
			return err
		}
		fmt.Printf("Proof written: %s (%d file(s))\n", out, len(proof.Files))
		for _, pf := range proof.Files {
			fmt.Printf("  %s  (run %d, %s)\n", pf.Path, pf.Run, pf.Event.Kind)
		}
		fmt.Println("Share this one file to prove those files; everything else stays hidden.")
		return nil
	},
}

var harnessProveInput string
var harnessProveOutput string
var harnessProveTUID string
var harnessProveOut string

var cmdHarnessProve = &cobra.Command{
	Use:   "harness-prove <session.json> <entry-index | --tool-use-id ID>",
	Short: "Prove a recorded prompt or output was in a signed agent session",
	Args:  cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		report, ok := loadHarnessReport(args[0])
		if !ok {
			return fmt.Errorf("%s is not a harness session", args[0])
		}
		index := -1
		if harnessProveTUID != "" {
			for _, e := range report.Entries {
				if e.ToolUseID == harnessProveTUID {
					index = e.Index
					break
				}
			}
			if index < 0 {
				return fmt.Errorf("no entry with tool_use_id %q", harnessProveTUID)
			}
		} else if len(args) == 2 {
			n, err := strconv.Atoi(args[1])
			if err != nil {
				return fmt.Errorf("entry index must be a number or use --tool-use-id")
			}
			index = n
		} else {
			return fmt.Errorf("give an entry index or --tool-use-id")
		}

		var input, output []byte
		var err error
		if harnessProveInput != "" {
			if input, err = os.ReadFile(harnessProveInput); err != nil {
				return fmt.Errorf("reading input content: %w", err)
			}
		}
		if harnessProveOutput != "" {
			if output, err = os.ReadFile(harnessProveOutput); err != nil {
				return fmt.Errorf("reading output content: %w", err)
			}
		}

		proof, err := harness.BuildProof(report, index, input, output)
		if err != nil {
			return err
		}
		data, err := json.MarshalIndent(proof, "", "  ")
		if err != nil {
			return err
		}
		out := harnessProveOut
		if out == "" {
			out = fmt.Sprintf("harness-proof-%d.json", index)
		}
		if err := os.WriteFile(out, data, 0644); err != nil {
			return err
		}
		fmt.Printf("Proof written: %s\n", out)
		fmt.Println("Share this one file to prove that content was recorded; every other entry stays a hash.")
		return nil
	},
}

var cmdVerifyHarnessProof = &cobra.Command{
	Use:   "verify-harness-proof <proof.json>",
	Short: "Check a harness prompt/output proof",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		var proof harness.Proof
		if err := json.Unmarshal(data, &proof); err != nil {
			return err
		}
		res := harness.VerifyProof(&proof)
		if !res.Valid {
			fmt.Printf("REJECTED: %s\n", res.Detail)
			return fmt.Errorf("proof did not verify")
		}
		if res.SelfAttested {
			fmt.Printf("SELF-ATTESTED (session signed with a key other than the K-Veritas server key)\n")
		} else {
			fmt.Printf("VERIFIED\n")
		}
		fmt.Printf("Session:   %s\n", res.SessionID)
		fmt.Printf("Entry:     #%d  %s  (%s)\n", res.Entry.Index, res.Entry.Type, res.Entry.Actor)
		if res.InputMatch {
			fmt.Printf("Input:     matches the recorded input hash at this position\n")
		}
		if res.OutputMatch {
			fmt.Printf("Output:    matches the recorded output hash at this position\n")
		}
		return nil
	},
}

var cmdVerifyProof = &cobra.Command{
	Use:   "verify-proof <proof.json> | <report.pdf> <proof.json>",
	Short: "Check a selective-disclosure proof",
	Args:  cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		proofPath := args[len(args)-1]
		data, err := os.ReadFile(proofPath)
		if err != nil {
			return err
		}
		var proof provenance.Proof
		if err := json.Unmarshal(data, &proof); err != nil {
			return err
		}

		seal := proof.Seal
		if len(args) == 2 {
			meta, err := pdf.ExtractMetadata(args[0])
			if err != nil {
				return err
			}
			seal = meta.Seal
		}
		if seal == nil {
			return fmt.Errorf("proof has no embedded seal; pass the report: verify-proof <report.pdf> <proof.json>")
		}
		return verifyProofAgainstSeal(&proof, seal)
	},
}

func verifyProofAgainstSeal(proof *provenance.Proof, seal *session.SealRecord) error {
	if err := verifyReportSignature(seal); err != nil {
		return fmt.Errorf("report signature: %w", err)
	}
	status := "VERIFIED"
	if trusted, err := crypto.OriginConfirmed(seal.PublicKeyPEM, nil, seal.SignedAt); err != nil || !trusted {
		status = "SELF-ATTESTED"
		fmt.Fprintf(out, "SELF-ATTESTED: the report is signed with a key other than the K-Veritas server key; its origin cannot be confirmed.\n")
	}
	commits := provenance.SignedCommits(seal.CanonicalJSON)
	roots := provenance.SignedRoots(seal.CanonicalJSON)
	ok := 0
	for _, pf := range proof.Files {
		if err := provenance.VerifyFile(&pf, roots); err != nil {
			fmt.Fprintf(out, "REJECTED  %s  (%s)\n", pf.Path, err)
			continue
		}
		content, _ := base64.StdEncoding.DecodeString(pf.ContentB64)
		// Snapshot labels come from the report: only the proof's root is committed.
		refs := commits[pf.Root]
		run := 0
		var where []string
		seen := map[string]bool{}
		for _, ref := range refs {
			run = ref.Run
			w := ref.Event.Kind
			if ref.Event.Name != "" {
				w += ":" + ref.Event.Name
			}
			if !seen[w] {
				seen[w] = true
				where = append(where, w)
			}
		}
		fmt.Fprintf(out, "%s  %s  (run %d, %s, %d bytes)\n", status, pf.Path, run,
			strings.Join(where, "/"), len(content))
		ok++
	}
	fmt.Fprintf(out, "%d of %d file(s) verified against the signed report.\n", ok, len(proof.Files))
	if ok != len(proof.Files) {
		return fmt.Errorf("some files did not verify")
	}
	return nil
}

func loadProofFile(path string) (*provenance.Proof, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var proof provenance.Proof
	if err := json.Unmarshal(data, &proof); err != nil {
		return nil, false
	}
	if proof.Kind != "kveritas-proof" {
		return nil, false
	}
	return &proof, true
}

var checkoutReport string

var cmdCheckout = &cobra.Command{
	Use:   "checkout <bundle.zip> <[run:]phase|index> <outdir>",
	Short: "Reconstruct the files of a snapshot from a checkout bundle",
	Args:  cobra.ExactArgs(3),
	RunE: func(cmd *cobra.Command, args []string) error {
		if checkoutReport != "" {
			if err := checkBundleBinding(checkoutReport, args[0]); err != nil {
				return err
			}
		} else {
			fmt.Fprintln(os.Stderr, "[kveritas] Note: pass --report <report.pdf> to verify the bundle against the signature.")
		}
		n, err := provenance.Checkout(args[0], args[1], args[2])
		if err != nil {
			return err
		}
		fmt.Printf("Checked out %d files from snapshot %q into %s\n", n, args[1], args[2])
		return nil
	},
}

func provKeyPath(reportPath string) string {
	return reportPath + ".provkey.json"
}

func provBundlePath(reportPath string) string {
	return reportPath + ".kvbundle.zip"
}

func verifyReportSignature(seal *session.SealRecord) error {
	if seal == nil || seal.CanonicalJSON == "" {
		return fmt.Errorf("report has no signed data")
	}
	if crypto.HashBytes([]byte(seal.CanonicalJSON)) != seal.DataHash {
		return fmt.Errorf("data hash mismatch")
	}
	pub, err := crypto.LoadPublicKey([]byte(seal.PublicKeyPEM))
	if err != nil {
		return err
	}
	payload := crypto.Payload(seal.DataHash, seal.Nonce, seal.SignedAt)
	return crypto.VerifyPSS(pub, payload, seal.Signature)
}

func checkBundleBinding(reportPath, bundlePath string) error {
	meta, err := pdf.ExtractMetadata(reportPath)
	if err != nil {
		return err
	}
	if err := verifyReportSignature(meta.Seal); err != nil {
		return fmt.Errorf("report signature: %w", err)
	}
	data, err := os.ReadFile(bundlePath)
	if err != nil {
		return err
	}
	if crypto.HashBytes(data) == meta.Seal.CheckoutBundleHash {
		return nil
	}
	return fmt.Errorf("TAMPERED: bundle hash does not match the signed report")
}

var (
	initServer     string
	initLocal      bool
	initHarness    bool
	initDesignate  string
	initAgent      string
	initOperator   string
	initDisclosure string
	initShowNames  bool
	initNoHooks    bool
	initAutolog    bool
)

const defaultDesignation = `{"designate":["tool_call","file_effect","model_turn","spawn","self_claim","approval"]}`

var cmdInit = &cobra.Command{
	Use:   "init",
	Short: "Initialize a K-Veritas session in the current directory",
	RunE: func(cmd *cobra.Command, args []string) error {
		kvDir := filepath.Join(".", session.DirName)
		if _, err := os.Stat(kvDir); err == nil {
			return fmt.Errorf("session already exists in %s; use 'kveritas status' to inspect it", kvDir)
		}

		if err := os.MkdirAll(kvDir, 0700); err != nil {
			return err
		}

		wd, err := os.Getwd()
		if err != nil {
			return err
		}

		machineID := hardware.MachineID()
		sessionID := uuid.New().String()

		if initHarness {
			if err := harnessInit(kvDir, wd, machineID, sessionID); err != nil {
				_ = os.RemoveAll(kvDir)
				return err
			}
			return nil
		}

		var token string
		serverURL := initServer
		initAt := time.Now().UTC()
		key, kerr := signer.Load()
		if kerr != nil {
			fmt.Fprintf(os.Stderr, "[kveritas] Warning: no signer key (%v); this report will not list your other sessions\n", kerr)
		}

		if !initLocal {
			c := client.New(serverURL)
			var proof *client.SignerProof
			if key != nil {
				proof = &client.SignerProof{PublicKey: key.Public(), Signature: key.Sign(signer.StartMessage(sessionID, initAt.Format(time.RFC3339Nano)))}
			}
			initResp, err := c.Init(sessionID, machineID, initAt.Format(time.RFC3339Nano), proof)
			if err != nil {
				_ = os.RemoveAll(kvDir)
				return initError(err)
			}
			token = initResp.Token
			initNotices(initResp)
		} else {
			token = "local"
			serverURL = "local"
			if err := startLocal(key, sessionID); err != nil {
				_ = os.RemoveAll(kvDir)
				return err
			}
		}

		if initShowNames && initDisclosure == "redacted" {
			initDisclosure = "names"
		}

		salt, err := crypto.RandomNonce()
		if err != nil {
			return err
		}

		sess := &session.Session{
			ID:         sessionID,
			InitAt:     initAt,
			ProjectDir: wd,
			MachineID:  machineID,
			Token:      token,
			ServerURL:  serverURL,
			Runs:       []string{},
			Disclosure: initDisclosure,
			ProvSalt:   salt,
		}
		if key != nil {
			sess.Signer = key.Fingerprint()
		}
		if initAutolog {
			sess.Results = "autolog"
		}

		if err := sess.Save(kvDir); err != nil {
			return err
		}

		fmt.Printf("Session initialized: %s\n", sessionID)
		fmt.Printf("Disclosure: %s\n", initDisclosure)
		return nil
	},
}

func init() {
	cmdInit.Flags().StringVar(&initServer, "server", defaultServer, "attestation server URL")
	cmdInit.Flags().BoolVar(&initLocal, "local", false, "local mode: sign with a local key, no server")
	cmdInit.Flags().BoolVar(&initHarness, "harness", false, "harness mode: record a hash-chained log of designated agent actions")
	cmdInit.Flags().StringVar(&initDesignate, "designate", "", "path to a designation policy file (default: all consequential actions)")
	cmdInit.Flags().StringVar(&initAgent, "agent", "unknown-agent", "agent identity (e.g. claude-code/<model>)")
	cmdInit.Flags().StringVar(&initOperator, "operator", "", "operator identity (default: current user)")
	cmdInit.Flags().StringVar(&initDisclosure, "disclosure", "redacted", "provenance disclosure: redacted (default), names, or open")
	cmdInit.Flags().BoolVar(&initShowNames, "show-names", false, "keep real file names in the report (no content bundled); same as --disclosure names")
	cmdInit.Flags().BoolVar(&initAutolog, "autolog", false, "find results in output and metric files when a run prints no KV lines")
	cmdInit.Flags().BoolVar(&initNoHooks, "no-hooks", false, "harness mode: do not install Claude Code hooks (actions are recorded another way)")
	cmdProve.Flags().StringVar(&proveProject, "project", "", "project directory holding the files (default: current directory)")
	cmdProve.Flags().StringVarP(&proveOutput, "output", "o", "", "output proof path (default: kveritas-proof.json)")
	cmdHarnessProve.Flags().StringVar(&harnessProveInput, "input", "", "file with the prompt/tool-input content to reveal and prove")
	cmdHarnessProve.Flags().StringVar(&harnessProveOutput, "output-content", "", "file with the response/tool-output content to reveal and prove")
	cmdHarnessProve.Flags().StringVar(&harnessProveTUID, "tool-use-id", "", "select the entry by tool_use_id instead of index")
	cmdHarnessProve.Flags().StringVarP(&harnessProveOut, "out", "o", "", "output proof path (default: harness-proof-<index>.json)")
	cmdCheckout.Flags().StringVar(&checkoutReport, "report", "", "report PDF to verify the bundle against before checkout")
}

func initError(err error) error {
	var se *client.ServerError
	if errors.As(err, &se) && se.Status == http.StatusUpgradeRequired {
		return unsupportedVersion()
	}
	if errors.As(err, &se) && (se.Status == 403 || se.Status == 409) {
		return serverRefusal(err)
	}
	return fmt.Errorf("server registration failed: %w\n\nStart the server with: kveritas-server\nOr use --local for offline mode.", err)
}

func initNotices(resp *client.InitResponse) {
	if resp.Latest != "" {
		fmt.Fprintf(os.Stderr, "[kveritas] kveritas %s is available (this is %s): %s\n", resp.Latest, version, updateCommand())
	}
	if resp.Signer != nil {
		printUnsealed(resp.Signer.Unsealed)
	}
}

func startLocal(key *signer.Key, sessionID string) error {
	if open := localOpen(key); open != "" {
		return fmt.Errorf("session %s is still open on this machine. Seal it, or remove it with: kveritas clean %s", open, open)
	}
	if key != nil {
		if err := signer.RecordLocal(key, "start", sessionID); err != nil {
			fmt.Fprintf(os.Stderr, "[kveritas] Warning: could not record the session locally: %v\n", err)
		}
	}
	return nil
}

func harnessInit(kvDir, wd, machineID, sessionID string) error {
	designation := defaultDesignation
	if initDesignate != "" {
		data, err := os.ReadFile(initDesignate)
		if err != nil {
			return fmt.Errorf("reading designation policy: %w", err)
		}
		designation = string(data)
	}

	operator := initOperator
	if operator == "" {
		if u := os.Getenv("USER"); u != "" {
			operator = u
		} else {
			operator = "local"
		}
	}

	nonce, err := crypto.RandomNonce()
	if err != nil {
		return err
	}
	key, kerr := signer.Load()
	if kerr != nil {
		fmt.Fprintf(os.Stderr, "[kveritas] Warning: no signer key (%v); this report will not list your other sessions\n", kerr)
	}
	initAt := time.Now().UTC()

	g := &harness.Genesis{
		SessionID:       sessionID,
		MachineID:       machineID,
		AgentIdentity:   initAgent,
		OperatorID:      operator,
		Designation:     designation,
		DesignationHash: crypto.HashBytes([]byte(designation)),
		StartAt:         initAt.Format(time.RFC3339Nano),
		Nonce:           nonce,
	}
	gHash, err := g.CoreHash()
	if err != nil {
		return err
	}
	g.Hash = gHash

	serverURL := initServer
	token := "local"
	if initLocal {
		serverURL = "local"
		sig, err := localSignGenesis(gHash, sealKeyPath)
		if err != nil {
			return err
		}
		g.Server = *sig
		if err := startLocal(key, sessionID); err != nil {
			return err
		}
	} else {
		var proof *client.SignerProof
		if key != nil {
			proof = &client.SignerProof{PublicKey: key.Public(), Signature: key.Sign(signer.StartMessage(sessionID, g.StartAt))}
		}
		resp, err := client.New(serverURL).HarnessInit(sessionID, machineID, g.StartAt, gHash, proof)
		if err != nil {
			return initError(err)
		}
		token = resp.Token
		initNotices(&resp.InitResponse)
		g.Server = harness.ServerSig{
			Signature:    resp.GenesisSignature,
			Nonce:        resp.GenesisNonce,
			SignedAt:     resp.GenesisSignedAt,
			PublicKeyPEM: resp.PublicKeyPEM,
		}
	}

	sess := &session.Session{
		ID:         sessionID,
		InitAt:     initAt,
		ProjectDir: wd,
		MachineID:  machineID,
		Token:      token,
		ServerURL:  serverURL,
		Type:       "harness",
		Runs:       []string{},
	}
	if key != nil {
		sess.Signer = key.Fingerprint()
	}
	sess.Disclosure = provenance.ParseLevel(initDisclosure).String()
	if err := sess.Save(kvDir); err != nil {
		return err
	}
	if err := harness.SaveGenesis(kvDir, g); err != nil {
		return err
	}

	hooksInstalled := !initNoHooks
	if hooksInstalled {
		if err := installClaudeHooks(wd); err != nil {
			hooksInstalled = false
			fmt.Fprintf(os.Stderr, "[kveritas] Warning: could not install Claude Code hooks: %v\n", err)
		}
	}

	fmt.Printf("Harness session initialized: %s\n", sessionID)
	fmt.Printf("Agent:       %s\n", g.AgentIdentity)
	fmt.Printf("Operator:    %s\n", g.OperatorID)
	fmt.Printf("Designation: %s (server-signed at genesis)\n", g.DesignationHash[:16])
	if hooksInstalled {
		fmt.Printf("Chokepoint:  Claude Code hooks installed in .claude/settings.json\n")
	}
	return nil
}

func installClaudeHooks(projectDir string) error {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		exe = "kveritas"
	}
	claudeDir := filepath.Join(projectDir, ".claude")
	if err := os.MkdirAll(claudeDir, 0755); err != nil {
		return err
	}
	settingsPath := filepath.Join(claudeDir, "settings.json")

	settings := map[string]interface{}{}
	if data, err := os.ReadFile(settingsPath); err == nil {
		_ = json.Unmarshal(data, &settings)
	}

	hooks, _ := settings["hooks"].(map[string]interface{})
	if hooks == nil {
		hooks = map[string]interface{}{}
	}
	entry := func(cmd string) interface{} {
		return map[string]interface{}{
			"matcher": "*",
			"hooks":   []interface{}{map[string]interface{}{"type": "command", "command": cmd}},
		}
	}
	ours := map[string]string{
		"PreToolUse":       exe + " record --hook pre",
		"PostToolUse":      exe + " record --hook post",
		"UserPromptSubmit": exe + " record --hook prompt",
	}
	for event, cmd := range ours {
		arr, _ := hooks[event].([]interface{})
		hooks[event] = append(arr, entry(cmd))
	}
	settings["hooks"] = hooks

	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(settingsPath, data, 0644)
}

func localSignGenesis(gHash, keyPath string) (*harness.ServerSig, error) {
	if keyPath == "" {
		keyPath = "keys/private.pem"
	}
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("reading private key %s: %w", keyPath, err)
	}
	privKey, err := crypto.LoadPrivateKey(keyData)
	if err != nil {
		return nil, err
	}
	nonce, err := crypto.RandomNonce()
	if err != nil {
		return nil, err
	}
	signedAt := time.Now().UTC().Format(time.RFC3339Nano)
	sig, err := crypto.SignPSS(privKey, crypto.Payload(gHash, nonce, signedAt))
	if err != nil {
		return nil, err
	}
	pubPEM, err := crypto.MarshalPublicKey(&privKey.PublicKey)
	if err != nil {
		return nil, err
	}
	return &harness.ServerSig{Signature: sig, Nonce: nonce, SignedAt: signedAt, PublicKeyPEM: string(pubPEM)}, nil
}

var (
	recordActor      string
	recordParent     string
	recordType       string
	recordInput      string
	recordInputFile  string
	recordOutput     string
	recordOutputFile string
	recordHook       string
	recordJSON       bool
)

var cmdRecord = &cobra.Command{
	Use:   "record",
	Short: "Append a designated agent action to the harness session chain",
	RunE: func(cmd *cobra.Command, args []string) error {
		if recordHook != "" {
			return runHookRecord(recordHook)
		}
		kvDir, err := session.Find()
		if err != nil {
			return err
		}
		sess, err := session.Load(kvDir)
		if err != nil {
			return err
		}
		if sess.Type != "harness" {
			return fmt.Errorf("record is only valid for harness sessions; use 'kveritas init --harness'")
		}
		if sess.Sealed {
			return fmt.Errorf("session is already sealed; cannot record more actions")
		}
		if recordType == "" {
			return fmt.Errorf("--type is required")
		}
		inHash, err := contentHash(recordInput, recordInputFile)
		if err != nil {
			return err
		}
		outHash, err := contentHash(recordOutput, recordOutputFile)
		if err != nil {
			return err
		}
		committed, err := harness.AppendEntry(kvDir, harness.Entry{
			Actor:       recordActor,
			ParentActor: recordParent,
			Type:        recordType,
			InputHash:   inHash,
			OutputHash:  outHash,
		})
		if err != nil {
			return err
		}
		witnessEntry(kvDir, sess, committed)
		if recordJSON {
			return printJSON(map[string]interface{}{"index": committed.Index, "actor": committed.Actor, "type": committed.Type, "link": committed.Link})
		}
		fmt.Printf("Recorded entry %d: actor=%s type=%s\n", committed.Index, committed.Actor, committed.Type)
		return nil
	},
}

func contentHash(inline, file string) (string, error) {
	if file != "" {
		return crypto.HashFile(file)
	}
	return crypto.HashBytes([]byte(inline)), nil
}

func init() {
	cmdRecord.Flags().StringVar(&recordActor, "actor", "agent", "identity of the acting agent")
	cmdRecord.Flags().StringVar(&recordParent, "parent", "", "parent actor (for sub-agent actions)")
	cmdRecord.Flags().StringVar(&recordType, "type", "", "action type (tool_call, file_effect, model_turn, spawn, self_claim)")
	cmdRecord.Flags().StringVar(&recordInput, "input", "", "inline input content to hash")
	cmdRecord.Flags().StringVar(&recordInputFile, "input-file", "", "file whose content is the input")
	cmdRecord.Flags().StringVar(&recordOutput, "output", "", "inline output content to hash")
	cmdRecord.Flags().StringVar(&recordOutputFile, "output-file", "", "file whose content is the output")
	cmdRecord.Flags().StringVar(&recordHook, "hook", "", "Claude Code hook mode: pre, post, or prompt (reads the hook payload from stdin)")
	cmdRecord.Flags().BoolVar(&recordJSON, "json", false, "print the recorded entry as JSON")
}

type hookInput struct {
	SessionID     string          `json:"session_id"`
	HookEventName string          `json:"hook_event_name"`
	ToolName      string          `json:"tool_name"`
	ToolInput     json.RawMessage `json:"tool_input"`
	ToolResponse  json.RawMessage `json:"tool_response"`
	ToolUseID     string          `json:"tool_use_id"`
	AgentID       string          `json:"agent_id"`
	AgentType     string          `json:"agent_type"`
	Prompt        string          `json:"prompt"`
}

func topAgent(h hookInput) string {
	if name := os.Getenv("KVERITAS_AGENT_NAME"); name != "" {
		return name
	}
	if h.SessionID != "" {
		return h.SessionID
	}
	return "main"
}

func hookActor(h hookInput) string {
	top := topAgent(h)
	if h.AgentType != "" {
		id := h.AgentID
		if len(id) > 8 {
			id = id[:8]
		}
		return top + "/" + h.AgentType + "/" + id
	}
	return top
}

func spawnedAgentID(resp json.RawMessage) string {
	var r struct {
		AgentID string `json:"agentId"`
	}
	_ = json.Unmarshal(resp, &r)
	return r.AgentID
}

// The pre hook exits 2 on failure, so no designated effect happens without its entry.
func runHookRecord(event string) error {
	data, _ := io.ReadAll(os.Stdin)
	var h hookInput
	_ = json.Unmarshal(data, &h)

	kvDir, err := session.Find()
	if err != nil {
		return nil
	}
	sess, err := session.Load(kvDir)
	if err != nil {
		if event == "pre" {
			fmt.Fprintf(os.Stderr, "kveritas: session unreadable; blocking tool to preserve the audit chain: %v\n", err)
			os.Exit(2)
		}
		return nil
	}
	if sess.Type != "harness" || sess.Sealed {
		return nil
	}

	actor := hookActor(h)
	top := topAgent(h)
	var e harness.Entry
	switch event {
	case "pre":
		if h.ToolName == "" {
			return nil
		}
		e = harness.Entry{Actor: actor, TopAgent: top, AgentID: h.AgentID, Type: mapToolType(h.ToolName), ToolUseID: h.ToolUseID, InputHash: crypto.HashBytes(h.ToolInput), Target: hookTarget(h.ToolInput)}
	case "post":
		if h.ToolName == "" {
			return nil
		}
		e = harness.Entry{Actor: actor, TopAgent: top, AgentID: h.AgentID, Type: mapToolType(h.ToolName) + ".result", ToolUseID: h.ToolUseID, OutputHash: crypto.HashBytes(h.ToolResponse)}
		if h.ToolName == "Agent" || h.ToolName == "Task" {
			e.SpawnedID = spawnedAgentID(h.ToolResponse)
		}
	case "prompt":
		e = harness.Entry{Actor: "operator", TopAgent: top, Type: "prompt", InputHash: crypto.HashBytes([]byte(h.Prompt))}
	default:
		return nil
	}

	committed, err := harness.AppendEntry(kvDir, e)
	if err != nil {
		if event == "pre" {
			fmt.Fprintf(os.Stderr, "kveritas: could not record action; blocking tool to preserve the audit chain: %v\n", err)
			os.Exit(2)
		}
		return err
	}
	witnessEntry(kvDir, sess, committed)
	return nil
}

func witnessEntry(kvDir string, sess *session.Session, e *harness.Entry) {
	if queueAnchor(kvDir, sess, e) {
		c := client.New(sess.ServerURL)
		c.HTTPClient.Timeout = 3 * time.Second
		_, _ = anchor.Flush(c, kvDir)
	}
}

func queueAnchor(kvDir string, sess *session.Session, e *harness.Entry) bool {
	if sess.ServerURL == "local" || e.Chain == "" {
		return false
	}
	a := client.RunAnchor{Token: sess.Token, SessionID: sess.ID, MachineID: sess.MachineID, RunIndex: -1,
		StartedAt: e.Timestamp, EndedAt: e.Timestamp, Invocation: e.Index, RunDigest: e.Link, Chain: e.Chain, Kind: "agent"}
	return anchor.Enqueue(kvDir, a) == nil
}

func hookTarget(input json.RawMessage) string {
	var in struct {
		FilePath     string `json:"file_path"`
		NotebookPath string `json:"notebook_path"`
	}
	if json.Unmarshal(input, &in) != nil {
		return ""
	}
	p := in.FilePath
	if p == "" {
		p = in.NotebookPath
	}
	if p == "" {
		return ""
	}
	if !filepath.IsAbs(p) {
		wd, _ := os.Getwd()
		p = filepath.Join(wd, p)
	}
	return crypto.HashBytes([]byte(filepath.Clean(p)))
}

func mapToolType(tool string) string {
	switch tool {
	case "Agent", "Task":
		return "spawn"
	case "Write", "Edit", "MultiEdit", "NotebookEdit":
		return "file_effect"
	case "Bash":
		return "tool_call.exec"
	case "WebFetch", "WebSearch":
		return "tool_call.net"
	case "Read", "Glob", "Grep":
		return "tool_call.read"
	default:
		return "tool_call"
	}
}

func harnessSeal(kvDir string, sess *session.Session) error {
	g, err := harness.LoadGenesis(kvDir)
	if err != nil {
		return fmt.Errorf("loading genesis: %w", err)
	}
	entries, err := harness.LoadChain(kvDir)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return fmt.Errorf("no actions recorded; use 'kveritas record' first")
	}
	outPath := sealOutput
	if outPath == "" {
		outPath = fmt.Sprintf("kveritas-session-%s.pdf", sess.ID[:8])
	}
	var visual []byte
	if !strings.HasSuffix(strings.ToLower(outPath), ".json") {
		if entries, visual, err = reportEntry(kvDir, sess, g, entries); err != nil {
			return err
		}
	}
	chainHead := entries[len(entries)-1].Link

	seal := harness.Seal{ChainHead: chainHead, EntryCount: len(entries)}
	if sess.ServerURL == "local" || sealKeyPath != "" {
		s, err := localSignGenesis(chainHead, sealKeyPath)
		if err != nil {
			return err
		}
		seal.Server = *s
		if sess.ServerURL == "local" {
			seal.SignerHistory = localSignerHistory(sess, chainHead)
		}
	} else {
		c := client.New(sess.ServerURL)
		left, ferr := anchor.FlushWithin(c, kvDir, 30*time.Second)
		if se := (*client.ServerError)(nil); left > 0 && errors.As(ferr, &se) && se.Status == http.StatusConflict {
			return fmt.Errorf("the server refused %d agent action(s): %v. The log changed after they were recorded", left, serverRefusal(ferr))
		}
		if left > 0 {
			return fmt.Errorf("%d agent action(s) have not reached the server yet (%v); reconnect and seal again", left, ferr)
		}
		proof, err := sealProof(sess, chainHead)
		if err != nil {
			return err
		}
		resp, err := c.Seal(sess, chainHead, len(entries), nil, proof)
		if err != nil {
			return fmt.Errorf("server refused to seal: %w", serverRefusal(err))
		}
		seal.Server = harness.ServerSig{
			Signature:    resp.Signature,
			Nonce:        resp.Nonce,
			SignedAt:     resp.SignedAt,
			PublicKeyPEM: resp.PublicKeyPEM,
		}
		seal.LedgerCheckpoint, seal.SignerHistory = resp.Checkpoint, resp.SignerHistory
	}
	seal.SealedAt = time.Now().UTC().Format(time.RFC3339Nano)

	report := harness.Report{
		Version: "1.0",
		Genesis: *g,
		Entries: entries,
		Seal:    seal,
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if visual != nil {
		err = pdf.WriteAgent(visual, data, outPath)
	} else {
		err = os.WriteFile(outPath, data, 0644)
	}
	if err != nil {
		return err
	}

	sess.Sealed = true
	if err := sess.Save(kvDir); err != nil {
		return err
	}

	actors := map[string]int{}
	for _, e := range entries {
		actors[e.Actor]++
	}
	if sealJSON {
		return printJSON(map[string]interface{}{"session": outPath, "entries": len(entries), "chain_head": chainHead, "actors": actors})
	}
	fmt.Printf("Session sealed: %s\n", outPath)
	fmt.Printf("Entries:     %d\n", len(entries))
	fmt.Printf("Chain head:  %s\n", chainHead)
	fmt.Printf("Attribution: %s\n", formatActorCounts(actors))
	return nil
}

func reportEntry(kvDir string, sess *session.Session, g *harness.Genesis, entries []harness.Entry) ([]harness.Entry, []byte, error) {
	body := entries
	if n := len(entries); entries[n-1].Type == "report" {
		body = entries[:n-1]
	}
	visual, err := pdf.AgentVisual(*g, body)
	if err != nil {
		return nil, nil, err
	}
	h := crypto.HashBytes(visual)
	if len(body) < len(entries) && entries[len(entries)-1].OutputHash == h {
		return entries, visual, nil
	}
	committed, err := harness.AppendEntry(kvDir, harness.Entry{Actor: "kveritas", Type: "report", OutputHash: h})
	if err != nil {
		return nil, nil, err
	}
	queueAnchor(kvDir, sess, committed)
	return append(entries, *committed), visual, nil
}

func formatActorCounts(counts map[string]int) string {
	actors := make([]string, 0, len(counts))
	for a := range counts {
		actors = append(actors, a)
	}
	sort.Strings(actors)
	parts := make([]string, 0, len(actors))
	for _, a := range actors {
		parts = append(parts, fmt.Sprintf("%s=%d", a, counts[a]))
	}
	return strings.Join(parts, ", ")
}

func loadHarnessReport(path string) (*harness.Report, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	if _, embedded, ok, _ := pdf.ExtractAgent(path); ok && embedded != nil {
		data = embedded
	}
	var report harness.Report
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, false
	}
	if report.Genesis.SessionID == "" || report.Seal.ChainHead == "" {
		return nil, false
	}
	return &report, true
}

func agentVerify(report *harness.Report, path string) harness.Result {
	res := harness.Verify(report)
	if res.Verdict != "VERIFIED" && res.Verdict != "SELF-ATTESTED" {
		return res
	}
	visual, _, ok, err := pdf.ExtractAgent(path)
	if !ok {
		return res
	}
	n := len(report.Entries)
	switch {
	case err != nil:
		res.Verdict, res.Detail = "TAMPERED", err.Error()
	case n == 0 || report.Entries[n-1].Type != "report" || report.Entries[n-1].OutputHash != crypto.HashBytes(visual):
		res.Verdict, res.Detail = "TAMPERED", "the readable pages do not match the signed log"
	}
	return res
}

func verifyHarnessReport(report *harness.Report, path string, jr *verifyDoc) error {
	res := agentVerify(report, path)
	g := report.Genesis

	fmt.Fprintln(out, res.Verdict)
	if res.Verdict == "SELF-ATTESTED" {
		fmt.Fprintf(out, "Chain and signatures valid, but signed with an author-supplied key, not K-Veritas.\n")
	} else if res.Verdict != "VERIFIED" {
		fmt.Fprintf(out, "Reason: %s\n", res.Detail)
		if res.FailAtIndex > 0 {
			fmt.Fprintf(out, "Localized: entry %d (actor %s)\n", res.FailAtIndex, res.FailAtActor)
		}
		return nil
	}

	fmt.Fprintf(out, "Session:     %s\n", g.SessionID)
	fmt.Fprintf(out, "Agent:       %s\n", g.AgentIdentity)
	fmt.Fprintf(out, "Operator:    %s\n", g.OperatorID)
	fmt.Fprintf(out, "Designation: %s (server-signed)\n", g.DesignationHash[:16])
	fmt.Fprintf(out, "Started:     %s\n", g.StartAt)
	fmt.Fprintf(out, "Sealed:      %s\n", report.Seal.SealedAt)
	fmt.Fprintf(out, "Entries:     %d\n", res.EntryCount)
	renderCheckpoint(report.Seal.LedgerCheckpoint, jr)
	renderSignerHistory(&session.SealRecord{SessionID: g.SessionID, DataHash: report.Seal.ChainHead, SignerHistory: report.Seal.SignerHistory}, jr)
	if !verifyOffline && res.Verdict == "VERIFIED" {
		renderWitness(path, jr)
	}
	if ov := harness.Summarize(report.Entries); ov != nil {
		renderAgentOverview(ov)
	}
	fmt.Fprintln(out, "Actor tree:")
	renderActorTree(harness.ActorTree(report.Entries), 1)
	return nil
}

func renderCheckpoint(cp *session.LedgerCheckpoint, jr *verifyDoc) {
	if cp == nil {
		return
	}
	signed := crypto.CheckpointSigned(cp.Seq, cp.EntryHash, cp.At, cp.Signature)
	if signed {
		fmt.Fprintf(out, "Ledger:     checkpoint at entry #%d (%s), signed by K-Veritas\n", cp.Seq, cp.At)
	} else {
		fmt.Fprintf(out, "Ledger:     checkpoint signature INVALID (entry #%d)\n", cp.Seq)
	}
	if jr != nil {
		jr.LedgerCheckpoint = &checkpointDoc{Seq: cp.Seq, At: cp.At, Signed: signed}
	}
}

func renderWitness(path string, jr *verifyDoc) {
	w, err := client.New(verifyServer).VerifySession(path)
	if err != nil {
		fmt.Fprintf(out, "Witness:    server check unavailable (%v)\n", err)
		return
	}
	if jr != nil {
		jr.Witness = w
	}
	switch {
	case !w.Present:
		fmt.Fprintf(out, "Witness:    none (actions were not sent to the server as they happened)\n")
	case w.Witnessed < w.Total:
		fmt.Fprintf(out, "Witness:    only %d of %d actions match what the server received\n", w.Witnessed, w.Total)
	default:
		fmt.Fprintf(out, "Witness:    all %d actions received by the server as they happened", w.Total)
		if w.MaxDelaySec != nil {
			fmt.Fprintf(out, " (max delay %.1fs)", *w.MaxDelaySec)
		}
		fmt.Fprintln(out)
		if w.Late > 0 {
			fmt.Fprintf(out, "            %d arrived more than a minute late\n", w.Late)
		}
	}
}

func renderActorTree(nodes []*harness.ActorNode, depth int) {
	for _, n := range nodes {
		fmt.Fprintf(out, "%s%s (%d)\n", strings.Repeat("  ", depth), n.Name, n.Count)
		if len(n.Actions) > 0 {
			parts := make([]string, 0, len(n.Actions))
			for _, a := range n.Actions {
				parts = append(parts, fmt.Sprintf("%s:%d", a.Label, a.Count))
			}
			fmt.Fprintf(out, "%s%s\n", strings.Repeat("  ", depth+1), strings.Join(parts, "  "))
		}
		renderActorTree(n.Children, depth+1)
	}
}

// The provenance salt never leaves the machine; real paths only when names are disclosed.
func sanitizeForReport(s *session.Session) *session.Session {
	clean := *s
	clean.ProvSalt = ""
	// The session token is a server credential; never publish it.
	clean.Token = ""
	clean.Failed = nil
	if provenance.ParseLevel(s.Disclosure) < provenance.Names {
		clean.SourceHashes = nil
	}
	return &clean
}

func renderProvenance(idx int, p *session.Provenance) {
	fmt.Fprintf(out, "\nRun %d provenance (%s, %d files):\n", idx, p.Disclosure, p.FileCount)
	for _, c := range p.Commits {
		label := c.Event.Kind
		if c.Event.Name != "" {
			label += " " + c.Event.Name
		}
		root := c.Root
		if len(root) > 12 {
			root = root[:12]
		}
		fmt.Fprintf(out, "  [%d] %-16s root %s", c.Index, label, root)
		if len(c.Changed) > 0 {
			fmt.Fprintf(out, "  (%d changed)", len(c.Changed))
		}
		fmt.Fprintln(out)
		for _, ch := range c.Changed {
			fmt.Fprintf(out, "        %-6s %s\n", ch.Op, ch.Path)
		}
	}
	if len(p.Withheld) > 0 {
		fmt.Fprintf(out, "  withheld by .kveritasignore (%d):\n", len(p.Withheld))
		for _, w := range p.Withheld {
			h := w.Hash
			if len(h) > 12 {
				h = h[:12]
			}
			fmt.Fprintf(out, "        %s  %s  %s\n", w.Path, w.SizeBucket, h)
		}
	}
	if p.Truncated {
		fmt.Fprintf(out, "  (provenance truncated at %d snapshots)\n", 512)
	}
}

func renderArtifacts(idx int, arts []session.Artifact) {
	fmt.Fprintf(out, "\nRun %d attested artifacts:\n", idx)
	for _, a := range arts {
		name := a.Name
		if name == "" {
			name = "(private)"
		}
		h := a.Hash
		if len(h) > 16 {
			h = h[:16]
		}
		fmt.Fprintf(out, "  %-8s %-18s %-8s %-6s %s\n", a.Role, name, a.Visibility, a.SizeBucket, h)
	}
}

func renderRunTrace(idx int, command []string, t *session.RunTrace) {
	var reads, writes []session.FileEvent
	for _, f := range t.Files {
		if f.Op == "write" {
			writes = append(writes, f)
		} else {
			reads = append(reads, f)
		}
	}

	fmt.Fprintf(out, "\nRun %d activity: %s\n", idx, strings.Join(command, " "))
	if len(reads) > 0 {
		fmt.Fprintf(out, "  read (%d):\n", len(reads))
		for _, f := range reads {
			fmt.Fprintf(out, "    %s\n", f.Path)
		}
	}
	if len(writes) > 0 {
		fmt.Fprintf(out, "  wrote (%d):\n", len(writes))
		for _, f := range writes {
			h := f.Hash
			if len(h) > 12 {
				h = h[:12]
			}
			fmt.Fprintf(out, "    %s  %s\n", f.Path, h)
		}
	}
	if len(t.Procs) > 0 {
		fmt.Fprintf(out, "  subprocesses (%d):\n", len(t.Procs))
		for _, p := range t.Procs {
			cmd := p.Command
			if cmd == "" {
				cmd = "(unknown)"
			}
			fmt.Fprintf(out, "    [pid %d] %s\n", p.PID, cmd)
		}
	}
	if t.Truncated {
		fmt.Fprintf(out, "  (trace truncated at %d files)\n", 10000)
	}
}

var (
	runFiles    []string
	runNodeRank int
	runSeal     string
)

var cmdRun = &cobra.Command{
	Use:   "run [--files f1,f2] -- <command> [args...]",
	Short: "Run a monitored experiment",
	Long: `Executes <command> as a monitored subprocess. Starts a session in the current
directory if there is none.

Print one line per result, from any language:

  KV val_acc=0.9471 loss=0.21 step=100
  KV phase eval                  (hardware snapshot at the boundary)
  KV claim accuracy=0.9471 phase=eval
  KV seed 42

No KV lines? The first run asks once: declare them, autolog, or no results.
See: kveritas autolog --help

The whole output is hashed into the signed record. Files listed with --files are
hashed before and after the run.

Multi-node: run the same command on every node, for example
  srun kveritas run -- torchrun --nnodes=2 ... train.py
Node 0 records the run; every other node measures itself and hands its record to
node 0 through the session folder, which must be shared (as on most clusters).
The node comes from the launcher or Slurm, or --node-rank.`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		rank := runNodeRank
		if rank < 0 {
			rank = runner.NodeRank(args)
		}
		if rank > 0 {
			return runWorkerNode(args, rank)
		}
		if os.Getenv("KVERITAS_SHELL") != "" {
			return fmt.Errorf("this shell already records every command; type it without kveritas run")
		}
		warnSrunInside(args)
		kvDir, err := session.Find()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[kveritas] No session here; starting one (%s disclosure)\n", initDisclosure)
			if err := cmdInit.RunE(cmdInit, nil); err != nil {
				return err
			}
			if kvDir, err = session.Find(); err != nil {
				return err
			}
		}
		sess, err := session.Load(kvDir)
		if err != nil {
			return err
		}
		if sess.Sealed {
			return fmt.Errorf("session is already sealed; cannot add more runs")
		}
		release, err := anchor.AcquireRun(kvDir)
		if err != nil {
			return err
		}
		defer release()
		if err := recoverInterrupted(kvDir, sess); err != nil {
			return err
		}
		online := sess.ServerURL != "local"
		var c *client.Client
		if online {
			c = client.New(sess.ServerURL)
			if left, _ := anchor.Flush(c, kvDir); left > 0 {
				fmt.Fprintf(os.Stderr, "[kveritas] %d earlier run anchor(s) still queued; retrying in the background\n", left)
			}
			stop := anchor.Background(c, kvDir, 30*time.Second)
			defer stop()
		}

		hints := runFiles
		if len(hints) == 0 {
			for _, arg := range args {
				if isSourceFile(arg) {
					hints = append(hints, arg)
				}
			}
		}

		inv := sess.Invocations
		if err := anchor.BeginRun(kvDir, anchor.Inflight{Invocation: inv, Index: len(sess.Runs), Command: args, StartedAt: time.Now().UTC()}); err != nil {
			return err
		}
		res, err := runner.Run(sess, args, hints, resultsOptions(sess))
		if err != nil {
			anchor.EndRun(kvDir)
			return err
		}
		rec := res.Record
		if rec.ExitCode == 0 && !res.Declared && sess.Results == "" && chooseResults(kvDir, sess) == "autolog" {
			rec.Metrics = append(rec.Metrics, res.Auto...)
		}
		if err := recordInvocation(kvDir, sess, rec, inv, c); err != nil {
			return err
		}
		if rec.ExitCode != 0 {
			fmt.Fprintf(os.Stderr, "[kveritas] Run failed (exit %d). It is not kept in the report, but the server still counts it in the run history.\n", rec.ExitCode)
			return fmt.Errorf("command exited with code %d; only successful runs are recorded", rec.ExitCode)
		}

		fmt.Printf("Run %s recorded (%d metrics, %d claims, %d phases, %d seeds)\n",
			rec.ID, len(rec.Metrics), len(rec.Claims), len(rec.Phases), len(rec.Seeds))
		if runSeal == "" {
			return nil
		}
		release()
		sealOutput = runSeal
		return cmdSeal.RunE(cmdSeal, nil)
	},
}

// srun inside kveritas starts the other nodes without kveritas, so only this node is measured.
func warnSrunInside(args []string) {
	n, _ := strconv.Atoi(os.Getenv("SLURM_JOB_NUM_NODES"))
	if n > 1 && len(args) > 0 && filepath.Base(args[0]) == "srun" {
		fmt.Fprintf(os.Stderr, "[kveritas] Warning: srun is inside kveritas, so only this node is measured. "+
			"Put it outside: srun kveritas run -- %s\n", strings.Join(args[1:], " "))
	}
}

// Only node 0 records; other nodes never touch the run lock or anchors.
func runWorkerNode(args []string, rank int) error {
	kvDir, err := session.Find()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[kveritas] Warning: node %d has no session folder (%v); the run's report will not include this node\n", rank, err)
		kvDir = ""
	} else if sess, lerr := session.Load(kvDir); lerr != nil || sess.Sealed {
		fmt.Fprintf(os.Stderr, "[kveritas] Warning: node %d cannot join a sealed or unreadable session; running unmeasured\n", rank)
		kvDir = ""
	}
	code, err := runner.RunNode(kvDir, args, rank)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("command exited with code %d on node %d", code, rank)
	}
	return nil
}

// Every invocation is anchored, failures included, so the chain has no holes.
func recordInvocation(kvDir string, sess *session.Session, rec *session.RunRecord, inv int, c *client.Client) error {
	if err := anchorInvocation(kvDir, sess, rec, inv); err != nil {
		return err
	}
	if c != nil {
		if left, ferr := anchor.FlushWithin(c, kvDir, 30*time.Second); left > 0 {
			if anchor.Rejected(ferr) {
				fmt.Fprintf(os.Stderr, "[kveritas] Warning: the server rejected this run's anchor: %v\n", ferr)
			} else {
				fmt.Fprintf(os.Stderr, "[kveritas] Server unreachable; run anchor queued and will be retried (the report shows the delay)\n")
			}
		}
	}
	if rec.ExitCode != 0 {
		return nil
	}
	if err := sess.SaveRun(kvDir, rec); err != nil {
		return err
	}
	sess.Runs = append(sess.Runs, rec.ID)
	return sess.Save(kvDir)
}

func anchorInvocation(kvDir string, sess *session.Session, rec *session.RunRecord, inv int) error {
	rec.Branch = sess.Branch
	// Digest the bytes as they read back from disk, so the anchor matches at seal and verify.
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	var stored session.RunRecord
	if err := json.Unmarshal(data, &stored); err != nil {
		return err
	}
	digest, err := runDigest(&stored)
	if err != nil {
		return err
	}
	rec.Invocation = inv
	rec.RunDigest = digest
	prev := sess.ChainHead
	if prev == "" {
		prev = anchor.Genesis(sess.ID)
	}
	chain := anchor.Next(prev, digest)
	if sess.ServerURL != "local" {
		if err := anchor.Enqueue(kvDir, client.NewRunAnchor(sess, rec, chain)); err != nil {
			return err
		}
	}
	sess.Invocations = inv + 1
	sess.ChainHead = chain
	if rec.ExitCode != 0 {
		sess.Failed = append(sess.Failed, session.FailedRun{Invocation: inv, Command: rec.Command, ExitCode: rec.ExitCode, At: rec.EndAt, Branch: sess.Branch})
	}
	if err := sess.Save(kvDir); err != nil {
		return err
	}
	anchor.EndRun(kvDir)
	return nil
}

// A killed run still gets an entry, so its invocation number is never a gap.
func recoverInterrupted(kvDir string, sess *session.Session) error {
	inf, ok := anchor.LoadInflight(kvDir)
	if !ok {
		return nil
	}
	if _, live := anchor.RunLockHolder(kvDir); live {
		return nil
	}
	if sess.Invocations > inf.Invocation {
		anchor.EndRun(kvDir)
		return nil
	}
	for _, a := range anchor.Pending(kvDir) {
		if a.Invocation == inf.Invocation {
			sess.Invocations = inf.Invocation + 1
			sess.ChainHead = a.Chain
			if err := sess.Save(kvDir); err != nil {
				return err
			}
			anchor.EndRun(kvDir)
			return nil
		}
	}
	end := inf.LastSeen
	if end.Before(inf.StartedAt) {
		end = inf.StartedAt
	}
	rec := &session.RunRecord{
		ID:          uuid.New().String()[:8],
		SessionID:   sess.ID,
		Index:       inf.Index,
		Command:     inf.Command,
		StartAt:     inf.StartedAt,
		EndAt:       end,
		DurationSec: end.Sub(inf.StartedAt).Seconds(),
		ExitCode:    -1,
		Modified:    []string{},
		Metrics:     []session.Metric{},
	}
	rec.DurationFmt = session.FormatDuration(rec.DurationSec)
	fmt.Fprintf(os.Stderr, "[kveritas] Run %d (%s) was interrupted before it finished; recorded as interrupted\n",
		inf.Invocation+1, strings.Join(inf.Command, " "))
	return anchorInvocation(kvDir, sess, rec, inf.Invocation)
}

func init() {
	cmdRun.Flags().StringSliceVar(&runFiles, "files", nil, "source files to hash (comma-separated)")
	cmdRun.Flags().IntVar(&runNodeRank, "node-rank", -1, "this machine's node in a multi-node run (default: from the launcher or Slurm)")
	cmdRun.Flags().StringVar(&runSeal, "seal", "", "after the run, sign and write the report (default path report.pdf)")
	cmdRun.Flags().Lookup("seal").NoOptDefVal = "report.pdf"
}

var (
	sealOutput     string
	sealKeyPath    string
	sealJSON       bool
	sealClaimNames []string
)

var cmdSeal = &cobra.Command{
	Use:   "seal",
	Short: "Bundle and cryptographically sign the session; produce a PDF report",
	RunE: func(cmd *cobra.Command, args []string) error {
		kvDir, err := session.Find()
		if err != nil {
			return err
		}
		sess, err := session.Load(kvDir)
		if err != nil {
			return err
		}
		if sess.Sealed {
			return fmt.Errorf("session is already sealed")
		}
		if sess.Type == "harness" {
			return harnessSeal(kvDir, sess)
		}
		if os.Getenv("KVERITAS_SHELL") != "" {
			return fmt.Errorf("exit the shell to seal; it offers to seal when it closes")
		}
		release, err := anchor.AcquireRun(kvDir)
		if err != nil {
			return err
		}
		defer release()
		if err := recoverInterrupted(kvDir, sess); err != nil {
			return err
		}
		if len(sess.Runs) == 0 {
			return fmt.Errorf("no runs recorded; use 'kveritas run' first")
		}
		if sess.ServerURL != "local" && sealKeyPath == "" {
			left, ferr := anchor.FlushWithin(client.New(sess.ServerURL), kvDir, 30*time.Second)
			if left > 0 {
				return fmt.Errorf("%d run anchor(s) have not reached the server yet (%v); reconnect and seal again", left, ferr)
			}
		}

		runs := make([]*session.RunRecord, 0, len(sess.Runs))
		for _, id := range sess.Runs {
			r, err := session.LoadRun(kvDir, id)
			if err != nil {
				return fmt.Errorf("loading run %s: %w", id, err)
			}
			if r.RunDigest != "" {
				if d, derr := runDigest(r); derr != nil || d != r.RunDigest {
					return fmt.Errorf("run %d was modified after it finished: its record no longer matches the digest anchored at run end", len(runs)+1)
				}
			}
			runs = append(runs, r)
		}
		for i, st := range sess.Steps {
			if d, derr := stepDigest(st); derr != nil || d != st.Digest {
				return fmt.Errorf("history step %d (%s) was modified after it was anchored", i+1, st.Kind)
			}
		}

		if len(sess.SourceHashes) > 0 {
			modified, missing, err := bundle.VerifySourceIntegrity(sess.ProjectDir, sess.SourceHashes)
			if err != nil {
				return fmt.Errorf("source integrity check failed: %w", err)
			}
			if len(modified) > 0 {
				fmt.Fprintf(os.Stderr, "[kveritas] SEAL REFUSED: source files modified after experiment runs:\n")
				for _, f := range modified {
					fmt.Fprintf(os.Stderr, "  MODIFIED: %s\n", f)
				}
				fmt.Fprintf(os.Stderr, "[kveritas] Re-run with the current code (kveritas run ...), or restore these files, then seal again.\n")
				return fmt.Errorf("source code was modified after experiments were run; results cannot be trusted")
			}
			if len(missing) > 0 {
				fmt.Fprintf(os.Stderr, "[kveritas] Warning: %d source files removed since runs\n", len(missing))
			}
		}

		var allSamples []session.HardwareSample
		for _, r := range runs {
			allSamples = append(allSamples, r.HardwareSamples...)
		}
		hmcaResult := hmca.Analyze(runs, allSamples)
		fmt.Fprintf(os.Stderr, "[kveritas] HMCA execution coherence: %.2f (%s)\n", hmcaResult.Score, hmcaResult.Verdict)
		for _, f := range hmcaResult.Flags {
			fmt.Fprintf(os.Stderr, "[kveritas] HMCA flag: %s\n", f)
		}

		var bundleHash string
		var combinedBundle []byte
		var checkoutBundleHash string
		var bundleInputs []provenance.BundleInput
		for _, r := range runs {
			if r.ProvBundleHash != "" {
				bundleInputs = append(bundleInputs, provenance.BundleInput{
					Run:  r.Index + 1,
					Path: filepath.Join(kvDir, "bundle-"+r.ID+".zip"),
				})
			}
		}
		if len(bundleInputs) > 0 {
			b, h, err := provenance.MergeBundles(bundleInputs)
			if err != nil {
				return fmt.Errorf("merging checkout bundles: %w", err)
			}
			combinedBundle = b
			checkoutBundleHash = h
		}

		claims, err := sealClaims(sess, runs, sealClaimNames)
		if err != nil {
			return err
		}
		dataHash, canonicalBytes, err := canonicalSessionHash(sess, runs, bundleHash, checkoutBundleHash, &hmcaResult, nil, claims)
		if err != nil {
			return fmt.Errorf("hashing session data: %w", err)
		}

		var seal *session.SealRecord

		if sess.ServerURL == "local" || sealKeyPath != "" {
			seal, err = localSeal(sess, runs, dataHash, sealKeyPath)
		} else {
			seal, err = serverSeal(sess, runs, dataHash)
		}
		if err != nil {
			return err
		}
		if seal.SignerHistory == nil && (sess.ServerURL == "local" || sealKeyPath != "") {
			seal.SignerHistory = localSignerHistory(sess, dataHash)
		}
		seal.SourceBundleHash = bundleHash
		seal.CheckoutBundleHash = checkoutBundleHash
		seal.CanonicalJSON = string(canonicalBytes)

		if sess.ServerURL != "local" {
			c := client.New(sess.ServerURL)
			history, err := c.RunHistory(sess)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[kveritas] Warning: could not retrieve run history: %v\n", err)
			} else {
				seal.RunHistory = history.Runs
				seal.TotalRunCount = history.TotalRuns
				fmt.Fprintf(os.Stderr, "[kveritas] Run history: %d total invocations for this session\n", history.TotalRuns)
				printAnchorSummary(runs, history.Runs)
			}
		}

		outPath := sealOutput
		if outPath == "" {
			outPath = fmt.Sprintf("kveritas-report-%s.pdf", sess.ID[:8])
		}

		if err := pdf.Generate(sanitizeForReport(sess), runs, seal, &hmcaResult, outPath); err != nil {
			return fmt.Errorf("PDF generation: %w", err)
		}

		merged := &provenance.Keystore{SessionID: sess.ID}
		for _, r := range runs {
			if k, err := provenance.LoadKeystore(filepath.Join(kvDir, "keystore-"+r.ID+".json")); err == nil {
				for i := range k.Commits {
					k.Commits[i].Run = r.Index + 1
				}
				merged.Commits = append(merged.Commits, k.Commits...)
			}
		}
		if len(combinedBundle) > 0 {
			if err := os.WriteFile(provBundlePath(outPath), combinedBundle, 0644); err == nil {
				fmt.Fprintf(os.Stderr, "[kveritas] Checkout bundle: %s (%d runs)\n", provBundlePath(outPath), len(bundleInputs))
			}
		}
		if len(merged.Commits) > 0 {
			if err := merged.Save(provKeyPath(outPath)); err == nil {
				fmt.Fprintf(os.Stderr, "[kveritas] Proof keystore: %s (keep local)\n", provKeyPath(outPath))
			}
		}

		if removeErr := os.RemoveAll(kvDir); removeErr != nil {
			fmt.Fprintf(os.Stderr, "[kveritas] Warning: could not remove session directory: %v\n", removeErr)
		} else {
			fmt.Fprintf(os.Stderr, "[kveritas] Session directory cleaned up\n")
		}

		if sealJSON {
			doc := sealDoc{
				Report: outPath, DataHash: seal.DataHash, Runs: len(runs),
				TotalInvocations: seal.TotalRunCount, Coherence: &hmcaResult,
			}
			if len(combinedBundle) > 0 {
				doc.Bundle = provBundlePath(outPath)
			}
			if len(merged.Commits) > 0 {
				doc.Keystore = provKeyPath(outPath)
			}
			return printJSON(doc)
		}

		fmt.Printf("Report sealed: %s\n", outPath)
		fmt.Printf("Data hash:     %s\n", seal.DataHash)
		fmt.Printf("Runs:          %d\n", len(runs))
		fmt.Printf("HMCA coherence: %.2f (%s)\n", hmcaResult.Score, hmcaResult.Verdict)
		if seal.TotalRunCount > 0 {
			fmt.Printf("Total runs:    %d (including failed/discarded)\n", seal.TotalRunCount)
		}
		fmt.Println()

		for i, r := range runs {
			cmd := strings.Join(r.Command, " ")
			fmt.Printf("--- Run %d: %s (%s) ---\n", i+1, cmd, r.DurationFmt)
			if len(r.Metrics) == 0 {
				fmt.Printf("  (no metrics captured)\n")
			} else {
				for _, m := range r.Metrics {
					src := m.Source
					step := ""
					if m.Step != "" {
						step = fmt.Sprintf(" [step=%s]", m.Step)
					}
					fmt.Printf("  %-30s  %.6g  (%s)%s\n", m.Name, m.Value, src, step)
				}
			}
			if len(r.Claims) > 0 {
				fmt.Printf("  Claims:\n")
				for _, c := range r.Claims {
					phase := ""
					if c.Phase != "" {
						phase = fmt.Sprintf(" phase=%s", c.Phase)
					}
					fmt.Printf("    %-30s  %.6g  (line %d%s)\n", c.Metric, c.Value, c.Line, phase)
				}
			}
			if len(r.Seeds) > 0 {
				fmt.Printf("  Seed commitments:\n")
				for _, s := range r.Seeds {
					fmt.Printf("    %s (line %d)\n", s.Source, s.Line)
				}
			}
			reportComputeCert(compute.Analyze(r))
		}
		return nil
	},
}

func printAnchorSummary(runs []*session.RunRecord, history []session.LedgerRunEntry) {
	byInv := map[int]session.LedgerRunEntry{}
	for _, e := range history {
		if e.Invocation != nil {
			byInv[*e.Invocation] = e
		}
	}
	for i, r := range runs {
		if r.RunDigest == "" {
			continue
		}
		e, ok := byInv[r.Invocation]
		if !ok {
			continue
		}
		if d, ok := e.AnchorDelay(); ok {
			fmt.Fprintf(os.Stderr, "[kveritas] Run %d anchored %s\n", i+1, session.DescribeAnchorDelay(d))
		}
	}
}

func reportComputeCert(c session.ComputeCert) {
	if c.Verdict == "" || c.Verdict == "N/A" {
		return
	}
	fmt.Fprintf(out, "  Compute [%s]", c.Verdict)
	if c.FDeclaredFLOPs > 0 {
		fmt.Fprintf(out, " declared=%.2e FLOPs  active=%.0fs  energy=%.0fJ  peakmem=%.0fMB",
			c.FDeclaredFLOPs, c.GPUActiveSec, c.EnergyJoules, c.PeakGPUMemMB)
		if c.ImpliedMFU > 0 {
			fmt.Fprintf(out, "  MFU=%.3f", c.ImpliedMFU)
		}
	}
	fmt.Fprintln(out)
	for _, n := range c.Notes {
		fmt.Fprintf(out, "    ! %s\n", n)
	}
}

func init() {
	cmdSeal.Flags().StringVarP(&sealOutput, "output", "o", "", "output PDF path (default: kveritas-report-<id>.pdf)")
	cmdSeal.Flags().StringVar(&sealKeyPath, "local-key", "", "path to local RSA private key PEM (for offline signing)")
	cmdSeal.Flags().BoolVar(&sealJSON, "json", false, "print the result as JSON")
	cmdSeal.Flags().StringSliceVar(&sealClaimNames, "claim", nil, "name results as claims, taking each one's latest recorded value")
}

// Use the signed analysis: recomputing it would mark old reports tampered when an analyzer improves.
func signedClaims(canonicalJSON string) []session.SealClaim {
	var doc struct {
		Claims []session.SealClaim `json:"seal_claims"`
	}
	if json.Unmarshal([]byte(canonicalJSON), &doc) != nil {
		return nil
	}
	return doc.Claims
}

// Seal claims take the latest featured run's value, never a set-aside or other-branch run.
func sealClaims(sess *session.Session, runs []*session.RunRecord, names []string) ([]session.SealClaim, error) {
	aside := sess.SetAside()
	featured := func(r *session.RunRecord) bool {
		_, set := aside[r.ID]
		return !set && session.RunBranch(r) == sess.CurrentBranch()
	}
	var out []session.SealClaim
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		found := false
		for i := len(runs) - 1; i >= 0 && !found; i-- {
			if !featured(runs[i]) {
				continue
			}
			for j := len(runs[i].Metrics) - 1; j >= 0; j-- {
				if m := runs[i].Metrics[j]; m.Name == name {
					out = append(out, session.SealClaim{Run: i + 1, Metric: name, Value: m.Value, Source: m.Source})
					found = true
					break
				}
			}
		}
		if !found {
			return nil, fmt.Errorf("no run on %s that is not set aside recorded a result named %q", sess.CurrentBranch(), name)
		}
	}
	return out, nil
}

func signedAnalysis(canonicalJSON string) (*session.HMCAResult, []session.ComputeCert, bool) {
	if canonicalJSON == "" {
		return nil, nil, false
	}
	var doc struct {
		HMCA    *session.HMCAResult   `json:"hmca"`
		Compute []session.ComputeCert `json:"compute"`
	}
	if err := json.Unmarshal([]byte(canonicalJSON), &doc); err != nil {
		return nil, nil, false
	}
	return doc.HMCA, doc.Compute, true
}

type runPayload struct {
	ID          string               `json:"id"`
	Index       int                  `json:"index"`
	Command     []string             `json:"command"`
	StartAt     string               `json:"start_at"`
	EndAt       string               `json:"end_at"`
	DurationSec float64              `json:"duration_sec"`
	ExitCode    int                  `json:"exit_code"`
	PreHashes   map[string]string    `json:"pre_hashes"`
	PostHashes  map[string]string    `json:"post_hashes"`
	Modified    []string             `json:"modified_files"`
	StdoutHash  string               `json:"stdout_hash"`
	StderrHash  string               `json:"stderr_hash"`
	StdoutLines int                  `json:"stdout_lines"`
	Metrics     []session.Metric     `json:"metrics"`
	Hardware    session.HardwareInfo `json:"hardware"`
	EnvDigest   string               `json:"env_digest"`
	// Below: omitempty for backward compat with old verifiers.
	Phases          []session.PhaseEvent     `json:"phases,omitempty"`
	Claims          []session.InlineClaim    `json:"claims,omitempty"`
	Seeds           []session.SeedCommitment `json:"seeds,omitempty"`
	MetricHash      string                   `json:"metric_hash,omitempty"`
	DurationFmt     string                   `json:"duration_fmt,omitempty"`
	SourceCodeHash  string                   `json:"source_code_hash,omitempty"`
	Declared        *session.DeclaredModel   `json:"declared,omitempty"`
	Trace           *session.RunTrace        `json:"trace,omitempty"`
	Provenance      *session.Provenance      `json:"provenance,omitempty"`
	ProvBundleHash  string                   `json:"prov_bundle_hash,omitempty"`
	Artifacts       []session.Artifact       `json:"artifacts,omitempty"`
	HardwareSamples []session.HardwareSample `json:"hardware_samples,omitempty"`
	Launch          string                   `json:"launch,omitempty"`
	OutputCaptured  bool                     `json:"output_captured,omitempty"`
	ChannelHash     string                   `json:"channel_hash,omitempty"`
	ChannelMessages int                      `json:"channel_messages,omitempty"`
	ChannelGaps     int                      `json:"channel_gaps,omitempty"`
	Distributed     *session.Distributed     `json:"distributed,omitempty"`
	Cells           []session.NotebookCell   `json:"cells,omitempty"`
	Nodes           []session.NodeRecord     `json:"nodes,omitempty"`
	NodesExpected   int                      `json:"nodes_expected,omitempty"`
	Branch          string                   `json:"branch,omitempty"`
}

func runPayloadOf(r *session.RunRecord) runPayload {
	return runPayload{
		ID:              r.ID,
		Index:           r.Index,
		Command:         r.Command,
		StartAt:         r.StartAt.UTC().Format(time.RFC3339Nano),
		EndAt:           r.EndAt.UTC().Format(time.RFC3339Nano),
		DurationSec:     r.DurationSec,
		ExitCode:        r.ExitCode,
		PreHashes:       r.PreHashes,
		PostHashes:      r.PostHashes,
		Modified:        r.Modified,
		StdoutHash:      r.StdoutHash,
		StderrHash:      r.StderrHash,
		StdoutLines:     r.StdoutLines,
		Metrics:         r.Metrics,
		Hardware:        r.Hardware,
		EnvDigest:       r.EnvDigest,
		Phases:          r.Phases,
		Claims:          r.Claims,
		Seeds:           r.Seeds,
		MetricHash:      r.MetricHash,
		DurationFmt:     r.DurationFmt,
		SourceCodeHash:  r.SourceCodeHash,
		Declared:        r.Declared,
		Trace:           r.Trace,
		Provenance:      r.Provenance,
		ProvBundleHash:  r.ProvBundleHash,
		Artifacts:       r.Artifacts,
		HardwareSamples: r.HardwareSamples,
		Launch:          r.Launch,
		OutputCaptured:  r.OutputCaptured,
		ChannelHash:     r.ChannelHash,
		ChannelMessages: r.ChannelMessages,
		ChannelGaps:     r.ChannelGaps,
		Distributed:     r.Distributed,
		Cells:           r.Cells,
		Nodes:           r.Nodes,
		NodesExpected:   r.NodesExpected,
		Branch:          r.Branch,
	}
}

// The run's exact bytes in the signed canonical JSON, so anchors check without re-encoding.
func runDigest(r *session.RunRecord) (string, error) {
	return crypto.CanonicalHash(runPayloadOf(r))
}

func canonicalSessionHash(sess *session.Session, runs []*session.RunRecord, bundleHash, checkoutBundleHash string, hmcaResult *session.HMCAResult, certsOverride []session.ComputeCert, claims []session.SealClaim) (string, []byte, error) {
	runPayloads := make([]runPayload, 0, len(runs))
	for _, r := range runs {
		runPayloads = append(runPayloads, runPayloadOf(r))
	}

	// Bound only when a run declares a card, so older reports hash as before.
	certs := certsOverride
	anyDeclared := false
	for _, r := range runs {
		if certsOverride == nil {
			certs = append(certs, compute.Analyze(r))
		}
		if r.Declared != nil {
			anyDeclared = true
		}
	}

	signingData := map[string]interface{}{
		"session_id": sess.ID,
		"init_at":    sess.InitAt.UTC().Format(time.RFC3339Nano),
		"machine_id": sess.MachineID,
		"server_url": sess.ServerURL,
		"runs":       runPayloads,
	}
	if bundleHash != "" {
		signingData["source_bundle_hash"] = bundleHash
	}
	if checkoutBundleHash != "" {
		signingData["checkout_bundle_hash"] = checkoutBundleHash
	}
	if hmcaResult != nil {
		signingData["hmca"] = hmcaResult
	}
	if anyDeclared {
		signingData["compute"] = certs
	}
	if anchors := sealAnchors(runs); len(anchors) > 0 {
		signingData["run_anchors"] = anchors
	}
	if len(claims) > 0 {
		signingData["seal_claims"] = claims
	}
	if len(sess.Steps) > 0 {
		signingData["steps"] = sess.Steps
		signingData["branch"] = sess.CurrentBranch()
	}

	return crypto.CanonicalHashWithBytes(signingData)
}

func sealAnchors(runs []*session.RunRecord) []client.SealAnchor {
	var out []client.SealAnchor
	for i, r := range runs {
		if r.RunDigest != "" {
			out = append(out, client.SealAnchor{Run: i, Invocation: r.Invocation, RunDigest: r.RunDigest})
		}
	}
	return out
}

func serverSeal(sess *session.Session, runs []*session.RunRecord, dataHash string) (*session.SealRecord, error) {
	c := client.New(sess.ServerURL)
	anchors := sealAnchors(runs)
	for _, st := range sess.Steps {
		anchors = append(anchors, client.SealAnchor{Run: -1, Invocation: st.Invocation, RunDigest: st.Digest})
	}
	proof, err := sealProof(sess, dataHash)
	if err != nil {
		return nil, err
	}
	resp, err := c.Seal(sess, dataHash, len(runs), anchors, proof)
	if err != nil {
		var se *client.ServerError
		if errors.As(err, &se) {
			return nil, fmt.Errorf("server refused to seal: %s", se.Body)
		}
		return nil, fmt.Errorf("server attestation failed: %w\n\nEnsure the server is running: kveritas-server", err)
	}

	return &session.SealRecord{
		SessionID:         sess.ID,
		SealedAt:          time.Now().UTC(),
		DataHash:          dataHash,
		Nonce:             resp.Nonce,
		SignedAt:          resp.SignedAt,
		Signature:         resp.Signature,
		SignedMessageHash: resp.SignedMessageHash,
		PublicKeyPEM:      resp.PublicKeyPEM,
		ServerURL:         sess.ServerURL,
		LedgerCheckpoint:  resp.Checkpoint,
		SignerHistory:     resp.SignerHistory,
	}, nil
}

func localSeal(sess *session.Session, _ []*session.RunRecord, dataHash, keyPath string) (*session.SealRecord, error) {
	if keyPath == "" {
		keyPath = "keys/private.pem"
	}
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("reading private key %s: %w\n\nGenerate a key with: kveritas-server --keys keys", keyPath, err)
	}
	privKey, err := crypto.LoadPrivateKey(keyData)
	if err != nil {
		return nil, fmt.Errorf("parsing private key: %w", err)
	}

	nonce, err := crypto.RandomNonce()
	if err != nil {
		return nil, err
	}
	signedAt := time.Now().UTC().Format(time.RFC3339Nano)
	payload := crypto.Payload(dataHash, nonce, signedAt)

	sig, err := crypto.SignPSS(privKey, payload)
	if err != nil {
		return nil, err
	}

	pubPEM, err := crypto.MarshalPublicKey(&privKey.PublicKey)
	if err != nil {
		return nil, err
	}

	return &session.SealRecord{
		SessionID:         sess.ID,
		SealedAt:          time.Now().UTC(),
		DataHash:          dataHash,
		Nonce:             nonce,
		SignedAt:          signedAt,
		Signature:         sig,
		SignedMessageHash: crypto.HashBytes([]byte(payload)),
		PublicKeyPEM:      string(pubPEM),
		ServerURL:         "local",
	}, nil
}

var verifyKeyPath string
var verifyOffline bool
var verifyServer string
var verifyBundle string
var verifyManuscript string
var verifyJSON bool

var cmdVerify = &cobra.Command{
	Use:   "verify <report.pdf>",
	Short: "Verify a signed K-Veritas report (offline checks plus the full server audit)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) (err error) {
		reportPath := args[0]

		var jr *verifyDoc
		if verifyJSON {
			out = io.Discard
			jr = &verifyDoc{Kind: "report"}
			defer func() {
				if err != nil && jr.Status == "" {
					jr.set("ERROR", err.Error())
				}
				if perr := printJSON(jr); perr != nil && err == nil {
					err = perr
				}
			}()
		}

		if report, ok := loadHarnessReport(reportPath); ok {
			if jr != nil {
				res := agentVerify(report, reportPath)
				jr.Kind, jr.SessionID = "session", report.Genesis.SessionID
				jr.set(res.Verdict, res.Detail)
			}
			return verifyHarnessReport(report, reportPath, jr)
		}

		if proof, ok := loadProofFile(reportPath); ok {
			if proof.Seal == nil {
				return fmt.Errorf("proof has no embedded seal; use: kveritas verify-proof <report.pdf> <proof.json>")
			}
			perr := verifyProofAgainstSeal(proof, proof.Seal)
			if jr != nil {
				jr.Kind = "proof"
				if perr != nil {
					jr.set("REJECTED", perr.Error())
				} else if trusted, err := crypto.OriginConfirmed(proof.Seal.PublicKeyPEM, nil, proof.Seal.SignedAt); err != nil || !trusted {
					jr.set("SELF-ATTESTED", "report not signed by K-Veritas")
				} else {
					jr.set("VERIFIED", "")
				}
			}
			return perr
		}

		meta, err := pdf.ExtractMetadata(reportPath)
		if err != nil {
			return err
		}

		seal := meta.Seal
		sess := meta.Session
		runs := meta.Runs

		var verifySamples []session.HardwareSample
		for _, r := range runs {
			verifySamples = append(verifySamples, r.HardwareSamples...)
		}
		verifyHMCA := hmca.Analyze(runs, verifySamples)

		signedHMCA, signedCerts, haveSigned := signedAnalysis(seal.CanonicalJSON)
		hashHMCA, hashCerts := &verifyHMCA, []session.ComputeCert(nil)
		if haveSigned {
			hashHMCA, hashCerts = signedHMCA, signedCerts
		}
		computedHash, _, err := canonicalSessionHash(sess, runs, seal.SourceBundleHash, seal.CheckoutBundleHash, hashHMCA, hashCerts, signedClaims(seal.CanonicalJSON))
		if err != nil {
			return fmt.Errorf("hashing session data: %w", err)
		}
		if computedHash != seal.DataHash {
			fmt.Fprintf(out, "TAMPERED\nData hash mismatch.\n  Stored:   %s\n  Computed: %s\n",
				seal.DataHash, computedHash)
			jr.set("TAMPERED", "data hash mismatch")
			return nil
		}

		// The stored canonical JSON must hash to the data hash, or the embedded copy was edited.
		if seal.CanonicalJSON != "" && crypto.HashBytes([]byte(seal.CanonicalJSON)) != seal.DataHash {
			fmt.Fprintf(out, "TAMPERED\nStored canonical JSON does not match the signed data hash.\n")
			jr.set("TAMPERED", "stored canonical JSON does not match the signed data hash")
			return nil
		}

		for i, r := range runs {
			if r.RunDigest == "" {
				continue
			}
			if d, derr := runDigest(r); derr != nil || d != r.RunDigest {
				fmt.Fprintf(out, "TAMPERED\nRun %d does not match the digest anchored when it finished.\n", i+1)
				jr.set("TAMPERED", fmt.Sprintf("run %d does not match its run anchor", i+1))
				return nil
			}
		}
		for i, st := range sess.Steps {
			if d, derr := stepDigest(st); derr != nil || d != st.Digest {
				fmt.Fprintf(out, "TAMPERED\nHistory step %d (%s) does not match its anchor.\n", i+1, st.Kind)
				jr.set("TAMPERED", fmt.Sprintf("history step %d does not match its anchor", i+1))
				return nil
			}
		}

		if final, ferr := pdf.SealIsFinal(reportPath); ferr == nil && !final {
			fmt.Fprintf(out, "TAMPERED\nContent was appended after the seal; a PDF reader may render it in place of the signed pages.\n")
			jr.set("TAMPERED", "content appended after the seal")
			return nil
		}

		// The seal block covers what the signature does not (run history, counts).
		if seal.SealBlockHash != "" {
			if sh, serr := pdf.SealBlockHash(reportPath); serr == nil && sh != seal.SealBlockHash {
				fmt.Fprintf(out, "TAMPERED\nThe seal block was modified after signing.\n")
				jr.set("TAMPERED", "seal block modified")
				return nil
			}
		}

		if seal.VisualPDFHash != "" {
			if vh, verr := pdf.VisualPDFHash(reportPath); verr == nil && vh != seal.VisualPDFHash {
				fmt.Fprintf(out, "TAMPERED\nThe visual PDF pages were modified after signing.\n")
				jr.set("TAMPERED", "pages modified")
				return nil
			}
		}

		payload := crypto.Payload(seal.DataHash, seal.Nonce, seal.SignedAt)
		expectedMsgHash := crypto.HashBytes([]byte(payload))
		if expectedMsgHash != seal.SignedMessageHash {
			fmt.Fprintf(out, "TAMPERED\nSigned message hash mismatch.\n  Stored:   %s\n  Expected: %s\n",
				seal.SignedMessageHash, expectedMsgHash)
			jr.set("TAMPERED", "signed message hash mismatch")
			return nil
		}

		embeddedKey, err := crypto.LoadPublicKey([]byte(seal.PublicKeyPEM))
		if err != nil {
			return fmt.Errorf("parsing embedded public key: %w", err)
		}
		if err := crypto.VerifyPSS(embeddedKey, payload, seal.Signature); err != nil {
			fmt.Fprintf(out, "INVALID\nSignature verification failed: %v\n", err)
			jr.set("INVALID", err.Error())
			return nil
		}

		// Any key outside the trusted list (or --key) means SELF-ATTESTED.
		var anchorPEM []byte
		if verifyKeyPath != "" {
			anchorPEM, err = os.ReadFile(verifyKeyPath)
			if err != nil {
				return fmt.Errorf("reading public key: %w", err)
			}
		}
		serverSigned, err := crypto.OriginConfirmed(seal.PublicKeyPEM, anchorPEM, seal.SignedAt)
		if err != nil {
			return fmt.Errorf("checking report origin: %w", err)
		}

		if jr != nil {
			if serverSigned {
				jr.set("VERIFIED", "")
			} else {
				jr.set("SELF_ATTESTED", "signed with a key other than the K-Veritas server key")
			}
			jr.SessionID = sess.ID
			jr.SealedAt = seal.SealedAt.UTC().Format(time.RFC3339)
			jr.SignedAt = seal.SignedAt
			jr.DataHash = seal.DataHash
			jr.TotalInvocations = seal.TotalRunCount
			jr.Coherence = signedHMCA
			for i, r := range runs {
				rd := runDoc{
					Index: i + 1, Command: r.Command, StartAt: r.StartAt.UTC().Format(time.RFC3339Nano),
					DurationSec: r.DurationSec, ExitCode: r.ExitCode, Launch: launchOf(r),
					Distributed: r.Distributed, ChannelMessages: r.ChannelMessages, ChannelGaps: r.ChannelGaps,
					NotebookCells: len(r.Cells),
					Metrics:       r.Metrics, Claims: r.Claims, Seeds: r.Seeds,
					Nodes: nodeDocs(i+1, r, signedHMCA),
				}
				if rd.Nodes != nil {
					rd.NodesExpected = nodesExpected(r)
				}
				if r.Declared != nil {
					c := compute.Analyze(r)
					rd.Compute = &c
				}
				jr.Runs = append(jr.Runs, rd)
			}
		}

		if serverSigned {
			fmt.Fprintf(out, "VERIFIED\n")
		} else {
			fmt.Fprintf(out, "SELF-ATTESTED\n")
			fmt.Fprintf(out, "Signature valid, but signed with an author-supplied key, not K-Veritas.\n")
			fmt.Fprintf(out, "The report's origin cannot be confirmed; treat the results as unverified.\n")
		}
		fmt.Fprintf(out, "Session:    %s\n", sess.ID)
		fmt.Fprintf(out, "Sealed at:  %s\n", seal.SealedAt.UTC().Format(time.RFC3339))
		fmt.Fprintf(out, "Signed at:  %s\n", seal.SignedAt)
		fmt.Fprintf(out, "Machine:    %s\n", sess.MachineID)
		fmt.Fprintf(out, "Runs:       %d\n", len(runs))
		fmt.Fprintf(out, "Data hash:  %s\n", seal.DataHash)
		renderCheckpoint(seal.LedgerCheckpoint, jr)
		renderSignerHistory(seal, jr)

		// Re-analysis is shown when it disagrees: the detector improves, sealed reports do not.
		if signedHMCA != nil && signedHMCA.Verdict != "" {
			fmt.Fprintf(out, "Coherence:  %s (%.2f)\n", signedHMCA.Verdict, signedHMCA.Score)
			for _, f := range signedHMCA.Flags {
				fmt.Fprintf(out, "  %s\n", f)
			}
		}
		if verifyHMCA.Verdict == "FAIL" && (signedHMCA == nil || signedHMCA.Verdict != "FAIL") {
			fmt.Fprintf(out, "\nRe-analysis returns FAIL (sealed as %s):\n", signedHMCA.Verdict)
			for _, f := range verifyHMCA.Flags {
				fmt.Fprintf(out, "  %s\n", f)
			}
			fmt.Fprintf(out, "The signature is valid; the telemetry it commits to does not support this run.\n")
		}

		if seal.TotalRunCount > 0 {
			fmt.Fprintf(out, "Total invocations: %d (including failed/discarded)\n", seal.TotalRunCount)
		}

		explicitCount, autoCount, measuredCount := 0, 0, 0
		claimCount := 0
		phaseCount := 0
		seedCount := 0
		for _, r := range runs {
			for _, m := range r.Metrics {
				switch {
				case m.Source == "measured":
					measuredCount++
				case strings.HasPrefix(m.Source, "auto:") || m.Source == "heuristic":
					autoCount++
				default:
					explicitCount++
				}
			}
			claimCount += len(r.Claims)
			phaseCount += len(r.Phases)
			seedCount += len(r.Seeds)
		}
		fmt.Fprintf(out, "Results:    %d declared, %d automatic, %d measured\n", explicitCount, autoCount, measuredCount)
		if claimCount > 0 {
			fmt.Fprintf(out, "Claims:     %d inline\n", claimCount)
		}
		for _, c := range signedClaims(seal.CanonicalJSON) {
			fmt.Fprintf(out, "Claim:      %s = %.6g (run %d, claimed at seal, %s)\n", c.Metric, c.Value, c.Run, c.Source)
		}
		if len(sess.Steps) > 0 {
			fmt.Fprintf(out, "Branch:     %s (leads the report)\n", sess.CurrentBranch())
			fmt.Fprintf(out, "History:    %s, each anchored\n", historyCounts(sess.Steps))
			aside := sess.SetAside()
			for i, r := range runs {
				if why, ok := aside[r.ID]; ok {
					fmt.Fprintf(out, "Run %d:      set aside (%s), still signed and counted\n", i+1, orDash(why))
				} else if b := session.RunBranch(r); b != sess.CurrentBranch() {
					fmt.Fprintf(out, "Run %d:      on branch %s\n", i+1, b)
				}
			}
		}
		if phaseCount > 0 {
			fmt.Fprintf(out, "Phases:     %d boundaries\n", phaseCount)
		}
		if seedCount > 0 {
			fmt.Fprintf(out, "Seeds:      %d commitments\n", seedCount)
		}
		for i, r := range runs {
			if r.Launch == "shell" {
				fmt.Fprintf(out, "Run %d:      typed in a kveritas shell (measured from the shell, terminal output captured)\n", i+1)
			}
			if r.Launch == "attached" && r.OutputCaptured {
				fmt.Fprintf(out, "Run %d:      attached (observed from inside the process; output captured)\n", i+1)
			} else if r.Launch == "attached" {
				fmt.Fprintf(out, "Run %d:      attached (observed from inside the process, not from process start; stdout not captured)\n", i+1)
			}
			if d := r.Distributed; d != nil {
				fmt.Fprintf(out, "Run %d:      distributed, world size %d, %d node(s) (%s)\n", i+1, d.WorldSize, d.Nodes, d.Launcher)
			}
			if len(r.Cells) > 0 {
				fmt.Fprintf(out, "Run %d:      notebook, %d cells recorded in execution order\n", i+1, len(r.Cells))
			}
			if nodes := nodeDocs(i+1, r, signedHMCA); nodes != nil {
				fmt.Fprintf(out, "Run %d:      %d of %d nodes measured\n", i+1, len(nodes), nodesExpected(r))
				for _, n := range nodes {
					gpus := "no GPU"
					if len(n.GPUNames) > 0 {
						gpus = fmt.Sprintf("%dx %s", len(n.GPUNames), n.GPUNames[0])
					}
					coh := ""
					if n.Coherence != "" {
						coh = fmt.Sprintf(", coherence %s (%.2f)", n.Coherence, n.Score)
					}
					fmt.Fprintf(out, "  node %d: %s, %d cores, %.0f GB, %d samples, %s, exit %d%s\n",
						n.Node, gpus, n.CPUCores, n.MemGB, n.Samples, session.FormatDuration(n.DurationSec), n.ExitCode, coh)
				}
			}
			if r.ChannelGaps > 0 {
				fmt.Fprintf(out, "Run %d:      %d gap(s) in the result channel\n", i+1, r.ChannelGaps)
			}
		}

		for i, r := range runs {
			if r.Provenance != nil {
				renderProvenance(i+1, r.Provenance)
			}
			if len(r.Artifacts) > 0 {
				renderArtifacts(i+1, r.Artifacts)
			}
			if r.Trace != nil {
				renderRunTrace(i+1, r.Command, r.Trace)
			}
		}

		for i, r := range runs {
			if r.Declared == nil {
				continue
			}
			cert := compute.Analyze(r)
			fmt.Fprintf(out, "Run %d compute:\n", i+1)
			reportComputeCert(cert)
		}

		if verifyOffline {
			if verifyBundle != "" {
				bundleData, err := os.ReadFile(verifyBundle)
				if err != nil {
					return fmt.Errorf("reading bundle: %w", err)
				}
				got := crypto.HashBytes(bundleData)
				switch {
				case seal.CheckoutBundleHash == "" && seal.SourceBundleHash == "":
					fmt.Fprintf(out, "Source bundle: report has no bundle hash to match\n")
				case got == seal.CheckoutBundleHash || got == seal.SourceBundleHash:
					fmt.Fprintf(out, "Source bundle: MATCH (this code is bound to the report)\n")
					if jr != nil {
						m := true
						jr.BundleMatch = &m
					}
				default:
					if jr != nil {
						m := false
						jr.BundleMatch = &m
					}
					fmt.Fprintf(out, "Source bundle: MISMATCH (this zip is not the sealed bundle)\n")
					return fmt.Errorf("bundle does not match the signed report")
				}
			}
			return nil
		}

		fmt.Fprintln(out)
		c := client.New(verifyServer)
		c.HTTPClient.Timeout = 180 * time.Second
		res, err := c.AuditReport(reportPath, verifyBundle, verifyManuscript)
		if err != nil {
			fmt.Fprintf(out, "Server audit: skipped (%v)\n", err)
			if jr != nil {
				jr.AuditError = err.Error()
			}
			return nil
		}
		if jr != nil {
			jr.Audit = res
			jr.BundleMatch = res.BundleVerification.Match
		}
		renderServerAudit(res)
		if res.BundleVerification.Match != nil && !*res.BundleVerification.Match {
			return fmt.Errorf("bundle does not match the signed report")
		}
		return nil
	},
}

func renderServerAudit(r *client.ServerAuditResult) {
	fmt.Fprintln(out, "Server audit (same checks as the web verifier):")

	cs := r.CryptoStatus
	authentic := cs.Authentic == nil && cs.Valid || (cs.Authentic != nil && *cs.Authentic)
	switch {
	case !cs.Valid:
		fmt.Fprintf(out, "  Cryptographic status: NOT AUTHENTIC (%s)\n", cs.Reason)
	case authentic:
		fmt.Fprintf(out, "  Cryptographic status: AUTHENTIC\n")
	default:
		fmt.Fprintf(out, "  Cryptographic status: SELF-ATTESTED (valid signature, origin not confirmed)\n")
	}
	if cs.Ledger != nil && cs.Ledger.SignedAt != "" {
		fmt.Fprintf(out, "  Ledger:               server signed this hash on %s\n", cs.Ledger.SignedAt)
	}
	for _, c := range []struct {
		label string
		check *client.CheckpointCheck
	}{{"this report's", cs.LedgerCheckpoint.Report}, {"the published", cs.LedgerCheckpoint.Published}} {
		switch cp := c.check; {
		case cp == nil:
		case !cp.Signed:
			fmt.Fprintf(out, "  Ledger checkpoint:    %s checkpoint is not signed by K-Veritas\n", c.label)
		case cp.Consistent:
			fmt.Fprintf(out, "  Ledger checkpoint:    still holds entry #%d from %s checkpoint (now %d entries)\n", cp.Seq, c.label, cp.HeadSeq)
		default:
			fmt.Fprintf(out, "  Ledger checkpoint:    TRUNCATED, %s\n", cp.Reason)
		}
	}
	if sc := cs.Signer; sc != nil && sc.Statement != nil && sc.Current != nil {
		more, unsealed := sc.Current.Started-sc.Statement.Started, sc.Current.Open-sc.Statement.Open
		fmt.Fprintf(out, "  Signer sessions:      %d started since the seal, %d more not sealed (now %d started, %d sealed)\n",
			max(more, 0), max(unsealed, 0), sc.Current.Started, sc.Current.Sealed)
	}
	if len(cs.RunAnchors) > 0 {
		fmt.Fprintf(out, "  Run anchors:          %s\n", cs.RunAnchorSummary)
		for _, a := range cs.RunAnchors {
			switch a.Status {
			case "anchored":
				if a.DelaySec != nil && *a.DelaySec >= 60 {
					fmt.Fprintf(out, "    run %d: anchored %s after run end (unwitnessed gap)\n", a.Run+1, session.FormatDuration(*a.DelaySec))
				}
			default:
				fmt.Fprintf(out, "    run %d: %s\n", a.Run+1, a.Detail)
			}
		}
	}
	if cs.HMCAVerdict != nil {
		coh := ""
		if cs.HMCAScore != nil {
			coh = fmt.Sprintf(" (coherence %.2f)", *cs.HMCAScore)
		}
		fmt.Fprintf(out, "  Execution coherence:  %s%s\n", *cs.HMCAVerdict, coh)
	}
	for _, f := range cs.HMCAFlags {
		fmt.Fprintf(out, "    flag: %s\n", f)
	}

	if r.BundleVerification.Match != nil {
		if *r.BundleVerification.Match {
			fmt.Fprintf(out, "  Source bundle:        MATCH\n")
		} else {
			fmt.Fprintf(out, "  Source bundle:        MISMATCH\n")
		}
	}

	ca := r.CodeAudit
	switch ca.Status {
	case "", "skipped":
	case "mismatch":
		fmt.Fprintf(out, "  Code audit:           wrong bundle -- %s\n", ca.Reason)
	case "error":
		fmt.Fprintf(out, "  Code audit:           not completed (%s)\n", ca.Reason)
	default:
		if len(ca.Anomalies) == 0 {
			fmt.Fprintf(out, "  Code audit:           no issues found\n")
		} else {
			fmt.Fprintf(out, "  Code audit:           %d issue(s) found\n", len(ca.Anomalies))
		}
		summary := ca.Summary
		if summary == "" {
			summary = ca.Reason
		}
		if summary != "" {
			fmt.Fprintf(out, "      %s\n", summary)
		}
		for _, a := range ca.Anomalies {
			fmt.Fprintf(out, "      [%s] %s:%d %s\n", a.Severity, a.File, a.Line, a.Description)
		}
		if len(ca.Reviewed) > 0 {
			fmt.Fprintf(out, "      reviewed %d file(s): %s\n", len(ca.Reviewed), strings.Join(ca.Reviewed, ", "))
		}
		if len(ca.Skipped) > 0 {
			fmt.Fprintf(out, "      not reviewed (size limit): %d file(s)\n", len(ca.Skipped))
		}
	}

	pc := r.PaperCrosscheck
	switch pc.Status {
	case "", "skipped":
	case "error":
		fmt.Fprintf(out, "  Paper crosscheck:     not completed (%s)\n", pc.Reason)
	default:
		if len(pc.Claims) > 0 {
			cov, con := "n/a", "n/a"
			if pc.Coverage != nil {
				cov = fmt.Sprintf("%.0f%%", *pc.Coverage*100)
			}
			if pc.Consistency != nil {
				con = fmt.Sprintf("%.0f%%", *pc.Consistency*100)
			}
			fmt.Fprintf(out, "  Paper crosscheck:     coverage %s, consistency %s\n", cov, con)
			for _, c := range pc.Claims {
				if c.Status == "consistent" {
					continue
				}
				label := c.Label
				if label == "" {
					label = c.Category
				}
				if c.Status == "unsupported" {
					fmt.Fprintf(out, "      [unsupported] %s: paper says %s, no matching signed value\n", label, c.PaperValue)
				} else {
					fmt.Fprintf(out, "      [disagrees] %s: paper %s vs report %s\n", label, c.PaperValue, c.ReportValue)
				}
			}
		} else if len(pc.Mismatches) == 0 {
			fmt.Fprintf(out, "  Paper crosscheck:     no mismatches with the report\n")
		} else {
			fmt.Fprintf(out, "  Paper crosscheck:     %d mismatch(es)\n", len(pc.Mismatches))
			for _, m := range pc.Mismatches {
				fmt.Fprintf(out, "      [%s] %s: %s\n", m.Severity, m.Category, m.Description)
			}
		}
	}
}

func init() {
	cmdVerify.Flags().StringVar(&verifyKeyPath, "public-key", "", "trust anchor PEM the report's key must match (default: the pinned K-Veritas key)")
	cmdVerify.Flags().BoolVar(&verifyOffline, "offline", false, "verify locally only, skip the server ledger check")
	cmdVerify.Flags().StringVar(&verifyServer, "server", publicVerifyServer, "attestation server for the ledger check")
	cmdVerify.Flags().StringVar(&verifyBundle, "bundle", "", "source bundle (.kvbundle.zip): checks the code matches and runs the AI code audit")
	cmdVerify.Flags().StringVar(&verifyManuscript, "paper", "", "manuscript PDF: crosschecks the paper's claims against the sealed telemetry")
	cmdVerify.Flags().BoolVar(&verifyJSON, "json", false, "print the result as JSON")
}

type claimsFile struct {
	Claims []claim `json:"claims"`
}

type claim struct {
	Metric    string  `json:"metric"`
	Value     float64 `json:"value"`
	Tolerance float64 `json:"tolerance"`
	Run       int     `json:"run,omitempty"`
}

var (
	checkClaimsPath string
	checkReportPath string
)

var cmdCheck = &cobra.Command{
	Use:   "check --claims <claims.json> --report <report.pdf>",
	Short: "Check paper claims against a signed report",
	RunE: func(cmd *cobra.Command, args []string) error {
		if checkClaimsPath == "" || checkReportPath == "" {
			return fmt.Errorf("--claims and --report are both required")
		}

		meta, err := pdf.ExtractMetadata(checkReportPath)
		if err != nil {
			return err
		}

		seal := meta.Seal
		sess := meta.Session
		runs := meta.Runs

		var checkSamples []session.HardwareSample
		for _, r := range runs {
			checkSamples = append(checkSamples, r.HardwareSamples...)
		}
		checkHMCA := hmca.Analyze(runs, checkSamples)
		checkHashHMCA, checkCerts := &checkHMCA, []session.ComputeCert(nil)
		if sh, sc, ok := signedAnalysis(seal.CanonicalJSON); ok {
			checkHashHMCA, checkCerts = sh, sc
		}
		computedHash, _, err := canonicalSessionHash(sess, runs, seal.SourceBundleHash, seal.CheckoutBundleHash, checkHashHMCA, checkCerts, signedClaims(seal.CanonicalJSON))
		if err != nil {
			return err
		}
		if computedHash != seal.DataHash {
			fmt.Println("TAMPERED: report data has been modified; claims check aborted")
			return nil
		}
		payload := crypto.Payload(seal.DataHash, seal.Nonce, seal.SignedAt)
		if crypto.HashBytes([]byte(payload)) != seal.SignedMessageHash {
			fmt.Println("TAMPERED: signature metadata has been modified; claims check aborted")
			return nil
		}
		pubKey, err := crypto.LoadPublicKey([]byte(seal.PublicKeyPEM))
		if err != nil {
			return err
		}
		if err := crypto.VerifyPSS(pubKey, payload, seal.Signature); err != nil {
			fmt.Printf("INVALID: signature verification failed: %v\n", err)
			return nil
		}
		if seal.CanonicalJSON != "" && crypto.HashBytes([]byte(seal.CanonicalJSON)) != seal.DataHash {
			fmt.Println("TAMPERED: stored canonical JSON does not match the signed data hash; claims check aborted")
			return nil
		}
		// Without the origin check a self-signed forgery would pass.
		serverSigned, err := crypto.OriginConfirmed(seal.PublicKeyPEM, nil, seal.SignedAt)
		if err != nil {
			return fmt.Errorf("checking report origin: %w", err)
		}
		if !serverSigned {
			fmt.Println("SELF-ATTESTED: signed with an author-supplied key, not K-Veritas.")
			fmt.Println("The claims below are checked against an unverified report.")
			fmt.Println()
		}

		claimsData, err := os.ReadFile(checkClaimsPath)
		if err != nil {
			return fmt.Errorf("reading claims file: %w", err)
		}
		var cf claimsFile
		if err := json.Unmarshal(claimsData, &cf); err != nil {
			return fmt.Errorf("parsing claims file: %w", err)
		}

		allOK := true
		for _, c := range cf.Claims {
			found, actual, ok := findMetric(runs, c.Metric, c.Run)
			if !found {
				fmt.Printf("MISSING   %s (not found in signed report)\n", c.Metric)
				allOK = false
				continue
			}
			diff := math.Abs(actual - c.Value)
			tol := c.Tolerance
			if tol == 0 {
				tol = 1e-4
			}
			if diff <= tol {
				fmt.Printf("CONSISTENT  %-30s  claimed=%.6g  signed=%.6g  diff=%.2e\n",
					c.Metric, c.Value, actual, diff)
			} else {
				fmt.Printf("INCONSISTENT %-30s  claimed=%.6g  signed=%.6g  diff=%.2e  tolerance=%.2e\n",
					c.Metric, c.Value, actual, diff, tol)
				allOK = false
				_ = ok
			}
		}

		if allOK {
			fmt.Println("\nResult: CONSISTENT")
		} else {
			fmt.Println("\nResult: INCONSISTENT")
		}
		return nil
	},
}

func init() {
	cmdCheck.Flags().StringVar(&checkClaimsPath, "claims", "", "path to claims JSON file")
	cmdCheck.Flags().StringVar(&checkReportPath, "report", "", "path to K-Veritas PDF report")
}

// The last reading is the value a paper cites.
func findMetric(runs []*session.RunRecord, name string, runFilter int) (found bool, value float64, explicit bool) {
	for i, r := range runs {
		if runFilter > 0 && i+1 != runFilter {
			continue
		}
		for _, m := range r.Metrics {
			if strings.EqualFold(m.Name, name) {
				found, value, explicit = true, m.Value, m.Source == "explicit"
			}
		}
	}
	return found, value, explicit
}

var cmdStatus = &cobra.Command{
	Use:   "status [-v]",
	Short: "Show your branch, the files changed since the checkpoint, and the session",
	Long: `The first line is your branch and the checkpoint the files are based on, then
one line per changed file: M modified, A added, R removed. -v adds the session
details and every run.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		kvDir, err := session.Find()
		if err != nil {
			return err
		}
		sess, err := session.Load(kvDir)
		if err != nil {
			return err
		}

		if statusJSON {
			return printStatusJSON(kvDir, sess)
		}

		if !sess.Sealed {
			printWorkingState(kvDir, sess)
			if err := recoverInterrupted(kvDir, sess); err != nil {
				fmt.Printf("Interrupted run could not be recorded: %v\n", err)
			}
			if sess.ServerURL != "local" {
				if _, live := anchor.RunLockHolder(kvDir); !live {
					_, _ = anchor.Flush(client.New(sess.ServerURL), kvDir)
				}
			}
		} else if seal, err := session.LoadSeal(kvDir); err == nil {
			fmt.Printf("%s  %s\n", paint(toneBranch, "sealed"), seal.SealedAt.Local().Format("Jan 2 2006 at 15:04"))
		}

		disclosure := sess.Disclosure
		if disclosure == "" {
			disclosure = "redacted"
		}
		summary := []string{"session " + paint(toneID, sess.ID[:min(8, len(sess.ID))]), disclosure, plural(len(sess.Runs), "run")}
		if !sess.Sealed && sess.Invocations != len(sess.Runs) {
			summary = append(summary, plural(sess.Invocations, "invocation"))
		}
		if n := len(sess.SetAside()); n > 0 {
			summary = append(summary, fmt.Sprintf("%d set aside", n))
		}
		fmt.Println()
		fmt.Println(paint(toneFaded, strings.Join(summary, " · ")))
		if !sess.Sealed {
			if q := anchor.Pending(kvDir); len(q) > 0 {
				fmt.Printf("%d run anchor(s) waiting to reach the server; retried automatically\n", len(q))
			}
		}
		if !statusVerbose {
			return nil
		}

		fmt.Println()
		fmt.Printf("Session ID:   %s\n", sess.ID)
		fmt.Printf("Initialized:  %s\n", sess.InitAt.UTC().Format(time.RFC3339))
		fmt.Printf("Machine ID:   %s\n", sess.MachineID)
		if !sess.Sealed {
			fmt.Printf("Invocations:  %d (failed and interrupted included)\n", sess.Invocations)
		}
		for i, id := range sess.Runs {
			r, err := session.LoadRun(kvDir, id)
			if err != nil {
				fmt.Printf("  Run %d: %s (error loading)\n", i+1, id)
				continue
			}
			statusStr := "OK"
			if r.ExitCode != 0 {
				statusStr = fmt.Sprintf("EXIT %d", r.ExitCode)
			}
			fmt.Printf("  Run %d: [%s] %s  %s  %d metrics  %d claims  %d phases  %d seeds\n",
				i+1, statusStr, strings.Join(r.Command, " "), r.DurationFmt,
				len(r.Metrics), len(r.Claims), len(r.Phases), len(r.Seeds))
		}
		if sess.Sealed {
			if seal, err := session.LoadSeal(kvDir); err == nil {
				fmt.Printf("Sealed at:    %s\n", seal.SealedAt.UTC().Format(time.RFC3339))
				fmt.Printf("Data hash:    %s\n", seal.DataHash)
			}
		}
		return nil
	},
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

var statusJSON, statusVerbose bool

func init() {
	cmdStatus.Flags().BoolVar(&statusJSON, "json", false, "print as JSON")
	cmdStatus.Flags().BoolVarP(&statusVerbose, "verbose", "v", false, "also show the session details and every run")
}

func printStatusJSON(kvDir string, sess *session.Session) error {
	doc := statusDoc{
		SessionID: sess.ID, InitAt: sess.InitAt.UTC().Format(time.RFC3339Nano), Server: sess.ServerURL,
		Disclosure: sess.Disclosure, Type: sess.Type, Sealed: sess.Sealed, Runs: []statusRun{},
	}
	if !sess.Sealed {
		if err := recoverInterrupted(kvDir, sess); err != nil {
			return err
		}
		if sess.ServerURL != "local" {
			if _, live := anchor.RunLockHolder(kvDir); !live {
				_, _ = anchor.Flush(client.New(sess.ServerURL), kvDir)
			}
		}
		doc.Invocations = sess.Invocations
		doc.QueuedAnchors = len(anchor.Pending(kvDir))
	}
	for i, id := range sess.Runs {
		r, err := session.LoadRun(kvDir, id)
		if err != nil {
			continue
		}
		doc.Runs = append(doc.Runs, statusRun{
			Index: i + 1, ID: r.ID, Command: r.Command, DurationSec: r.DurationSec, ExitCode: r.ExitCode,
			Launch: launchOf(r), Metrics: len(r.Metrics), Claims: len(r.Claims), Phases: len(r.Phases), Seeds: len(r.Seeds),
		})
	}
	return printJSON(doc)
}

var generateClaimsReportPath string

var cmdGenerateClaims = &cobra.Command{
	Use:   "generate-claims --report <report.pdf>",
	Short: "Generate a claims.json template from a signed report",
	Long: `Extracts all final metrics and hardware info from a signed K-Veritas
PDF report and writes a claims.json template. Authors edit this file to
match the values they cite in their paper, then submit it alongside the
report for reviewer cross-referencing.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if generateClaimsReportPath == "" {
			return fmt.Errorf("--report is required")
		}

		meta, err := pdf.ExtractMetadata(generateClaimsReportPath)
		if err != nil {
			return err
		}

		type claimEntry struct {
			Metric    string  `json:"metric"`
			Value     float64 `json:"value"`
			Tolerance float64 `json:"tolerance"`
		}

		type claimsOutput struct {
			Claims []claimEntry `json:"claims"`
		}

		at := map[string]int{}
		var claims []claimEntry

		for _, r := range meta.Runs {
			for _, m := range r.Metrics {
				if i, ok := at[m.Name]; ok {
					claims[i].Value = m.Value
					continue
				}
				at[m.Name] = len(claims)
				claims = append(claims, claimEntry{
					Metric:    m.Name,
					Value:     m.Value,
					Tolerance: 1e-4,
				})
			}
		}

		output := claimsOutput{Claims: claims}
		data, err := json.MarshalIndent(output, "", "  ")
		if err != nil {
			return err
		}

		fmt.Println(string(data))
		return nil
	},
}

func init() {
	cmdGenerateClaims.Flags().StringVar(&generateClaimsReportPath, "report", "", "path to K-Veritas PDF report")
}

func isSourceFile(path string) bool {
	exts := []string{".py", ".r", ".R", ".jl", ".sh", ".bash", ".rb", ".js", ".ts"}
	lower := strings.ToLower(path)
	for _, ext := range exts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}
