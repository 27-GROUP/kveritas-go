package main

import (
	"crypto/rsa"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Mamadou2727/kveritas-go/internal/crypto"
)

type serverSession struct {
	Token     string    `json:"token"`
	MachineID string    `json:"machine_id"`
	InitAt    time.Time `json:"init_at"`
	Sealed    bool      `json:"sealed"`
}

type runInvocation struct {
	RunIndex    int     `json:"run_index"`
	StartedAt   string  `json:"started_at"`
	DurationSec float64 `json:"duration_sec"`
	DurationFmt string  `json:"duration_fmt"`
	ExitCode    int     `json:"exit_code"`
	MetricHash  string  `json:"metric_hash"`
	StdoutLines int     `json:"stdout_lines"`
	Invocation  *int    `json:"invocation,omitempty"`
	RunDigest   string  `json:"run_digest,omitempty"`
	Chain       string  `json:"-"`
	EndedAt     string  `json:"ended_at,omitempty"`
	ReceivedAt  string  `json:"received_at,omitempty"`
	Kind        string  `json:"kind,omitempty"`
}

var stepKinds = map[string]bool{"checkpoint": true, "restore": true, "branch": true, "switch": true, "set-aside": true, "bring-back": true}

func anchorGenesis(sessionID string) string {
	return crypto.HashBytes([]byte("kveritas-run-chain:" + sessionID))
}

func anchored(runs []runInvocation) map[int]runInvocation {
	out := map[int]runInvocation{}
	for _, r := range runs {
		if r.Invocation != nil {
			out[*r.Invocation] = r
		}
	}
	return out
}

type srv struct {
	privKey    *rsa.PrivateKey
	pubKeyPEM  string
	mu         sync.RWMutex
	sessions   map[string]*serverSession
	tokens     map[string]string
	runHistory map[string][]runInvocation
}

func main() {
	addr := flag.String("addr", ":7433", "listen address")
	keysDir := flag.String("keys", "keys", "directory for RSA key pair")
	flag.Parse()

	s, err := newServer(*keysDir)
	if err != nil {
		log.Fatalf("server init: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/public-key", s.handlePublicKey)
	mux.HandleFunc("POST /api/v1/init", s.handleInit)
	mux.HandleFunc("POST /api/v1/seal", s.handleSeal)
	mux.HandleFunc("POST /api/v1/record-run", s.handleRecordRun)
	mux.HandleFunc("GET /api/v1/run-history", s.handleRunHistory)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"service": "K-Veritas Attestation Server",
			"version": "1.1",
			"status":  "operational",
		})
	})

	log.Printf("K-Veritas attestation server listening on %s", *addr)
	if err := http.ListenAndServe(*addr, mux); err != nil {
		log.Fatal(err)
	}
}

func newServer(keysDir string) (*srv, error) {
	if err := os.MkdirAll(keysDir, 0700); err != nil {
		return nil, err
	}

	privPath := filepath.Join(keysDir, "private.pem")
	pubPath := filepath.Join(keysDir, "public.pem")

	var privKey *rsa.PrivateKey

	if _, err := os.Stat(privPath); os.IsNotExist(err) {
		log.Println("Generating 4096-bit RSA key pair (one-time operation)...")
		key, err := crypto.GenerateKey()
		if err != nil {
			return nil, fmt.Errorf("key generation: %w", err)
		}
		privKey = key

		privPEM, err := crypto.MarshalPrivateKey(key)
		if err != nil {
			return nil, err
		}
		pubPEM, err := crypto.MarshalPublicKey(&key.PublicKey)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(privPath, privPEM, 0600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(pubPath, pubPEM, 0644); err != nil {
			return nil, err
		}
		log.Printf("Keys written to %s and %s", privPath, pubPath)
	} else {
		privPEM, err := os.ReadFile(privPath)
		if err != nil {
			return nil, err
		}
		privKey, err = crypto.LoadPrivateKey(privPEM)
		if err != nil {
			return nil, fmt.Errorf("loading private key: %w", err)
		}
		log.Printf("Loaded existing key from %s", privPath)
	}

	pubPEM, err := crypto.MarshalPublicKey(&privKey.PublicKey)
	if err != nil {
		return nil, err
	}

	return &srv{
		privKey:    privKey,
		pubKeyPEM:  string(pubPEM),
		sessions:   make(map[string]*serverSession),
		tokens:     make(map[string]string),
		runHistory: make(map[string][]runInvocation),
	}, nil
}

func (s *srv) handleInit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID   string `json:"session_id"`
		MachineID   string `json:"machine_id"`
		InitAt      string `json:"init_at"`
		GenesisHash string `json:"genesis_hash"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.SessionID == "" || req.MachineID == "" {
		writeError(w, http.StatusBadRequest, "session_id and machine_id are required")
		return
	}

	nonce, err := crypto.RandomNonce()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "nonce generation failed")
		return
	}
	token := nonce

	initAt := time.Now().UTC()
	if req.InitAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, req.InitAt); err == nil {
			initAt = t
		}
	}

	s.mu.Lock()
	s.sessions[req.SessionID] = &serverSession{
		Token:     token,
		MachineID: req.MachineID,
		InitAt:    initAt,
	}
	s.tokens[token] = req.SessionID
	s.mu.Unlock()

	resp := map[string]string{"token": token}

	if req.GenesisHash != "" {
		if len(req.GenesisHash) != 64 {
			writeError(w, http.StatusBadRequest, "genesis_hash must be 64 hex characters (SHA-256)")
			return
		}
		signedAt := time.Now().UTC().Format(time.RFC3339Nano)
		payload := crypto.Payload(req.GenesisHash, nonce, signedAt)
		sig, err := crypto.SignPSS(s.privKey, payload)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "genesis signing failed")
			return
		}
		resp["genesis_signature"] = sig
		resp["genesis_nonce"] = nonce
		resp["genesis_signed_at"] = signedAt
		resp["public_key_pem"] = s.pubKeyPEM
		zero := 0
		s.mu.Lock()
		s.runHistory[req.SessionID] = append(s.runHistory[req.SessionID], runInvocation{RunIndex: -1, StartedAt: req.InitAt,
			Invocation: &zero, RunDigest: req.GenesisHash, Chain: crypto.HashBytes([]byte(anchorGenesis(req.SessionID) + ":" + req.GenesisHash)),
			EndedAt: req.InitAt, ReceivedAt: time.Now().UTC().Format(time.RFC3339Nano), Kind: "genesis"})
		s.mu.Unlock()
		log.Printf("Genesis signed: session=%s hash=%s...", req.SessionID, req.GenesisHash[:8])
	}

	log.Printf("Session registered: %s machine=%s", req.SessionID, req.MachineID)
	writeJSON(w, http.StatusOK, resp)
}

func (s *srv) handleRecordRun(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token       string  `json:"token"`
		SessionID   string  `json:"session_id"`
		MachineID   string  `json:"machine_id"`
		RunIndex    int     `json:"run_index"`
		StartedAt   string  `json:"started_at"`
		DurationSec float64 `json:"duration_sec"`
		DurationFmt string  `json:"duration_fmt"`
		ExitCode    int     `json:"exit_code"`
		MetricHash  string  `json:"metric_hash"`
		StdoutLines int     `json:"stdout_lines"`
		Invocation  *int    `json:"invocation"`
		RunDigest   string  `json:"run_digest"`
		Chain       string  `json:"chain"`
		EndedAt     string  `json:"ended_at"`
		Kind        string  `json:"kind"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Kind != "" && (!(stepKinds[req.Kind] || req.Kind == "agent") || req.Invocation == nil || req.RunDigest == "") {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown step kind %q", req.Kind))
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[req.SessionID]
	if !ok || sess.Token != req.Token {
		writeError(w, http.StatusUnauthorized, "invalid session or token")
		return
	}
	if sess.Sealed {
		writeError(w, http.StatusConflict, "session is sealed; no more runs can be recorded")
		return
	}
	inv := runInvocation{
		RunIndex:    req.RunIndex,
		StartedAt:   req.StartedAt,
		DurationSec: req.DurationSec,
		DurationFmt: req.DurationFmt,
		ExitCode:    req.ExitCode,
		MetricHash:  req.MetricHash,
		StdoutLines: req.StdoutLines,
		Kind:        req.Kind,
	}
	if req.Invocation != nil && req.RunDigest != "" {
		k := *req.Invocation
		have := anchored(s.runHistory[req.SessionID])
		if prev, dup := have[k]; dup {
			// A different digest for the same invocation is an attempt to rewrite a run.
			if prev.RunDigest == req.RunDigest {
				writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
			} else {
				writeError(w, http.StatusConflict, fmt.Sprintf("invocation %d is already anchored with a different digest", k))
			}
			return
		}
		prevChain := anchorGenesis(req.SessionID)
		if k > 0 {
			p, ok := have[k-1]
			if !ok {
				writeError(w, http.StatusConflict, fmt.Sprintf("invocation %d arrived before invocation %d", k, k-1))
				return
			}
			prevChain = p.Chain
		}
		if crypto.HashBytes([]byte(prevChain+":"+req.RunDigest)) != req.Chain {
			writeError(w, http.StatusConflict, "run chain does not extend the anchored chain")
			return
		}
		inv.Invocation = &k
		inv.RunDigest = req.RunDigest
		inv.Chain = req.Chain
		inv.EndedAt = req.EndedAt
		inv.ReceivedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	s.runHistory[req.SessionID] = append(s.runHistory[req.SessionID], inv)

	log.Printf("Run recorded: session=%s run=%d exit=%d", req.SessionID, req.RunIndex, req.ExitCode)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *srv) handleRunHistory(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("session_id")
	token := r.URL.Query().Get("token")

	s.mu.RLock()
	sess, ok := s.sessions[sessionID]
	if !ok || sess.Token != token {
		s.mu.RUnlock()
		writeError(w, http.StatusUnauthorized, "invalid session or token")
		return
	}
	var runs []runInvocation
	for _, r := range s.runHistory[sessionID] {
		if r.Kind == "" {
			runs = append(runs, r)
		}
	}
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"runs":       runs,
		"total_runs": len(runs),
	})
}

func agentSealError(have map[int]runInvocation, n int, head string) string {
	for k := 1; k <= n; k++ {
		if _, ok := have[k]; !ok {
			return fmt.Sprintf("agent action %d never reached the server", k)
		}
	}
	if len(have) != n+1 || have[n].RunDigest != head {
		return "the agent log differs from the actions the server received"
	}
	return ""
}

func (s *srv) handleSeal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token     string `json:"token"`
		SessionID string `json:"session_id"`
		MachineID string `json:"machine_id"`
		DataHash  string `json:"data_hash"`
		RunCount  int    `json:"run_count"`
		Anchors   []struct {
			Invocation int    `json:"invocation"`
			RunDigest  string `json:"run_digest"`
		} `json:"anchors"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	s.mu.Lock()
	sess, ok := s.sessions[req.SessionID]
	if !ok {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unknown session; run 'kveritas init' first")
		return
	}
	if sess.Sealed {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "session already sealed")
		return
	}
	if sess.Token != req.Token {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "invalid session token")
		return
	}
	if sess.MachineID != req.MachineID {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized,
			"machine ID mismatch: seal must come from the same machine as init")
		return
	}
	if len(req.DataHash) != 64 {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "data_hash must be 64 hex characters (SHA-256)")
		return
	}
	if req.RunCount < 1 {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "cannot seal a session with no runs")
		return
	}
	have := anchored(s.runHistory[req.SessionID])
	if g, ok := have[0]; ok && g.Kind == "genesis" {
		if msg := agentSealError(have, req.RunCount, req.DataHash); msg != "" {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, msg)
			return
		}
		have = nil
	}
	if len(have) > 0 && len(req.Anchors) == 0 {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "this session's runs were anchored; the seal must carry their digests")
		return
	}
	for k := 0; k < len(have); k++ {
		if _, ok := have[k]; !ok {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, fmt.Sprintf("invocation %d was never anchored", k))
			return
		}
	}
	for _, a := range req.Anchors {
		got, ok := have[a.Invocation]
		if !ok {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, fmt.Sprintf("invocation %d was never anchored", a.Invocation))
			return
		}
		if got.RunDigest != a.RunDigest {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, fmt.Sprintf("run from invocation %d changed after it finished", a.Invocation))
			return
		}
	}
	sess.Sealed = true
	s.mu.Unlock()

	nonce, err := crypto.RandomNonce()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "nonce generation failed")
		return
	}

	signedAt := time.Now().UTC().Format(time.RFC3339Nano)
	payload := crypto.Payload(req.DataHash, nonce, signedAt)

	sig, err := crypto.SignPSS(s.privKey, payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "signing failed")
		return
	}

	msgHash := crypto.HashBytes([]byte(payload))

	log.Printf("Sealed session %s (%d runs, data_hash=%s...)", req.SessionID, req.RunCount, req.DataHash[:8])

	writeJSON(w, http.StatusOK, map[string]string{
		"nonce":               nonce,
		"signed_at":           signedAt,
		"signature":           sig,
		"signed_message_hash": msgHash,
		"public_key_pem":      s.pubKeyPEM,
	})
}

func (s *srv) handlePublicKey(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"public_key": s.pubKeyPEM})
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v) //nolint:errcheck
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
