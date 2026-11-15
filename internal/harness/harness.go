package harness

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Mamadou2727/kveritas-go/internal/crypto"
	"github.com/Mamadou2727/kveritas-go/internal/session"
)

const (
	GenesisFile = "genesis.json"
	ChainFile   = "chain.jsonl"
	lockFile    = "chain.lock"
	anchorFile  = "chain.anchor"
)

type ServerSig struct {
	Signature    string `json:"signature"`
	Nonce        string `json:"nonce"`
	SignedAt     string `json:"signed_at"`
	PublicKeyPEM string `json:"public_key_pem"`
}

type Genesis struct {
	SessionID       string    `json:"session_id"`
	MachineID       string    `json:"machine_id"`
	AgentIdentity   string    `json:"agent_identity"`
	OperatorID      string    `json:"operator_id"`
	Designation     string    `json:"designation"`
	DesignationHash string    `json:"designation_hash"`
	StartAt         string    `json:"start_at"`
	Nonce           string    `json:"nonce"`
	Hash            string    `json:"hash"`
	Server          ServerSig `json:"server"`
}

type Entry struct {
	Index       int         `json:"index"`
	Actor       string      `json:"actor"`
	TopAgent    string      `json:"top_agent,omitempty"`
	AgentID     string      `json:"agent_id,omitempty"`
	SpawnedID   string      `json:"spawned_id,omitempty"`
	ParentActor string      `json:"parent_actor,omitempty"`
	Type        string      `json:"type"`
	ToolUseID   string      `json:"tool_use_id,omitempty"`
	InputHash   string      `json:"input_hash"`
	OutputHash  string      `json:"output_hash"`
	Target      string      `json:"target,omitempty"`
	Effects     []Effect    `json:"effects,omitempty"`
	Summary     *RunSummary `json:"summary,omitempty"`
	Timestamp   string      `json:"timestamp"`
	PrevLink    string      `json:"prev_link"`
	Link        string      `json:"link"`
	Chain       string      `json:"-"`
}

type ActorNode struct {
	Name     string        `json:"name"`
	Count    int           `json:"count"`
	Actions  []ActorAction `json:"actions,omitempty"`
	Children []*ActorNode  `json:"children,omitempty"`
}

type ActorAction struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

var actionOrder = []string{"runs", "traced", "labels", "turns", "reads", "writes", "commands", "spawns", "tools", "claims", "approvals", "other"}

func bucket(t string) string {
	if strings.HasSuffix(t, ".result") || t == "report" {
		return ""
	}
	switch {
	case t == "agent.start" || t == "agent.end":
		return "runs"
	case t == "effects":
		return "traced"
	case strings.HasPrefix(t, "label"):
		return "labels"
	case t == "prompt" || t == "model_turn" || strings.HasSuffix(t, ".turn"):
		return "turns"
	case t == "spawn":
		return "spawns"
	case strings.Contains(t, "exec") || strings.Contains(t, "bash"):
		return "commands"
	case strings.Contains(t, "write") || strings.Contains(t, "edit") || t == "file_effect":
		return "writes"
	case strings.Contains(t, "read") || strings.Contains(t, "list") || strings.Contains(t, "grep") || strings.Contains(t, "glob"):
		return "reads"
	case strings.Contains(t, "claim"):
		return "claims"
	case strings.Contains(t, "approval"):
		return "approvals"
	case strings.HasPrefix(t, "tool_call"):
		return "tools"
	default:
		return "other"
	}
}

func ActorTree(entries []Entry) []*ActorNode {
	topName := func(e Entry) string {
		if e.TopAgent != "" {
			return e.TopAgent
		}
		return "main"
	}
	key := func(top, id string) string { return top + "\x00" + id }

	counts := map[string]int{}
	actions := map[string]map[string]int{}
	topOf := map[string]string{}
	agentOf := map[string]string{}
	displayOf := map[string]string{}
	spawnerOf := map[string]string{}
	manualParent := map[string]string{}
	var order []string
	seen := map[string]bool{}

	for _, e := range entries {
		if e.Type == "report" {
			continue
		}
		counts[e.Actor]++
		if b := bucket(e.Type); b != "" {
			if actions[e.Actor] == nil {
				actions[e.Actor] = map[string]int{}
			}
			actions[e.Actor][b]++
		}
		if !seen[e.Actor] {
			seen[e.Actor] = true
			order = append(order, e.Actor)
		}
		top := topName(e)
		topOf[e.Actor] = top
		if e.AgentID != "" {
			agentOf[e.Actor] = e.AgentID
			displayOf[key(top, e.AgentID)] = e.Actor
		}
		if e.SpawnedID != "" {
			spawnerOf[key(top, e.SpawnedID)] = e.AgentID
		}
		if e.ParentActor != "" {
			manualParent[e.Actor] = e.ParentActor
		}
	}

	nodes := map[string]*ActorNode{}
	get := func(name string) *ActorNode {
		if n, ok := nodes[name]; ok {
			return n
		}
		n := &ActorNode{Name: name, Count: counts[name]}
		for _, label := range actionOrder {
			if c := actions[name][label]; c > 0 {
				n.Actions = append(n.Actions, ActorAction{Label: label, Count: c})
			}
		}
		nodes[name] = n
		return n
	}

	parentOf := func(actor string) string {
		if p, ok := manualParent[actor]; ok {
			return p
		}
		aid, isSub := agentOf[actor]
		if !isSub {
			return ""
		}
		top := topOf[actor]
		spawner := spawnerOf[key(top, aid)]
		if spawner == "" {
			return top
		}
		if d, ok := displayOf[key(top, spawner)]; ok {
			return d
		}
		return top
	}

	var roots []*ActorNode
	for _, name := range order {
		n := get(name)
		if parent := parentOf(name); parent == "" {
			roots = append(roots, n)
		} else {
			get(parent).Children = append(get(parent).Children, n)
		}
	}
	return roots
}

type Seal struct {
	ChainHead        string                    `json:"chain_head"`
	EntryCount       int                       `json:"entry_count"`
	SealedAt         string                    `json:"sealed_at"`
	Server           ServerSig                 `json:"server"`
	LedgerCheckpoint *session.LedgerCheckpoint `json:"ledger_checkpoint,omitempty"`
	SignerHistory    *session.SignerHistory    `json:"signer_history,omitempty"`
}

type Report struct {
	Version string  `json:"version"`
	Genesis Genesis `json:"genesis"`
	Entries []Entry `json:"entries"`
	Seal    Seal    `json:"seal"`
}

type Proof struct {
	Kind   string `json:"kind"`
	Report Report `json:"report"`
	Index  int    `json:"entry_index"`
	Input  string `json:"revealed_input,omitempty"`
	Output string `json:"revealed_output,omitempty"`
}

type ProofResult struct {
	Valid        bool
	Detail       string
	Entry        Entry
	InputMatch   bool
	OutputMatch  bool
	SessionID    string
	SelfAttested bool
}

func findEntry(entries []Entry, index int) *Entry {
	for i := range entries {
		if entries[i].Index == index {
			return &entries[i]
		}
	}
	return nil
}

func BuildProof(r *Report, index int, input, output []byte) (*Proof, error) {
	if res := Verify(r); res.Verdict != "VERIFIED" && res.Verdict != "SELF-ATTESTED" {
		return nil, fmt.Errorf("session does not verify (%s): %s", res.Verdict, res.Detail)
	}
	e := findEntry(r.Entries, index)
	if e == nil {
		return nil, fmt.Errorf("no entry with index %d in the session", index)
	}
	p := &Proof{Kind: "kveritas-harness-proof", Report: *r, Index: index}
	if input != nil {
		if crypto.HashBytes(input) != e.InputHash {
			return nil, fmt.Errorf("supplied input does not match entry %d's recorded input hash", index)
		}
		p.Input = base64.StdEncoding.EncodeToString(input)
	}
	if output != nil {
		if crypto.HashBytes(output) != e.OutputHash {
			return nil, fmt.Errorf("supplied output does not match entry %d's recorded output hash", index)
		}
		p.Output = base64.StdEncoding.EncodeToString(output)
	}
	if p.Input == "" && p.Output == "" {
		return nil, fmt.Errorf("nothing to prove: supply an input and/or output to reveal")
	}
	return p, nil
}

func VerifyProof(p *Proof) ProofResult {
	if p.Kind != "kveritas-harness-proof" {
		return ProofResult{Detail: "not a harness proof"}
	}
	res := Verify(&p.Report)
	if res.Verdict != "VERIFIED" && res.Verdict != "SELF-ATTESTED" {
		return ProofResult{Detail: fmt.Sprintf("session chain %s: %s", res.Verdict, res.Detail)}
	}
	e := findEntry(p.Report.Entries, p.Index)
	if e == nil {
		return ProofResult{Detail: "named entry is not in the chain"}
	}
	out := ProofResult{Entry: *e, SessionID: p.Report.Genesis.SessionID, SelfAttested: res.Verdict == "SELF-ATTESTED"}
	if p.Input != "" {
		b, err := base64.StdEncoding.DecodeString(p.Input)
		if err != nil || crypto.HashBytes(b) != e.InputHash {
			return ProofResult{Detail: "revealed input does not match the committed input hash"}
		}
		out.InputMatch = true
	}
	if p.Output != "" {
		b, err := base64.StdEncoding.DecodeString(p.Output)
		if err != nil || crypto.HashBytes(b) != e.OutputHash {
			return ProofResult{Detail: "revealed output does not match the committed output hash"}
		}
		out.OutputMatch = true
	}
	if !out.InputMatch && !out.OutputMatch {
		return ProofResult{Detail: "proof reveals no content"}
	}
	out.Valid = true
	return out
}

func (g Genesis) CoreHash() (string, error) {
	core := g
	core.Hash = ""
	core.Server = ServerSig{}
	return crypto.CanonicalHash(core)
}

func linkOf(e Entry) (string, error) {
	c := e
	c.Link = ""
	return crypto.CanonicalHash(c)
}

func SaveGenesis(kvDir string, g *Genesis) error {
	data, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(kvDir, GenesisFile), data, 0600)
}

func LoadGenesis(kvDir string) (*Genesis, error) {
	data, err := os.ReadFile(filepath.Join(kvDir, GenesisFile))
	if err != nil {
		return nil, err
	}
	var g Genesis
	if err := json.Unmarshal(data, &g); err != nil {
		return nil, err
	}
	return &g, nil
}

func LoadChain(kvDir string) ([]Entry, error) {
	f, err := os.Open(filepath.Join(kvDir, ChainFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var entries []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1024*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("corrupted chain entry: %w", err)
		}
		entries = append(entries, e)
	}
	return entries, sc.Err()
}

func AppendEntry(kvDir string, e Entry) (*Entry, error) {
	unlock, err := lock(kvDir)
	if err != nil {
		return nil, err
	}
	defer unlock()

	g, err := LoadGenesis(kvDir)
	if err != nil {
		return nil, fmt.Errorf("loading genesis: %w", err)
	}
	last, err := lastEntry(kvDir)
	if err != nil {
		return nil, err
	}
	prev := g.Hash
	e.Index = 1
	if last != nil {
		prev = last.Link
		e.Index = last.Index + 1
	}

	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	e.PrevLink = prev
	link, err := linkOf(e)
	if err != nil {
		return nil, err
	}
	e.Link = link

	line, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(kvDir, ChainFile), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return nil, err
	}
	e.Chain, err = anchorChain(kvDir, g, &e)
	return &e, err
}

func chainNext(prev, digest string) string {
	return crypto.HashBytes([]byte(prev + ":" + digest))
}

// The server's anchor chain over the genesis and every link, kept beside the log so appends stay O(1).
func anchorChain(kvDir string, g *Genesis, e *Entry) (string, error) {
	path := filepath.Join(kvDir, anchorFile)
	var st struct {
		Index int    `json:"index"`
		Chain string `json:"chain"`
	}
	if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &st) == nil && st.Index == e.Index-1 && st.Chain != "" {
		st.Chain = chainNext(st.Chain, e.Link)
	} else {
		entries, err := LoadChain(kvDir)
		if err != nil {
			return "", err
		}
		st.Chain = chainNext(crypto.HashBytes([]byte("kveritas-run-chain:"+g.SessionID)), g.Hash)
		for _, x := range entries {
			st.Chain = chainNext(st.Chain, x.Link)
		}
	}
	st.Index = e.Index
	data, _ := json.Marshal(st)
	return st.Chain, os.WriteFile(path, data, 0600)
}

func lastEntry(kvDir string) (*Entry, error) {
	f, err := os.Open(filepath.Join(kvDir, ChainFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	var tail []byte
	for off := fi.Size(); off > 0; {
		n := min(int64(64<<10), off)
		off -= n
		chunk := make([]byte, n)
		if _, err := f.ReadAt(chunk, off); err != nil {
			return nil, err
		}
		tail = append(chunk, tail...)
		trimmed := strings.TrimRight(string(tail), "\n")
		if trimmed == "" {
			continue
		}
		if i := strings.LastIndexByte(trimmed, '\n'); i >= 0 || off == 0 {
			var e Entry
			if err := json.Unmarshal([]byte(trimmed[i+1:]), &e); err != nil {
				return nil, fmt.Errorf("corrupted chain entry: %w", err)
			}
			return &e, nil
		}
	}
	return nil, nil
}

func lock(kvDir string) (func(), error) {
	path := filepath.Join(kvDir, lockFile)
	for i := 0; i < 1000; i++ {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			f.Close()
			return func() { os.Remove(path) }, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil, fmt.Errorf("could not acquire chain lock at %s", path)
}

type Result struct {
	Verdict     string
	Detail      string
	FailAtIndex int
	FailAtActor string
	EntryCount  int
	ActorCounts map[string]int
}

func Verify(r *Report) Result {
	res := Result{ActorCounts: map[string]int{}, EntryCount: len(r.Entries)}

	if crypto.HashBytes([]byte(r.Genesis.Designation)) != r.Genesis.DesignationHash {
		res.Verdict = "TAMPERED"
		res.Detail = "designation content does not match its committed hash"
		return res
	}

	coreHash, err := r.Genesis.CoreHash()
	if err != nil {
		res.Verdict = "ERROR"
		res.Detail = err.Error()
		return res
	}
	if coreHash != r.Genesis.Hash {
		res.Verdict = "TAMPERED"
		res.Detail = "genesis hash does not match its content (identity or designation altered)"
		return res
	}
	if v := verifyServerSig(r.Genesis.Hash, r.Genesis.Server); v != "" {
		res.Verdict = "INVALID"
		res.Detail = "genesis signature: " + v
		return res
	}

	prev := r.Genesis.Hash
	for _, e := range r.Entries {
		if e.PrevLink != prev {
			res.Verdict = "TAMPERED"
			res.Detail = "chain order broken: entry does not follow the previous link"
			res.FailAtIndex = e.Index
			res.FailAtActor = e.Actor
			return res
		}
		want, err := linkOf(e)
		if err != nil {
			res.Verdict = "ERROR"
			res.Detail = err.Error()
			return res
		}
		if want != e.Link {
			res.Verdict = "TAMPERED"
			res.Detail = "entry content altered: recomputed link does not match"
			res.FailAtIndex = e.Index
			res.FailAtActor = e.Actor
			return res
		}
		res.ActorCounts[e.Actor]++
		prev = e.Link
	}

	if r.Seal.ChainHead != prev {
		res.Verdict = "TAMPERED"
		res.Detail = "seal chain head does not match the reconstructed chain (entries added or removed)"
		return res
	}
	if v := verifyServerSig(r.Seal.ChainHead, r.Seal.Server); v != "" {
		res.Verdict = "INVALID"
		res.Detail = "seal signature: " + v
		return res
	}

	for _, s := range []ServerSig{r.Genesis.Server, r.Seal.Server} {
		if ok, err := crypto.OriginConfirmed(s.PublicKeyPEM, nil, s.SignedAt); err != nil || !ok {
			res.Verdict = "SELF-ATTESTED"
			res.Detail = "chain and signatures are valid, but signed with a key other than the K-Veritas server key"
			return res
		}
	}
	res.Verdict = "VERIFIED"
	return res
}

func verifyServerSig(hash string, s ServerSig) string {
	pub, err := crypto.LoadPublicKey([]byte(s.PublicKeyPEM))
	if err != nil {
		return "cannot parse public key"
	}
	payload := crypto.Payload(hash, s.Nonce, s.SignedAt)
	if err := crypto.VerifyPSS(pub, payload, s.Signature); err != nil {
		return err.Error()
	}
	return ""
}
