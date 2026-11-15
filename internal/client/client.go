package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Mamadou2727/kveritas-go/internal/session"
	"github.com/Mamadou2727/kveritas-go/internal/signer"
)

var Version = "dev"

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

type versionHeader struct{}

func (versionHeader) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-KV-Version", Version)
	return http.DefaultTransport.RoundTrip(r)
}

func New(baseURL string) *Client {
	return &Client{
		BaseURL:    baseURL,
		HTTPClient: &http.Client{Timeout: 30 * time.Second, Transport: versionHeader{}},
	}
}

type initRequest struct {
	SessionID       string `json:"session_id"`
	MachineID       string `json:"machine_id"`
	InitAt          string `json:"init_at"`
	SignerPublicKey string `json:"signer_public_key,omitempty"`
	SignerSignature string `json:"signer_signature,omitempty"`
}

type SignerProof struct {
	PublicKey string
	Signature string
}

type InitResponse struct {
	Token  string `json:"token"`
	Latest string `json:"latest"`
	Signer *struct {
		Fingerprint string            `json:"fingerprint"`
		Unsealed    []signer.Unsealed `json:"unsealed"`
	} `json:"signer"`
}

type sealRequest struct {
	Token     string       `json:"token"`
	SessionID string       `json:"session_id"`
	MachineID string       `json:"machine_id"`
	DataHash  string       `json:"data_hash"`
	RunCount  int          `json:"run_count"`
	Anchors   []SealAnchor `json:"anchors,omitempty"`

	SignerPublicKey string `json:"signer_public_key,omitempty"`
	SignerSignature string `json:"signer_signature,omitempty"`
}

type SealAnchor struct {
	Run        int    `json:"run"`
	Invocation int    `json:"invocation"`
	RunDigest  string `json:"run_digest"`
}

type CheckpointCheck struct {
	Seq        int64  `json:"seq"`
	At         string `json:"at"`
	Signed     bool   `json:"signed"`
	Consistent bool   `json:"consistent"`
	HeadSeq    int64  `json:"head_seq"`
	Reason     string `json:"reason"`
}

type SealResponse struct {
	Nonce             string                    `json:"nonce"`
	SignedAt          string                    `json:"signed_at"`
	Signature         string                    `json:"signature"`
	SignedMessageHash string                    `json:"signed_message_hash"`
	PublicKeyPEM      string                    `json:"public_key_pem"`
	Checkpoint        *session.LedgerCheckpoint `json:"checkpoint"`
	SignerHistory     *session.SignerHistory    `json:"signer_history"`
}

type RunAnchor struct {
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
	Invocation  int     `json:"invocation"`
	RunDigest   string  `json:"run_digest"`
	Chain       string  `json:"chain"`
	EndedAt     string  `json:"ended_at"`
	Kind        string  `json:"kind,omitempty"`
}

// A rejected anchor must not be retried; an unreachable server must.
type ServerError struct {
	Status int
	Body   string
}

func (e *ServerError) Error() string {
	return fmt.Sprintf("server error %d: %s", e.Status, e.Body)
}

type RunHistoryResponse struct {
	Runs      []session.LedgerRunEntry `json:"runs"`
	TotalRuns int                      `json:"total_runs"`
}

func (c *Client) Init(sessionID, machineID, initAt string, proof *SignerProof) (*InitResponse, error) {
	var resp InitResponse
	req := initRequest{SessionID: sessionID, MachineID: machineID, InitAt: initAt}
	if proof != nil {
		req.SignerPublicKey, req.SignerSignature = proof.PublicKey, proof.Signature
	}
	err := c.post("/api/v1/init", req, &resp)
	if err != nil {
		return nil, err
	}
	return &resp, nil
}

type harnessInitRequest struct {
	initRequest
	GenesisHash string `json:"genesis_hash"`
}

type GenesisResponse struct {
	InitResponse
	GenesisSignature string `json:"genesis_signature"`
	GenesisNonce     string `json:"genesis_nonce"`
	GenesisSignedAt  string `json:"genesis_signed_at"`
	PublicKeyPEM     string `json:"public_key_pem"`
}

func (c *Client) HarnessInit(sessionID, machineID, initAt, genesisHash string, proof *SignerProof) (*GenesisResponse, error) {
	var resp GenesisResponse
	req := harnessInitRequest{initRequest{SessionID: sessionID, MachineID: machineID, InitAt: initAt}, genesisHash}
	if proof != nil {
		req.SignerPublicKey, req.SignerSignature = proof.PublicKey, proof.Signature
	}
	err := c.post("/api/v1/init", req, &resp)
	if err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) Seal(sess *session.Session, dataHash string, runCount int, anchors []SealAnchor, proof *SignerProof) (*SealResponse, error) {
	var resp SealResponse
	req := sealRequest{
		Token:     sess.Token,
		SessionID: sess.ID,
		MachineID: sess.MachineID,
		DataHash:  dataHash,
		RunCount:  runCount,
		Anchors:   anchors,
	}
	if proof != nil {
		req.SignerPublicKey, req.SignerSignature = proof.PublicKey, proof.Signature
	}
	err := c.post("/api/v1/seal", req, &resp)
	if err != nil {
		return nil, err
	}
	return &resp, nil
}

func NewRunAnchor(sess *session.Session, rec *session.RunRecord, chain string) RunAnchor {
	return RunAnchor{
		Token:       sess.Token,
		SessionID:   sess.ID,
		MachineID:   sess.MachineID,
		RunIndex:    rec.Index,
		StartedAt:   rec.StartAt.UTC().Format(time.RFC3339Nano),
		DurationSec: rec.DurationSec,
		DurationFmt: rec.DurationFmt,
		ExitCode:    rec.ExitCode,
		MetricHash:  rec.MetricHash,
		StdoutLines: rec.StdoutLines,
		Invocation:  rec.Invocation,
		RunDigest:   rec.RunDigest,
		Chain:       chain,
		EndedAt:     rec.EndAt.UTC().Format(time.RFC3339Nano),
	}
}

func NewStepAnchor(sess *session.Session, st *session.Step, chain string) RunAnchor {
	at := st.At.UTC().Format(time.RFC3339Nano)
	return RunAnchor{
		Token:      sess.Token,
		SessionID:  sess.ID,
		MachineID:  sess.MachineID,
		RunIndex:   -1,
		StartedAt:  at,
		Invocation: st.Invocation,
		RunDigest:  st.Digest,
		Chain:      chain,
		EndedAt:    at,
		Kind:       st.Kind,
	}
}

func (c *Client) SendRunAnchor(a RunAnchor) error {
	var resp struct{}
	return c.post("/api/v1/record-run", a, &resp)
}

func (c *Client) RunHistory(sess *session.Session) (*RunHistoryResponse, error) {
	url := fmt.Sprintf("%s/api/v1/run-history?session_id=%s&token=%s",
		c.BaseURL, sess.ID, sess.Token)
	resp, err := c.HTTPClient.Get(url)
	if err != nil {
		return nil, fmt.Errorf("cannot reach server: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server error %d: %s", resp.StatusCode, body)
	}
	var result RunHistoryResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

func (c *Client) Clean(sessionID string, k *signer.Key) error {
	var resp struct{}
	return c.post("/api/v1/signer/clean", map[string]string{
		"session_id": sessionID, "public_key": k.Public(), "signature": k.Sign(signer.CleanMessage(sessionID)),
	}, &resp)
}

func (c *Client) LinkStart(k *signer.Key) (string, error) {
	at := time.Now().UTC().Format(time.RFC3339Nano)
	var resp struct {
		Code string `json:"code"`
	}
	err := c.post("/api/v1/signer/link/start", map[string]string{
		"public_key": k.Public(), "at": at, "signature": k.Sign(signer.LinkStartMessage(at)),
	}, &resp)
	return resp.Code, err
}

func (c *Client) LinkConfirm(code string, k *signer.Key) (*signer.Statement, error) {
	var resp signer.Statement
	err := c.post("/api/v1/signer/link/confirm", map[string]string{
		"code": code, "public_key": k.Public(), "signature": k.Sign(signer.LinkMessage(code)),
	}, &resp)
	return &resp, err
}

func (c *Client) Revoke(target string, k *signer.Key) error {
	at := time.Now().UTC().Format(time.RFC3339Nano)
	var resp struct{}
	return c.post("/api/v1/signer/revoke", map[string]string{
		"target": target, "at": at, "public_key": k.Public(), "signature": k.Sign(signer.RevokeMessage(target, at)),
	}, &resp)
}

func (c *Client) SignerHistory(fp string) (*signer.Statement, error) {
	resp, err := c.HTTPClient.Get(c.BaseURL + "/api/v1/signer/history?fp=" + fp)
	if err != nil {
		return nil, fmt.Errorf("cannot reach server: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &ServerError{Status: resp.StatusCode, Body: strings.TrimSpace(string(body))}
	}
	var st signer.Statement
	return &st, json.Unmarshal(body, &st)
}

func (c *Client) PublicKeyPEM() (string, error) {
	resp, err := c.HTTPClient.Get(c.BaseURL + "/api/v1/public-key")
	if err != nil {
		return "", fmt.Errorf("cannot reach server at %s: %w", c.BaseURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("server returned %d: %s", resp.StatusCode, body)
	}
	var result struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", err
	}
	return result.PublicKey, nil
}

func (c *Client) post(path string, body, out interface{}) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	resp, err := c.HTTPClient.Post(c.BaseURL+path, "application/json", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("server unreachable at %s%s: %w", c.BaseURL, path, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &ServerError{Status: resp.StatusCode, Body: strings.TrimSpace(string(respBody))}
	}
	return json.Unmarshal(respBody, out)
}

type Anomaly struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

type Mismatch struct {
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

type PaperClaim struct {
	Category    string `json:"category"`
	Label       string `json:"label"`
	PaperValue  string `json:"paper_value"`
	ReportValue string `json:"report_value"`
	Status      string `json:"status"`
	Severity    string `json:"severity"`
}

type AnchorCheck struct {
	Run        int      `json:"run"`
	Invocation int      `json:"invocation"`
	Status     string   `json:"status"`
	Detail     string   `json:"detail"`
	DelaySec   *float64 `json:"delay_sec"`
}

type SignerCheck struct {
	Present      bool              `json:"present"`
	SelfReported bool              `json:"self_reported"`
	Signed       bool              `json:"signed"`
	Bound        bool              `json:"bound"`
	Statement    *signer.Statement `json:"statement"`
	Current      *signer.Statement `json:"current"`
}

type ServerAuditResult struct {
	CryptoStatus struct {
		Valid     bool   `json:"valid"`
		Authentic *bool  `json:"authentic"`
		Origin    string `json:"origin"`
		Reason    string `json:"reason"`
		Ledger    *struct {
			SignedAt string `json:"signed_at"`
		} `json:"ledger"`
		HMCAScore        *float64      `json:"hmca_score"`
		HMCAVerdict      *string       `json:"hmca_verdict"`
		HMCAFlags        []string      `json:"hmca_flags"`
		RunAnchors       []AnchorCheck `json:"run_anchors"`
		Signer           *SignerCheck  `json:"signer"`
		RunAnchorSummary string        `json:"run_anchor_summary"`
		LedgerCheckpoint struct {
			Report    *CheckpointCheck `json:"report"`
			Published *CheckpointCheck `json:"published"`
		} `json:"ledger_checkpoint"`
	} `json:"crypto_status"`
	CodeAudit struct {
		Status    string    `json:"status"`
		Verdict   string    `json:"verdict"`
		Summary   string    `json:"summary"`
		Reason    string    `json:"reason"`
		Anomalies []Anomaly `json:"anomalies"`
		Reviewed  []string  `json:"files_reviewed"`
		Skipped   []string  `json:"files_skipped"`
	} `json:"code_audit"`
	PaperCrosscheck struct {
		Status      string       `json:"status"`
		Summary     string       `json:"summary"`
		Reason      string       `json:"reason"`
		Coverage    *float64     `json:"coverage"`
		Consistency *float64     `json:"consistency"`
		Claims      []PaperClaim `json:"claims"`
		Mismatches  []Mismatch   `json:"mismatches"`
	} `json:"paper_crosscheck"`
	BundleVerification struct {
		Match *bool `json:"match"`
	} `json:"bundle_verification"`
}

func addFilePart(w *multipart.Writer, field, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	part, err := w.CreateFormFile(field, filepath.Base(path))
	if err != nil {
		return err
	}
	_, err = io.Copy(part, f)
	return err
}

func (c *Client) AuditReport(reportPath, bundlePath, manuscriptPath string) (*ServerAuditResult, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := addFilePart(w, "report", reportPath); err != nil {
		return nil, err
	}
	if bundlePath != "" {
		if err := addFilePart(w, "bundle", bundlePath); err != nil {
			return nil, err
		}
	}
	if manuscriptPath != "" {
		if err := addFilePart(w, "manuscript", manuscriptPath); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}

	// The AI checks outlast the proxy, so the audit runs as a polled job.
	status, body, err := c.postForm("/api/audit/start", buf.Bytes(), w.FormDataContentType())
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		status, body, err = c.postForm("/api/audit", buf.Bytes(), w.FormDataContentType())
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("server error %d: %s", status, strings.TrimSpace(string(body)))
		}
		var out ServerAuditResult
		return &out, json.Unmarshal(body, &out)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("server error %d: %s", status, strings.TrimSpace(string(body)))
	}
	var job struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(body, &job); err != nil || job.JobID == "" {
		return nil, fmt.Errorf("server did not start the audit")
	}

	poll := &http.Client{Timeout: 30 * time.Second, Transport: versionHeader{}}
	deadline := time.Now().Add(15 * time.Minute)
	for time.Now().Before(deadline) {
		time.Sleep(3 * time.Second)
		resp, err := poll.Get(c.BaseURL + "/api/audit/" + job.JobID)
		if err != nil {
			continue
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("server error %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
		}
		var st struct {
			Status string            `json:"status"`
			Detail string            `json:"detail"`
			Result ServerAuditResult `json:"result"`
		}
		if err := json.Unmarshal(data, &st); err != nil {
			return nil, err
		}
		switch st.Status {
		case "done":
			return &st.Result, nil
		case "error":
			return nil, fmt.Errorf("audit failed: %s", st.Detail)
		}
	}
	return nil, fmt.Errorf("audit did not finish in time")
}

type Witness struct {
	Present     bool     `json:"present"`
	Witnessed   int      `json:"witnessed"`
	Total       int      `json:"total"`
	MaxDelaySec *float64 `json:"max_delay_sec"`
	Late        int      `json:"late"`
}

func (c *Client) VerifySession(path string) (*Witness, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := addFilePart(w, "file", path); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	status, body, err := c.postForm("/api/verify-session", buf.Bytes(), w.FormDataContentType())
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("server error %d: %s", status, strings.TrimSpace(string(body)))
	}
	var res struct {
		Witness *Witness `json:"witness"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, err
	}
	if res.Witness == nil {
		return &Witness{}, nil
	}
	return res.Witness, nil
}

func (c *Client) postForm(path string, body []byte, contentType string) (int, []byte, error) {
	req, err := http.NewRequest("POST", c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("server unreachable: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, data, err
}
