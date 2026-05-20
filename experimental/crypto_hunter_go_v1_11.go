package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var bip39Lengths = []int{24, 12}

var textExtensions = setOf(
	".txt", ".log", ".cfg", ".conf", ".ini", ".json", ".csv", ".rtf",
	".xml", ".html", ".htm", ".md", ".bak", ".old", ".dat", ".desktop",
	".ldb", ".sqlite", ".db",
)

var walletFileHints = setOf(
	// Strong, specific wallet/seed files.
	// Deliberately exclude generic names such as "keystore", "keys", "login.json", or "logins.json".
	"wallet.dat",
	"default_wallet",
	"seed.txt",
	"mnemonic.txt",
	"recovery.txt",
	"privatekey.txt",
	"private_key.txt",
	"wallet.aes.json",
	"electrum.dat",
)

var knownCryptoDirNames = setOf(
	// Strong app/wallet directories.
	// Deliberately exclude generic directory names such as "wallets" and "keystore".
	"bitcoin",
	"bitcoin core",
	"electrum",
	"exodus",
	"atomic",
	"wasabi",
	"wasabi wallet",
	"sparrow",
	"ledger live",
	"trezor",
	"trezor suite",
	"ethereum",
	"monero",
	"litecoin",
	"dogecoin",
	"metamask",
	"phantom",
	"trust wallet",
	"trustwallet",
	"rabby",
	"rabby wallet",
	"keplr",
	"backpack",
	"solflare",
	"tonkeeper",
	"cardano",
	"ada",
	"cosmos",
	"atom",
	"celestia",
	"tia",
	"injective",
	"inj",
	"solana",
	"sol",
	"tron",
	"trx",
	"ripple",
	"xrp",
)

var cryptoKeywords = setOf(
	"bitcoin", "btc", "ethereum", "eth", "monero", "xmr", "litecoin", "ltc",
	"dogecoin", "doge", "wallet", "seed", "mnemonic", "recovery",
	"privatekey", "private_key", "keystore", "electrum", "exodus", "atomic",
	"wasabi", "sparrow", "ledger", "trezor", "metamask", "phantom",
	"binance", "coinbase", "kraken", "bittrex", "poloniex", "bitstamp",
	"kucoin", "firi", "miraiex", "blockchain", "localbitcoins",
	"cardano", "ada", "cosmos", "atom", "celestia", "tia", "injective", "inj",
	"solana", "sol", "solflare", "backpack", "trust wallet", "trustwallet",
	"rabby", "rabby wallet", "keplr", "tonkeeper", "tron", "trx", "ripple", "xrp",
)

var strongFilenameTokens = setOf(
	"bitcoin", "btc", "electrum", "exodus", "atomic", "wasabi", "sparrow",
	"ledger", "trezor", "metamask", "phantom", "monero", "xmr", "litecoin", "ltc",
	"dogecoin", "doge", "wallet", "wallets",
	"cardano", "ada", "cosmos", "celestia", "injective", "inj", "solana", "sol",
	"trustwallet", "trust", "rabby", "keplr", "backpack", "solflare", "tonkeeper",
	"tron", "trx", "ripple", "xrp",
)

var secretFilenameTokens = setOf(
	"seed", "seedphrase", "mnemonic", "mnemonicphrase", "recovery",
	"recoveryphrase", "privatekey", "private", "privkey",
)

var fileHitFalsePositiveTerms = setOf(
	// Common technical/dev hits that are usually not crypto wallets.
	"ethernet", "dhcp", "adapter", "host-only", "virtualbox",
	"debug.keystore", "androiddebugkey", "debug",
	"dataset", "generate", "generated", "reference", "references",
	"foundry", "agent", "eval", "sample", "example", "test", "mock",
)

var noisyDirs = setOf(
	// Skipped by default to reduce false positives and noise.
	// Use --include-noisy if you want to include them.
	".virtualbox", ".android", ".agents", ".cache", ".gradle", ".m2",
	"node_modules", ".git", "__pycache__", "target", "build", "dist",
	".vscode", ".idea", ".cursor", ".nuget", "vendor", "packages",
	"venv", ".venv", "site-packages", "go", "pkg", "cache",
	// Browser extension source trees are very noisy (localized strings, bundled code).
	// Wallet state is usually under Local Extension Settings / IndexedDB, not Extensions.
	"extensions", "_locales",
)

var excludedDirs = setOf(
	"$recycle.bin",
	"windows",
	"program files",
	"program files (x86)",
	"system volume information",
)

var browserDBNames = setOf(
	"history",
	"places.sqlite",
	"logins.json",
	"login data",
	"web data",
)

var (
	btcRegex              = regexp.MustCompile(`(?i)\b(bc1[ac-hj-np-z02-9]{25,90}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b`)
	ethRegex              = regexp.MustCompile(`\b(0x[a-fA-F0-9]{40})\b`)
	wifRegex              = regexp.MustCompile(`\b([5KL][1-9A-HJ-NP-Za-km-z]{50,51})\b`)
	rawPrivateKeyRegex    = regexp.MustCompile(`(?i)\b(?:0x)?([a-f0-9]{64})\b`)
	bech32ChainRegex      = regexp.MustCompile(`(?i)\b((?:addr|cosmos|celestia|inj|osmo|juno|akash|secret|terra|sei|dydx)1[ac-hj-np-z02-9]{20,90})\b`)
	moneroRegex           = regexp.MustCompile(`(?i)\b([48][1-9A-HJ-NP-Za-km-z]{94})\b`)
	tronRegex             = regexp.MustCompile(`\b(T[1-9A-HJ-NP-Za-km-z]{33})\b`)
	xrpRegex              = regexp.MustCompile(`\b(r[1-9A-HJ-NP-Za-km-z]{24,34})\b`)
	solanaAddressRegex    = regexp.MustCompile(`\b([1-9A-HJ-NP-Za-km-z]{32,44})\b`)
	solanaPrivateKeyRegex = regexp.MustCompile(`\b([1-9A-HJ-NP-Za-km-z]{80,90})\b`)
	wordRegex             = regexp.MustCompile(`(?i)\b[a-z]{3,12}\b`)
)

const appVersion = "v1.11"

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
const xrpBase58Alphabet = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
const bip39EnglishURL = "https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt"
const secp256k1NHex = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"

// Optional: you can embed the BIP-39 wordlist by replacing the empty string
// with the contents of english.txt, or by using Go embed in a separate file setup.
// This variable is empty by default, so the source can compile without english.txt.
const embeddedBIP39English = ""

// ============================================================
// PROGRESS
// ============================================================

type Progress struct {
	enabled bool
	scanned atomic.Int64
	queued  atomic.Int64
	hits    atomic.Int64
	done    chan struct{}
	once    sync.Once
	mu      sync.Mutex
	lastLen int
}

func NewProgress(enabled bool) *Progress {
	return &Progress{
		enabled: enabled,
		done:    make(chan struct{}),
	}
}

func (p *Progress) Start() {
	if p == nil || !p.enabled {
		return
	}

	ticker := time.NewTicker(500 * time.Millisecond)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				p.render(false)
			case <-p.done:
				p.render(true)
				return
			}
		}
	}()
}

func (p *Progress) Stop() {
	if p == nil || !p.enabled {
		return
	}
	p.once.Do(func() { close(p.done) })
}

func (p *Progress) IncQueued() {
	if p != nil && p.enabled {
		p.queued.Add(1)
	}
}

func (p *Progress) IncScanned() {
	if p != nil && p.enabled {
		p.scanned.Add(1)
	}
}

func (p *Progress) IncHits(n int64) {
	if p != nil && p.enabled && n > 0 {
		p.hits.Add(n)
	}
}

func (p *Progress) ClearLine() {
	if p == nil || !p.enabled {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lastLen > 0 {
		fmt.Printf("\r%s\r", strings.Repeat(" ", p.lastLen))
		p.lastLen = 0
	}
}

func (p *Progress) render(final bool) {
	if p == nil || !p.enabled {
		return
	}
	msg := fmt.Sprintf("[*] Progress: scanned %d/%d queued files | findings %d",
		p.scanned.Load(), p.queued.Load(), p.hits.Load())
	if final {
		msg += " | done"
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	padding := ""
	if p.lastLen > len(msg) {
		padding = strings.Repeat(" ", p.lastLen-len(msg))
	}
	fmt.Printf("\r%s%s", msg, padding)
	p.lastLen = len(msg)
	if final {
		fmt.Println()
		p.lastLen = 0
	}
}

// ============================================================
// REPORTING
// ============================================================

type JSONFinding struct {
	Kind        string            `json:"kind"`
	Chain       string            `json:"chain,omitempty"`
	Subtype     string            `json:"subtype,omitempty"`
	Path        string            `json:"path"`
	Value       string            `json:"value,omitempty"`
	MaskedValue string            `json:"masked_value,omitempty"`
	ValueSHA256 string            `json:"value_sha256,omitempty"`
	Sensitive   bool              `json:"sensitive"`
	Revealed    bool              `json:"revealed"`
	Validated   bool              `json:"validated"`
	Validation  string            `json:"validation,omitempty"`
	Confidence  string            `json:"confidence"`
	Reason      string            `json:"reason,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

type JSONReport struct {
	Tool        string         `json:"tool"`
	Version     string         `json:"version"`
	GeneratedAt string         `json:"generated_at"`
	Options     map[string]any `json:"options"`
	Paths       []string       `json:"paths"`
	Findings    []JSONFinding  `json:"findings"`
	Summary     map[string]int `json:"summary"`
}

type Reporter struct {
	file     *os.File
	mu       sync.Mutex
	findings []JSONFinding
	progress *Progress
}

func NewReporter(path string) (*Reporter, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return &Reporter{}, nil
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	return &Reporter{file: f}, nil
}

func (r *Reporter) Close() error {
	if r.file == nil {
		return nil
	}
	return r.file.Close()
}

func (r *Reporter) SetProgress(p *Progress) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.progress = p
}

func (r *Reporter) Emit(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	r.mu.Lock()
	defer r.mu.Unlock()
	fmt.Println(line)
	if r.file != nil {
		_, _ = r.file.WriteString(line + "\n")
	}
}

func (r *Reporter) AddFinding(f JSONFinding) {
	r.mu.Lock()
	r.findings = append(r.findings, f)
	p := r.progress
	r.mu.Unlock()
	if p != nil {
		p.IncHits(1)
	}
}

func (r *Reporter) FindingCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.findings)
}

func (r *Reporter) SaveJSON(path string, args Args) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	r.mu.Lock()
	findings := append([]JSONFinding(nil), r.findings...)
	r.mu.Unlock()

	summary := map[string]int{}
	for _, f := range findings {
		if f.Chain != "" {
			summary["chain:"+strings.ToLower(f.Chain)]++
		}
		if f.Kind != "" {
			summary["kind:"+strings.ToLower(f.Kind)]++
		}
		if f.Confidence != "" {
			summary["confidence:"+strings.ToLower(f.Confidence)]++
		}
	}

	report := JSONReport{
		Tool:        "crypto_hunter_go",
		Version:     appVersion,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Options: map[string]any{
			"scan_seeds":      args.ScanSeeds,
			"reveal_seeds":    args.RevealSeeds,
			"include_system":  args.IncludeSystem,
			"include_noisy":   args.IncludeNoisy,
			"broad":           args.BroadMode,
			"show_eth":        args.ShowETH,
			"show_browser_db": args.ShowBrowserDB,
			"scan_browser_db": args.ScanBrowserDB,
			"no_network":      args.NoNetwork,
			"no_progress":     args.NoProgress,
			"max_file_mb":     args.MaxFileMB,
			"workers":         args.Workers,
		},
		Paths:    args.Paths,
		Findings: findings,
		Summary:  summary,
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0644)
}

func setOf(values ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(values))
	for _, v := range values {
		m[strings.ToLower(v)] = struct{}{}
	}
	return m
}

func hasSet(m map[string]struct{}, key string) bool {
	_, ok := m[strings.ToLower(key)]
	return ok
}

func maskSecret(s string) string {
	left, right := 6, 6
	if len(s) <= left+right {
		return strings.Repeat("*", len(s))
	}
	return fmt.Sprintf("%s...%s (%d chars)", s[:left], s[len(s)-right:], len(s))
}

func maskSeed(words []string) string {
	if len(words) < 4 {
		return strings.Join(words, " ")
	}
	return fmt.Sprintf("%s %s ... %s %s (%d words)", words[0], words[1], words[len(words)-2], words[len(words)-1], len(words))
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", sum[:])
}

func makeFinding(kind, chain, subtype, path, value string, sensitive bool, revealed bool, validated bool, validation string, confidence string, reason string, metadata map[string]string) JSONFinding {
	f := JSONFinding{
		Kind:       kind,
		Chain:      chain,
		Subtype:    subtype,
		Path:       path,
		Sensitive:  sensitive,
		Revealed:   revealed,
		Validated:  validated,
		Validation: validation,
		Confidence: confidence,
		Reason:     reason,
		Metadata:   metadata,
	}
	if value != "" {
		f.ValueSHA256 = sha256HexString(value)
		if sensitive && !revealed {
			f.MaskedValue = maskSecret(value)
		} else {
			f.Value = value
		}
	}
	return f
}

func extensionLower(path string) string {
	return strings.ToLower(filepath.Ext(path))
}

func fileNameLower(path string) string {
	return strings.ToLower(filepath.Base(path))
}

func samePath(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return false
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA == nil && errB == nil {
		return strings.EqualFold(filepath.Clean(absA), filepath.Clean(absB))
	}
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func shouldScanContent(path string, scanBrowserDB bool) bool {
	name := fileNameLower(path)
	if hasSet(browserDBNames, name) {
		return scanBrowserDB
	}
	return hasSet(textExtensions, extensionLower(path))
}

func pathPartsLower(path string) []string {
	parts := strings.FieldsFunc(strings.ToLower(path), func(r rune) bool {
		return r == '\\' || r == '/'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func hasPathPart(path string, names map[string]struct{}) bool {
	for _, part := range pathPartsLower(path) {
		if hasSet(names, part) {
			return true
		}
	}
	return false
}

func splitNameTokens(name string) []string {
	name = strings.ToLower(name)
	return strings.FieldsFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	})
}

func hasSeparatedToken(name, token string) bool {
	token = strings.ToLower(token)
	for _, part := range splitNameTokens(name) {
		if part == token {
			return true
		}
	}
	return false
}

func hasFalsePositiveFileHitContext(path string) bool {
	name := fileNameLower(path)
	full := strings.ToLower(path)

	for term := range fileHitFalsePositiveTerms {
		if strings.Contains(name, term) || strings.Contains(full, string(filepath.Separator)+term+string(filepath.Separator)) {
			return true
		}
	}

	// Specifically: "eth" must never be treated as Ethereum when it appears inside Ethernet.
	if strings.Contains(name, "ethernet") {
		return true
	}

	return false
}

func isUnderKnownCryptoDir(path string) bool {
	for _, part := range pathPartsLower(path) {
		if hasSet(knownCryptoDirNames, part) {
			return true
		}
	}
	return false
}

func looksLikeSecretFilename(path string) bool {
	name := fileNameLower(path)
	stem := strings.TrimSuffix(name, extensionLower(path))
	tokens := splitNameTokens(stem)
	if len(tokens) == 0 || len(tokens) > 5 {
		return false
	}

	joined := strings.Join(tokens, "")
	if hasSet(secretFilenameTokens, joined) {
		return true
	}

	hasSecret := false
	hasPhraseOrBackup := false
	for _, t := range tokens {
		if hasSet(secretFilenameTokens, t) {
			hasSecret = true
		}
		if t == "phrase" || t == "words" || t == "backup" || t == "wallet" || t == "key" || t == "keys" {
			hasPhraseOrBackup = true
		}
	}

	// Examples that should match: seed-phrase.txt, recovery_backup.txt,
	// mnemonic_words.md, private_key.txt.
	return hasSecret && hasPhraseOrBackup
}

func isLikelyCryptoPath(path string) bool {
	full := strings.ToLower(path)
	name := fileNameLower(path)

	if hasSet(walletFileHints, name) {
		return true
	}
	if looksLikeSecretFilename(path) && !hasFalsePositiveFileHitContext(path) {
		return true
	}

	for _, part := range pathPartsLower(path) {
		if hasSet(knownCryptoDirNames, part) {
			return true
		}
	}

	// Common wallet installation/data paths on Windows.
	markers := []string{
		`\appdata\roaming\bitcoin`, `\appdata\roaming\electrum`,
		`\appdata\roaming\exodus`, `\appdata\roaming\wasabi`,
		`\appdata\roaming\sparrow`, `\appdata\roaming\atomic`,
		`\appdata\local\ledger live`, `\appdata\roaming\monero`,
		`\appdata\roaming\phantom`, `\appdata\roaming\solflare`,
		`\appdata\roaming\backpack`, `\appdata\roaming\keplr`,
		`\appdata\roaming\rabby`, `\appdata\roaming\trust wallet`,
		`\appdata\roaming\tonkeeper`, `\appdata\roaming\cardano`,
		`\appdata\roaming\tron`, `\appdata\roaming\xrp`,
	}
	for _, marker := range markers {
		if strings.Contains(full, marker) {
			return true
		}
	}

	return false
}

func looksInterestingFilename(path string, broadMode bool) bool {
	name := fileNameLower(path)

	// Exact, strong filenames are always reported.
	if hasSet(walletFileHints, name) {
		return true
	}

	if hasFalsePositiveFileHitContext(path) {
		return false
	}

	// Backup/seed/mnemonic names that actually look like secrets.
	if looksLikeSecretFilename(path) {
		return true
	}

	// Generic files such as keystore/keys are only interesting in broad mode
	// or inside a known crypto directory. This avoids Android/debug.keystore.
	if name == "keystore" || name == "keys" {
		return broadMode && isUnderKnownCryptoDir(path)
	}

	// Broad mode: also show weaker filenames such as electrum-notes.txt, old-wallet.json, etc.
	if broadMode {
		for token := range strongFilenameTokens {
			if hasSeparatedToken(name, token) {
				return true
			}
		}
	}

	return false
}

// ============================================================
// BIP-39
// ============================================================

func parseBIP39Wordlist(raw string) map[string]int {
	wordToIndex := make(map[string]int, 2048)
	scanner := bufio.NewScanner(strings.NewReader(raw))
	index := 0
	for scanner.Scan() {
		word := strings.TrimSpace(strings.ToLower(scanner.Text()))
		if word == "" {
			continue
		}
		wordToIndex[word] = index
		index++
	}
	return wordToIndex
}

func reportBIP39Status(source string, wordToIndex map[string]int, r *Reporter) {
	if len(wordToIndex) == 2048 {
		r.Emit("[*] Loaded BIP-39 wordlist from %s", source)
	} else if len(wordToIndex) > 0 {
		r.Emit("[!] BIP-39 wordlist from %s has %d words; expected 2048. Seed scanning may be inaccurate.", source, len(wordToIndex))
	} else {
		r.Emit("[!] BIP-39 wordlist from %s was empty or invalid.", source)
	}
}

func downloadText(url string) (string, error) {
	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func loadBIP39Wordlist(path string, noNetwork bool, r *Reporter) map[string]int {
	// 1) Try the local file first.
	if strings.TrimSpace(path) != "" {
		if data, err := os.ReadFile(path); err == nil {
			wordToIndex := parseBIP39Wordlist(string(data))
			reportBIP39Status(path, wordToIndex, r)
			if len(wordToIndex) == 2048 {
				return wordToIndex
			}
		} else {
			r.Emit("[!] Local BIP-39 wordlist not found: %s", path)
		}
	}

	// 2) Try the embedded wordlist if embeddedBIP39English is populated.
	if strings.TrimSpace(embeddedBIP39English) != "" {
		wordToIndex := parseBIP39Wordlist(embeddedBIP39English)
		reportBIP39Status("embedded wordlist", wordToIndex, r)
		if len(wordToIndex) == 2048 {
			return wordToIndex
		}
	}

	// 3) Download from the network if allowed.
	if !noNetwork {
		r.Emit("[*] Downloading BIP-39 english.txt from GitHub because the local file is missing...")
		if raw, err := downloadText(bip39EnglishURL); err == nil {
			wordToIndex := parseBIP39Wordlist(raw)
			reportBIP39Status("GitHub", wordToIndex, r)

			// Cache to a local file for later offline runs.
			if len(wordToIndex) == 2048 && strings.TrimSpace(path) != "" {
				if err := os.WriteFile(path, []byte(raw), 0644); err == nil {
					r.Emit("[*] Saved BIP-39 wordlist locally: %s", path)
				}
			}

			if len(wordToIndex) == 2048 {
				return wordToIndex
			}
		} else {
			r.Emit("[!] Could not download BIP-39 wordlist: %v", err)
		}
	} else {
		r.Emit("[*] --no-network is enabled. Skipping BIP-39 wordlist download.")
	}

	r.Emit("[!] Seed phrase scanning is disabled. Add english.txt to the same folder, embed the wordlist, or run without --no-network.")
	return map[string]int{}
}

func elevenBitString(value int) string {
	return fmt.Sprintf("%011b", value)
}

func bitsToBytes(bits string) []byte {
	byteCount := len(bits) / 8
	out := make([]byte, byteCount)
	for i := 0; i < byteCount; i++ {
		var v byte
		for j := 0; j < 8; j++ {
			v <<= 1
			if bits[i*8+j] == '1' {
				v |= 1
			}
		}
		out[i] = v
	}
	return out
}

func bytesToBits(data []byte) string {
	var b strings.Builder
	b.Grow(len(data) * 8)
	for _, by := range data {
		for i := 7; i >= 0; i-- {
			if (by>>i)&1 == 1 {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
	}
	return b.String()
}

func bip39ChecksumValid(candidate []string, wordToIndex map[string]int) bool {
	wordCount := len(candidate)
	validLen := false
	for _, n := range bip39Lengths {
		if n == wordCount {
			validLen = true
			break
		}
	}
	if !validLen {
		return false
	}

	var bits strings.Builder
	bits.Grow(wordCount * 11)
	for _, word := range candidate {
		idx, ok := wordToIndex[word]
		if !ok {
			return false
		}
		bits.WriteString(elevenBitString(idx))
	}

	allBits := bits.String()
	checksumLen := wordCount / 3
	entropyLen := len(allBits) - checksumLen

	entropyBits := allBits[:entropyLen]
	checksumBits := allBits[entropyLen:]

	entropyBytes := bitsToBytes(entropyBits)
	hash := sha256.Sum256(entropyBytes)
	hashBits := bytesToBits(hash[:])

	return checksumBits == hashBits[:checksumLen]
}

type wordToken struct {
	Word  string
	Start int
	End   int
}

func extractWordTokens(text string) []wordToken {
	matches := wordRegex.FindAllStringIndex(text, -1)
	tokens := make([]wordToken, 0, len(matches))
	for _, m := range matches {
		if len(m) != 2 {
			continue
		}
		tokens = append(tokens, wordToken{
			Word:  strings.ToLower(text[m[0]:m[1]]),
			Start: m[0],
			End:   m[1],
		})
	}
	return tokens
}

func compactSeedCandidate(text string, tokens []wordToken) bool {
	if len(tokens) != 12 && len(tokens) != 24 {
		return false
	}

	// A seed phrase should be an actual contiguous phrase, not words gathered from
	// different sections/locations in the file. Spaces, punctuation, and numbering
	// such as "1. word 2. word" are allowed, but large gaps or blank lines are not.
	lineBreaks := 0
	for i := 0; i+1 < len(tokens); i++ {
		gap := text[tokens[i].End:tokens[i+1].Start]
		if len(gap) > 24 {
			return false
		}
		if strings.Contains(gap, "\n\n") || strings.Contains(gap, "\r\n\r\n") {
			return false
		}
		lineBreaks += strings.Count(gap, "\n")
		if strings.ContainsAny(gap, "{}[]<>/\\|=") {
			return false
		}
	}

	// This removes many false positives from wordlists and dataset files where each word
	// is on its own line. One or a few line breaks are fine, but not almost all of them.
	if lineBreaks >= len(tokens)/2 {
		return false
	}

	phraseStart := tokens[0].Start
	phraseEnd := tokens[len(tokens)-1].End
	if phraseEnd <= phraseStart {
		return false
	}

	phraseLen := phraseEnd - phraseStart
	// A normal 12/24-word seed phrase is compact. If the text between the first and last
	// word is very long, it is probably not an actual phrase.
	if len(tokens) == 12 && phraseLen > 220 {
		return false
	}
	if len(tokens) == 24 && phraseLen > 440 {
		return false
	}

	return true
}

func isProbablyBIP39WordlistFile(path string, text string, wordToIndex map[string]int) bool {
	name := fileNameLower(path)
	if name != "english.txt" && name != "bip39.txt" && name != "bip39_english.txt" {
		return false
	}

	tokens := extractWordTokens(text)
	if len(tokens) < 1500 {
		return false
	}

	bip39Count := 0
	for _, t := range tokens {
		if _, ok := wordToIndex[t.Word]; ok {
			bip39Count++
		}
	}
	return bip39Count >= 1500
}

func findBIP39Seeds(path string, text string, wordToIndex map[string]int, reveal bool, maxHits int) []string {
	if len(wordToIndex) == 0 {
		return nil
	}

	if isProbablyBIP39WordlistFile(path, text, wordToIndex) {
		return nil
	}

	tokens := extractWordTokens(text)
	seen := make(map[string]struct{})
	hits := []string{}

	for _, size := range bip39Lengths {
		if len(tokens) < size {
			continue
		}
		for i := 0; i+size <= len(tokens); i++ {
			window := tokens[i : i+size]
			if !compactSeedCandidate(text, window) {
				continue
			}

			candidate := make([]string, 0, size)
			allBIP39 := true
			for _, tok := range window {
				if _, ok := wordToIndex[tok.Word]; !ok {
					allBIP39 = false
					break
				}
				candidate = append(candidate, tok.Word)
			}
			if !allBIP39 {
				continue
			}

			joined := strings.Join(candidate, " ")
			if _, ok := seen[joined]; ok {
				continue
			}

			if bip39ChecksumValid(candidate, wordToIndex) {
				seen[joined] = struct{}{}
				if reveal {
					hits = append(hits, joined)
				} else {
					hits = append(hits, maskSeed(candidate))
				}
				if len(hits) >= maxHits {
					return hits
				}
			}
		}
	}

	return hits
}

// ============================================================
// BASE58 / BITCOIN / BECH32
// ============================================================

func base58Decode(s string) []byte {
	return base58DecodeAlphabet(s, base58Alphabet)
}

func base58DecodeAlphabet(s string, alphabet string) []byte {
	num := big.NewInt(0)
	base := big.NewInt(58)

	for _, r := range s {
		idx := strings.IndexRune(alphabet, r)
		if idx < 0 {
			return nil
		}
		num.Mul(num, base)
		num.Add(num, big.NewInt(int64(idx)))
	}

	raw := num.Bytes()
	leadingZeros := 0
	for leadingZeros < len(s) && s[leadingZeros] == alphabet[0] {
		leadingZeros++
	}

	out := make([]byte, leadingZeros+len(raw))
	copy(out[leadingZeros:], raw)
	return out
}

func doubleSHA256(data []byte) []byte {
	first := sha256.Sum256(data)
	second := sha256.Sum256(first[:])
	return second[:]
}

func base58CheckPayload(s string) []byte {
	return base58CheckPayloadWithAlphabet(s, base58Alphabet)
}

func base58CheckPayloadWithAlphabet(s string, alphabet string) []byte {
	raw := base58DecodeAlphabet(s, alphabet)
	if len(raw) < 5 {
		return nil
	}
	payload := raw[:len(raw)-4]
	checksum := raw[len(raw)-4:]
	expected := doubleSHA256(payload)[:4]
	if !equalBytes(checksum, expected) {
		return nil
	}
	return payload
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func isValidLegacyBTCAddress(addr string) bool {
	payload := base58CheckPayload(addr)
	if len(payload) == 0 {
		return false
	}
	version := payload[0]
	return version == 0x00 || version == 0x05
}

func isValidWIFPrivateKey(wif string) bool {
	payload := base58CheckPayload(wif)
	if len(payload) == 0 {
		return false
	}
	if payload[0] != 0x80 {
		return false
	}
	// Uncompressed WIF: 1 byte prefix + 32 byte key.
	if len(payload) == 33 {
		return true
	}
	// Compressed WIF: 1 byte prefix + 32 byte key + 0x01.
	return len(payload) == 34 && payload[len(payload)-1] == 0x01
}

func bech32HRPExpand(hrp string) []int {
	out := make([]int, 0, len(hrp)*2+1)
	for _, r := range hrp {
		out = append(out, int(r)>>5)
	}
	out = append(out, 0)
	for _, r := range hrp {
		out = append(out, int(r)&31)
	}
	return out
}

func bech32Polymod(values []int) int {
	generators := []int{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := 1
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ v
		for i := 0; i < 5; i++ {
			if ((top >> i) & 1) == 1 {
				chk ^= generators[i]
			}
		}
	}
	return chk
}

func bech32Decode(bech string) (hrp string, data []int, spec string, ok bool) {
	if bech == "" {
		return "", nil, "", false
	}
	if strings.ToLower(bech) != bech && strings.ToUpper(bech) != bech {
		return "", nil, "", false
	}
	bech = strings.ToLower(bech)

	for _, r := range bech {
		if r < 33 || r > 126 {
			return "", nil, "", false
		}
	}

	pos := strings.LastIndex(bech, "1")
	if pos < 1 || pos+7 > len(bech) || len(bech) > 90 {
		return "", nil, "", false
	}

	hrp = bech[:pos]
	dataPart := bech[pos+1:]
	values := make([]int, 0, len(dataPart))
	for _, r := range dataPart {
		idx := strings.IndexRune(bech32Charset, r)
		if idx < 0 {
			return "", nil, "", false
		}
		values = append(values, idx)
	}

	checkValues := append(bech32HRPExpand(hrp), values...)
	check := bech32Polymod(checkValues)
	if check == 1 {
		spec = "bech32"
	} else if check == 0x2bc830a3 {
		spec = "bech32m"
	} else {
		return "", nil, "", false
	}

	return hrp, values[:len(values)-6], spec, true
}

func convertBits(data []int, fromBits, toBits int, pad bool) ([]int, bool) {
	acc := 0
	bits := 0
	ret := []int{}
	maxv := (1 << toBits) - 1
	maxAcc := (1 << (fromBits + toBits - 1)) - 1

	for _, value := range data {
		if value < 0 || (value>>fromBits) != 0 {
			return nil, false
		}
		acc = ((acc << fromBits) | value) & maxAcc
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			ret = append(ret, (acc>>bits)&maxv)
		}
	}

	if pad {
		if bits > 0 {
			ret = append(ret, (acc<<(toBits-bits))&maxv)
		}
	} else {
		if bits >= fromBits {
			return nil, false
		}
		if ((acc << (toBits - bits)) & maxv) != 0 {
			return nil, false
		}
	}

	return ret, true
}

func isValidBech32BTCAddress(addr string) bool {
	hrp, data, spec, ok := bech32Decode(addr)
	if !ok || hrp != "bc" || len(data) == 0 {
		return false
	}
	witnessVersion := data[0]
	if witnessVersion > 16 {
		return false
	}
	program, ok := convertBits(data[1:], 5, 8, false)
	if !ok || len(program) < 2 || len(program) > 40 {
		return false
	}
	if witnessVersion == 0 {
		return spec == "bech32" && (len(program) == 20 || len(program) == 32)
	}
	return spec == "bech32m"
}

func isValidBTCAddress(addr string) bool {
	addr = strings.TrimSpace(addr)
	if strings.HasPrefix(strings.ToLower(addr), "bc1") {
		return isValidBech32BTCAddress(addr)
	}
	if strings.HasPrefix(addr, "1") || strings.HasPrefix(addr, "3") {
		return isValidLegacyBTCAddress(addr)
	}
	return false
}

var allowedBech32ChainHRPs = setOf(
	"addr",     // Cardano
	"cosmos",   // Cosmos Hub
	"celestia", // Celestia
	"inj",      // Injective
	"osmo",     // Osmosis
	"juno",     // Juno
	"akash",    // Akash
	"secret",   // Secret Network
	"terra",    // Terra-derived addresses
	"sei",      // Sei
	"dydx",     // dYdX Chain
)

func classifyBech32ChainAddress(addr string) (label string, ok bool) {
	hrp, data, _, valid := bech32Decode(addr)
	if !valid || !hasSet(allowedBech32ChainHRPs, hrp) || len(data) < 20 {
		return "", false
	}

	switch hrp {
	case "addr":
		return "Cardano", true
	case "cosmos":
		return "Cosmos", true
	case "celestia":
		return "Celestia", true
	case "inj":
		return "Injective", true
	case "osmo":
		return "Osmosis", true
	case "juno":
		return "Juno", true
	case "akash":
		return "Akash", true
	case "secret":
		return "Secret Network", true
	case "terra":
		return "Terra", true
	case "sei":
		return "Sei", true
	case "dydx":
		return "dYdX Chain", true
	default:
		return hrp, true
	}
}

func isValidTronAddress(addr string) bool {
	payload := base58CheckPayload(addr)
	// Tron addresses are Base58Check encoded: 0x41 + 20-byte account id.
	return len(payload) == 21 && payload[0] == 0x41
}

func isValidXRPClassicAddress(addr string) bool {
	payload := base58CheckPayloadWithAlphabet(addr, xrpBase58Alphabet)
	// XRP classic account addresses are Base58Check encoded with Ripple's alphabet:
	// 0x00 + 20-byte account id.
	return len(payload) == 21 && payload[0] == 0x00
}

func isLikelyMoneroAddress(addr string) bool {
	// Full Monero Base58 checksum validation is intentionally not implemented here.
	// The format is still distinctive enough for reporting when context is present:
	// 95 Base58 characters, starting with 4 or 8.
	if len(addr) != 95 || (addr[0] != '4' && addr[0] != '8') {
		return false
	}
	for _, r := range addr {
		if !strings.ContainsRune(base58Alphabet, r) {
			return false
		}
	}
	return true
}

func isValidSolanaAddress(addr string) bool {
	decoded := base58Decode(addr)
	return len(decoded) == 32
}

func isValidSolanaPrivateKeyBase58(value string) bool {
	decoded := base58Decode(value)
	// Common exported Solana secret keys are 64 bytes: 32-byte private scalar + 32-byte public key.
	return len(decoded) == 64
}

func looksLikeCamelCaseIdentifier(s string) bool {
	if len(s) < 16 {
		return false
	}
	hasLower := false
	hasUpper := false
	hasDigit := false
	transitions := 0
	prevLower := false
	for _, r := range s {
		if r >= '0' && r <= '9' {
			hasDigit = true
			prevLower = false
			continue
		}
		isLower := r >= 'a' && r <= 'z'
		isUpper := r >= 'A' && r <= 'Z'
		if isLower {
			hasLower = true
		}
		if isUpper {
			hasUpper = true
			if prevLower {
				transitions++
			}
		}
		prevLower = isLower
	}

	// Solana public keys are random Base58. A long mixed-case, no-digit string
	// with camelCase transitions is much more likely to be a code/i18n identifier,
	// e.g. stateCorruptionCopyAndRestoreBeforeRecovery.
	return hasLower && hasUpper && !hasDigit && transitions >= 1
}

func isLikelySolanaPublicKeyCandidate(addr string) bool {
	if !isValidSolanaAddress(addr) {
		return false
	}
	if looksLikeCamelCaseIdentifier(addr) {
		return false
	}
	return true
}

// ============================================================
// SCANNING
// ============================================================

func sortedKeys(m map[string]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func emitLimited(r *Reporter, values []string, limit int, mapper func(string) string) {
	for i, v := range values {
		if i >= limit {
			r.Emit("    ... %d more hits hidden", len(values)-limit)
			return
		}
		if mapper != nil {
			r.Emit("    %s", mapper(v))
		} else {
			r.Emit("    %s", v)
		}
	}
}

func containsToken(text, token string) bool {
	token = regexp.QuoteMeta(strings.ToLower(token))
	re := regexp.MustCompile(`(^|[^a-z0-9])` + token + `([^a-z0-9]|$)`)
	return re.MatchString(strings.ToLower(text))
}

func hasNearbyContext(text string, start, end int, terms []string) bool {
	if start < 0 {
		start = 0
	}
	if end > len(text) {
		end = len(text)
	}
	from := start - 120
	if from < 0 {
		from = 0
	}
	to := end + 120
	if to > len(text) {
		to = len(text)
	}
	window := strings.ToLower(text[from:to])
	for _, term := range terms {
		term = strings.ToLower(term)
		if strings.Contains(term, " ") {
			if strings.Contains(window, term) {
				return true
			}
			continue
		}
		if containsToken(window, term) {
			return true
		}
	}
	return false
}

var btcContextTerms = []string{
	"bitcoin", "btc", "wallet", "address", "receive", "send", "electrum",
	"blockchain", "transaction", "txid", "private key", "wif",
}

var ethContextTerms = []string{
	"ethereum", "eth", "erc20", "erc-20", "metamask", "etherscan",
	"wallet", "address", "private key", "transaction", "txid",
}

var privateKeyContextTerms = []string{
	"private key", "privatekey", "privkey", "secret key", "wallet secret",
	"exported key", "export private", "raw private", "ethereum private",
	"bitcoin private", "btc private", "eth private", "metamask private",
	"recovery key", "sweep key", "import key",
}

var bech32ChainContextTerms = []string{
	"cardano", "ada", "cosmos", "atom", "celestia", "tia", "injective", "inj",
	"osmo", "osmosis", "juno", "akash", "secret network", "terra", "sei", "dydx",
	"keplr", "trust wallet", "address", "wallet", "receive", "send",
}

var solanaPublicContextTerms = []string{
	// Solana public keys have no checksum, so avoid accepting random Base58-looking
	// strings just because the path is crypto-related. Require explicit nearby context.
	"solana address", "sol address", "solana public key", "solana pubkey",
	"phantom address", "solflare address", "backpack address",
	"public key", "pubkey", "wallet address", "receive address",
	"recipient", "owner", "mint",
}

var solanaPrivateContextTerms = []string{
	"solana", "phantom", "solflare", "backpack", "trust wallet",
	"secretkey", "secret key", "private key", "keypair",
	"seed phrase", "recovery phrase", "exported key", "export private",
}

var moneroContextTerms = []string{
	"monero", "xmr", "subaddress", "sub-address", "wallet", "address",
	"receive", "send", "view key", "spend key",
}

var tronContextTerms = []string{
	"tron", "trx", "trc20", "trc-20", "usdt", "tether", "trust wallet",
	"address", "wallet", "receive", "send",
}

var xrpContextTerms = []string{
	"ripple", "xrp", "xrpl", "destination tag", "trust wallet",
	"address", "wallet", "receive", "send",
}

func isValidSecp256k1PrivateKey(hexKey string) bool {
	hexKey = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(hexKey)), "0x")
	if len(hexKey) != 64 {
		return false
	}
	key := new(big.Int)
	if _, ok := key.SetString(hexKey, 16); !ok {
		return false
	}
	if key.Sign() <= 0 {
		return false
	}
	order := new(big.Int)
	if _, ok := order.SetString(secp256k1NHex, 16); !ok {
		return false
	}
	return key.Cmp(order) < 0
}

type contentFindings struct {
	validBTC       map[string]struct{}
	ethHits        map[string]struct{}
	wifHits        map[string]struct{}
	rawPrivateHits map[string]struct{}
	bech32Chains   map[string]struct{}
	solanaHits     map[string]struct{}
	solPrivateHits map[string]struct{}
	moneroHits     map[string]struct{}
	tronHits       map[string]struct{}
	xrpHits        map[string]struct{}
	seedHits       map[string]struct{}
}

func newContentFindings() *contentFindings {
	return &contentFindings{
		validBTC:       map[string]struct{}{},
		ethHits:        map[string]struct{}{},
		wifHits:        map[string]struct{}{},
		rawPrivateHits: map[string]struct{}{},
		bech32Chains:   map[string]struct{}{},
		solanaHits:     map[string]struct{}{},
		solPrivateHits: map[string]struct{}{},
		moneroHits:     map[string]struct{}{},
		tronHits:       map[string]struct{}{},
		xrpHits:        map[string]struct{}{},
		seedHits:       map[string]struct{}{},
	}
}

func (f *contentFindings) empty() bool {
	return len(f.validBTC) == 0 && len(f.ethHits) == 0 && len(f.wifHits) == 0 &&
		len(f.rawPrivateHits) == 0 && len(f.bech32Chains) == 0 && len(f.solanaHits) == 0 &&
		len(f.solPrivateHits) == 0 && len(f.moneroHits) == 0 && len(f.tronHits) == 0 &&
		len(f.xrpHits) == 0 && len(f.seedHits) == 0
}

func scanTextIntoFindings(path string, text string, wordToIndex map[string]int, revealSeeds bool, scanSeeds bool, broadMode bool, showETH bool, findings *contentFindings) {
	cryptoPath := isLikelyCryptoPath(path)

	// 1) Private keys first. WIF has a checksum and can therefore be reported without extra text context.
	for _, m := range wifRegex.FindAllStringSubmatch(text, -1) {
		if len(m) >= 2 && isValidWIFPrivateKey(m[1]) {
			findings.wifHits[m[1]] = struct{}{}
		}
	}

	// Raw secp256k1 keys, typically BTC/ETH, are just 64 hex characters and otherwise create huge
	// numbers of false positives. Strong nearby context or a known crypto path is therefore required.
	for _, m := range rawPrivateKeyRegex.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 {
			key := text[m[2]:m[3]]
			if isValidSecp256k1PrivateKey(key) && (cryptoPath || hasNearbyContext(text, m[2], m[3], privateKeyContextTerms)) {
				findings.rawPrivateHits[key] = struct{}{}
			}
		}
	}

	// 2) Then valid BTC addresses.
	for _, m := range btcRegex.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 {
			addr := text[m[2]:m[3]]
			if isValidBTCAddress(addr) {
				if broadMode || cryptoPath || hasNearbyContext(text, m[2], m[3], btcContextTerms) {
					findings.validBTC[addr] = struct{}{}
				}
			}
		}
	}

	for _, m := range ethRegex.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 {
			addr := text[m[2]:m[3]]
			// 0x + 40 hex is often just a hash/id in dev files. Therefore ETH-format hits are not shown
			// in default mode unless the file or surrounding text has crypto context.
			if showETH || broadMode || cryptoPath || hasNearbyContext(text, m[2], m[3], ethContextTerms) {
				findings.ethHits[addr] = struct{}{}
			}
		}
	}

	// 3) Modern chain-specific address families. These are conservative by default:
	// checksum-based formats are validated, and noisy formats such as Solana still require context.
	for _, m := range bech32ChainRegex.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 {
			addr := text[m[2]:m[3]]
			if label, ok := classifyBech32ChainAddress(addr); ok {
				if broadMode || cryptoPath || hasNearbyContext(text, m[2], m[3], bech32ChainContextTerms) {
					findings.bech32Chains[label+": "+addr] = struct{}{}
				}
			}
		}
	}

	for _, m := range tronRegex.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 {
			addr := text[m[2]:m[3]]
			if isValidTronAddress(addr) && (broadMode || cryptoPath || hasNearbyContext(text, m[2], m[3], tronContextTerms)) {
				findings.tronHits[addr] = struct{}{}
			}
		}
	}

	for _, m := range xrpRegex.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 {
			addr := text[m[2]:m[3]]
			if isValidXRPClassicAddress(addr) && (broadMode || cryptoPath || hasNearbyContext(text, m[2], m[3], xrpContextTerms)) {
				findings.xrpHits[addr] = struct{}{}
			}
		}
	}

	for _, m := range moneroRegex.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 {
			addr := text[m[2]:m[3]]
			if isLikelyMoneroAddress(addr) && (broadMode || cryptoPath || hasNearbyContext(text, m[2], m[3], moneroContextTerms)) {
				findings.moneroHits[addr] = struct{}{}
			}
		}
	}

	for _, m := range solanaPrivateKeyRegex.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 {
			key := text[m[2]:m[3]]
			if isValidSolanaPrivateKeyBase58(key) && (cryptoPath || hasNearbyContext(text, m[2], m[3], solanaPrivateContextTerms)) {
				findings.solPrivateHits[key] = struct{}{}
			}
		}
	}

	for _, m := range solanaAddressRegex.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 {
			addr := text[m[2]:m[3]]
			if isLikelySolanaPublicKeyCandidate(addr) && hasNearbyContext(text, m[2], m[3], solanaPublicContextTerms) {
				findings.solanaHits[addr] = struct{}{}
			}
		}
	}

	if scanSeeds {
		seeds := findBIP39Seeds(path, text, wordToIndex, revealSeeds, 10)
		for _, seed := range seeds {
			findings.seedHits[seed] = struct{}{}
		}
	}
}

func emitContentFindings(path string, findings *contentFindings, r *Reporter) {
	if findings == nil || findings.empty() {
		return
	}

	if len(findings.wifHits) > 0 {
		r.Emit("[PRIVATE-KEY-BTC-WIF?] Valid Bitcoin WIF private keys in: %s", path)
		values := sortedKeys(findings.wifHits)
		emitLimited(r, values, 10, maskSecret)
		for _, v := range values {
			r.AddFinding(makeFinding("private_key", "bitcoin", "wif", path, v, true, false, true, "base58check_wif", "high", "Valid Bitcoin WIF private key", nil))
		}
	}

	if len(findings.rawPrivateHits) > 0 {
		r.Emit("[PRIVATE-KEY-BTC-ETH?] Possible raw secp256k1 private keys in: %s", path)
		values := sortedKeys(findings.rawPrivateHits)
		emitLimited(r, values, 10, maskSecret)
		for _, v := range values {
			r.AddFinding(makeFinding("private_key", "bitcoin_ethereum", "raw_secp256k1_hex", path, v, true, false, true, "secp256k1_range_check", "high", "64-hex private key candidate with crypto context", nil))
		}
	}

	if len(findings.validBTC) > 0 {
		r.Emit("[BTC] Valid Bitcoin addresses with crypto context in: %s", path)
		values := sortedKeys(findings.validBTC)
		emitLimited(r, values, 20, nil)
		for _, v := range values {
			r.AddFinding(makeFinding("address", "bitcoin", "address", path, v, false, true, true, "base58check_or_bech32_checksum", "high", "Valid Bitcoin address with crypto context", nil))
		}
	}

	if len(findings.ethHits) > 0 {
		r.Emit("[ETH] Ethereum-format hits with crypto context in: %s", path)
		values := sortedKeys(findings.ethHits)
		emitLimited(r, values, 20, nil)
		for _, v := range values {
			r.AddFinding(makeFinding("address", "ethereum", "evm_hex_address", path, v, false, true, false, "0x_40_hex_format", "medium", "Ethereum/EVM address-format hit with crypto context", nil))
		}
	}

	if len(findings.bech32Chains) > 0 {
		r.Emit("[BECH32-CHAIN] Valid Cardano/Cosmos-family Bech32 addresses with crypto context in: %s", path)
		values := sortedKeys(findings.bech32Chains)
		emitLimited(r, values, 20, nil)
		for _, item := range values {
			chain, addr, ok := strings.Cut(item, ": ")
			if !ok {
				chain, addr = "bech32_chain", item
			}
			r.AddFinding(makeFinding("address", chain, "bech32_address", path, addr, false, true, true, "bech32_checksum", "high", "Valid Bech32-family address with crypto context", nil))
		}
	}

	if len(findings.tronHits) > 0 {
		r.Emit("[TRON] Valid Tron Base58Check addresses with crypto context in: %s", path)
		values := sortedKeys(findings.tronHits)
		emitLimited(r, values, 20, nil)
		for _, v := range values {
			r.AddFinding(makeFinding("address", "tron", "base58check_address", path, v, false, true, true, "base58check_0x41", "high", "Valid Tron Base58Check address with crypto context", nil))
		}
	}

	if len(findings.xrpHits) > 0 {
		r.Emit("[XRP] Valid XRP classic addresses with crypto context in: %s", path)
		values := sortedKeys(findings.xrpHits)
		emitLimited(r, values, 20, nil)
		for _, v := range values {
			r.AddFinding(makeFinding("address", "xrp", "classic_address", path, v, false, true, true, "ripple_base58check", "high", "Valid XRP classic address with crypto context", nil))
		}
	}

	if len(findings.moneroHits) > 0 {
		r.Emit("[MONERO] Monero-format addresses with crypto context in: %s", path)
		values := sortedKeys(findings.moneroHits)
		emitLimited(r, values, 20, nil)
		for _, v := range values {
			r.AddFinding(makeFinding("address", "monero", "address_or_subaddress", path, v, false, true, false, "95_char_base58_format", "medium", "Monero-format address with crypto context; checksum not implemented", nil))
		}
	}

	if len(findings.solanaHits) > 0 {
		r.Emit("[SOLANA] Valid-looking 32-byte Base58 Solana public keys with explicit nearby context in: %s", path)
		values := sortedKeys(findings.solanaHits)
		emitLimited(r, values, 20, nil)
		for _, v := range values {
			r.AddFinding(makeFinding("address", "solana", "public_key", path, v, false, true, false, "base58_decodes_to_32_bytes", "medium", "Solana public-key length hit with explicit nearby context", nil))
		}
	}

	if len(findings.solPrivateHits) > 0 {
		r.Emit("[PRIVATE-KEY-SOLANA?] Possible 64-byte Base58 Solana secret keys with crypto context in: %s", path)
		values := sortedKeys(findings.solPrivateHits)
		emitLimited(r, values, 10, maskSecret)
		for _, v := range values {
			r.AddFinding(makeFinding("private_key", "solana", "base58_64_byte_secret_key", path, v, true, false, false, "base58_decodes_to_64_bytes", "high", "Possible Solana secret key with crypto context", nil))
		}
	}

	if len(findings.seedHits) > 0 {
		r.Emit("[SEED?] Valid BIP-39 checksum in compact 12/24-word sequence: %s", path)
		values := sortedKeys(findings.seedHits)
		emitLimited(r, values, 10, nil)
		for _, v := range values {
			revealed := !strings.Contains(v, "...")
			if revealed {
				r.AddFinding(makeFinding("seed_phrase", "bip39", "mnemonic", path, v, true, true, true, "bip39_checksum", "high", "Compact BIP-39 seed phrase with valid checksum", nil))
			} else {
				r.AddFinding(JSONFinding{
					Kind:        "seed_phrase",
					Chain:       "bip39",
					Subtype:     "mnemonic",
					Path:        path,
					MaskedValue: v,
					Sensitive:   true,
					Revealed:    false,
					Validated:   true,
					Validation:  "bip39_checksum",
					Confidence:  "high",
					Reason:      "Compact BIP-39 seed phrase with valid checksum",
				})
			}
		}
	}
}

func normalizeSearchChunk(data []byte) string {
	// Direct byte->string catches ASCII/UTF-8 hits.
	direct := string(data)

	// Printable-only makes searching binary files/SQLite easier.
	var printable strings.Builder
	printable.Grow(len(data))

	// No-nulls lets simple UTF-16LE text produce ASCII word hits.
	var noNulls strings.Builder
	noNulls.Grow(len(data))

	for _, b := range data {
		if b == '\t' || b == '\n' || b == '\r' || (b >= 32 && b <= 126) {
			printable.WriteByte(b)
		} else {
			printable.WriteByte(' ')
		}

		if b != 0 {
			if b == '\t' || b == '\n' || b == '\r' || (b >= 32 && b <= 126) {
				noNulls.WriteByte(b)
			} else {
				noNulls.WriteByte(' ')
			}
		}
	}

	return direct + "\n" + printable.String() + "\n" + noNulls.String()
}

func tailString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[len(s)-max:]
}

func scanFileStreaming(path string, maxBytes int64, handleChunk func(string)) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() <= 0 || info.Size() > maxBytes {
		return false
	}

	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	reader := bufio.NewReaderSize(f, 256*1024)
	buf := make([]byte, 256*1024)
	carry := ""
	var total int64

	for {
		n, readErr := reader.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxBytes {
				return false
			}

			chunk := normalizeSearchChunk(buf[:n])
			text := carry + "\n" + chunk
			if strings.TrimSpace(text) != "" {
				handleChunk(text)
			}

			// Keep enough overlap for compact seed phrases and nearby-context checks.
			carry = tailString(text, 4096)
		}

		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return false
		}
	}

	return true
}

func scanFileJob(path string, wordToIndex map[string]int, revealSeeds bool, scanSeeds bool, broadMode bool, showETH bool, maxBytes int64, r *Reporter) {
	findings := newContentFindings()
	ok := scanFileStreaming(path, maxBytes, func(text string) {
		scanTextIntoFindings(path, text, wordToIndex, revealSeeds, scanSeeds, broadMode, showETH, findings)
	})
	if ok {
		emitContentFindings(path, findings, r)
	}
}

func scanPath(start string, reportPath string, jsonPath string, wordToIndex map[string]int, revealSeeds bool, scanSeeds bool, includeSystem bool, includeNoisy bool, broadMode bool, showETH bool, showBrowserDB bool, scanBrowserDB bool, noProgress bool, maxBytes int64, workers int, r *Reporter) {
	info, err := os.Stat(start)
	if err != nil {
		r.Emit("[!] Does not exist or cannot be read: %s", start)
		return
	}
	if !info.IsDir() {
		r.Emit("[!] Not a directory: %s", start)
		return
	}

	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if workers < 1 {
		workers = 1
	}

	r.Emit("")
	r.Emit("[*] Scanning: %s", start)
	r.Emit("[*] Worker pool: %d workers; streaming file reader enabled", workers)

	progress := NewProgress(!noProgress)
	r.SetProgress(progress)
	progress.Start()
	defer func() {
		progress.Stop()
		r.SetProgress(nil)
	}()

	jobs := make(chan string, workers*4)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				scanFileJob(path, wordToIndex, revealSeeds, scanSeeds, broadMode, showETH, maxBytes, r)
				progress.IncScanned()
			}
		}()
	}

	walkErr := filepath.WalkDir(start, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}

		name := fileNameLower(path)

		if d.IsDir() {
			if !includeNoisy && hasSet(noisyDirs, name) {
				return filepath.SkipDir
			}
			if hasSet(knownCryptoDirNames, name) && (broadMode || isLikelyCryptoPath(path)) {
				r.Emit("[DIR-HIT] Known crypto/wallet directory: %s", path)
				r.AddFinding(makeFinding("directory", "", "known_crypto_wallet_directory", path, "", false, false, true, "path_heuristic", "medium", "Known crypto/wallet directory name", map[string]string{"dirname": name}))
			}
			if !includeSystem && hasSet(excludedDirs, name) {
				return filepath.SkipDir
			}
			return nil
		}

		// Avoid scanning report files. This prevents self-reinforcing hits.
		if samePath(path, reportPath) || samePath(path, jsonPath) {
			return nil
		}

		if looksInterestingFilename(path, broadMode) {
			r.Emit("[FILE-HIT] Likely crypto/wallet file: %s", path)
			r.AddFinding(makeFinding("file", "", "likely_wallet_or_secret_file", path, "", false, false, true, "filename_heuristic", "medium", "Filename/path matches conservative crypto wallet or secret heuristic", map[string]string{"filename": name}))
		}

		if showBrowserDB && hasSet(browserDBNames, name) {
			r.Emit("[BROWSER-DB] Possible browser/login database: %s", path)
			r.AddFinding(makeFinding("browser_db", "", "browser_or_login_database", path, "", false, false, false, "known_browser_db_filename", "low", "Browser database found; not necessarily crypto-related", map[string]string{"filename": name}))
		}

		if !shouldScanContent(path, scanBrowserDB) {
			return nil
		}

		progress.IncQueued()
		jobs <- path
		return nil
	})

	close(jobs)
	wg.Wait()

	if walkErr != nil {
		r.Emit("[!] Error while scanning %s: %v", start, walkErr)
	}
}

func defaultPath() string {
	if p := os.Getenv("USERPROFILE"); strings.TrimSpace(p) != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err == nil && strings.TrimSpace(home) != "" {
		return home
	}
	return "."
}

type Args struct {
	WordlistPath  string
	ReportPath    string
	RevealSeeds   bool
	ScanSeeds     bool
	IncludeSystem bool
	IncludeNoisy  bool
	NoNetwork     bool
	MaxFileMB     int64
	ShowVersion   bool
	BroadMode     bool
	ShowETH       bool
	ShowBrowserDB bool
	ScanBrowserDB bool
	NoProgress    bool
	Workers       int
	Paths         []string
}

func usage() {
	fmt.Println("Usage:")
	fmt.Println("  crypto_hunter_go.exe [options] [folders/drives]")
	fmt.Println("")
	fmt.Println("Options:")
	fmt.Println("  --wordlist english.txt       Local BIP-39 wordlist; used only with --scan-seeds")
	fmt.Println("  --report report.txt          Optional text report file")
	fmt.Println("  --report report.json         Optional structured JSON findings file")
	fmt.Println("  --scan-seeds                 Enable strict BIP-39 search: only compact 12/24-word sequences")
	fmt.Println("  --reveal-seeds               Show full seed phrase if found; also enables --scan-seeds")
	fmt.Println("  --include-system             Do not skip Windows/Program Files/System Volume Information")
	fmt.Println("  --include-noisy              Do not skip typical dev/cache folders such as .VirtualBox/.android/.agents")
	fmt.Println("  --broad                      Show weaker filename/address hits; more noise")
	fmt.Println("  --show-eth                   Show ETH/0x-format hits more often")
	fmt.Println("  --show-browser-db            Report browser databases when found")
	fmt.Println("  --scan-browser-db            Raw-scan browser/SQLite databases as text")
	fmt.Println("  --no-network                 Do not download BIP-39 wordlist if the local file is missing")
	fmt.Println("  --offline                    Alias for --no-network")
	fmt.Println("  --no-progress                Disable live console progress/status line")
	fmt.Println("  --max-file-mb 25             Maximum file size for content scanning")
	fmt.Println("  --workers 0                  Number of concurrent file scanning workers; 0 = CPU count")
	fmt.Println("  --version                    Show version")
	fmt.Println("  --help                       Show help")
}

func parseArgs(argv []string) Args {
	args := Args{
		WordlistPath:  "english.txt",
		ReportPath:    "",
		RevealSeeds:   false,
		ScanSeeds:     false,
		IncludeSystem: false,
		IncludeNoisy:  false,
		NoNetwork:     false,
		MaxFileMB:     25,
		ShowVersion:   false,
		BroadMode:     false,
		ShowETH:       false,
		ShowBrowserDB: false,
		ScanBrowserDB: false,
		NoProgress:    false,
		Workers:       runtime.NumCPU(),
		Paths:         []string{},
	}

	for i := 0; i < len(argv); i++ {
		a := argv[i]
		lower := strings.ToLower(a)

		switch {
		case lower == "--help" || lower == "-h":
			usage()
			os.Exit(0)
		case lower == "--version":
			args.ShowVersion = true
		case lower == "--scan-seeds":
			args.ScanSeeds = true
		case lower == "--reveal-seeds":
			args.RevealSeeds = true
			args.ScanSeeds = true
		case lower == "--include-system":
			args.IncludeSystem = true
		case lower == "--include-noisy":
			args.IncludeNoisy = true
		case lower == "--broad":
			args.BroadMode = true
			args.ShowBrowserDB = true
		case lower == "--show-eth":
			args.ShowETH = true
		case lower == "--show-browser-db":
			args.ShowBrowserDB = true
		case lower == "--scan-browser-db":
			args.ScanBrowserDB = true
			args.ShowBrowserDB = true
		case lower == "--no-network":
			args.NoNetwork = true
		case lower == "--offline":
			args.NoNetwork = true
		case lower == "--no-progress":
			args.NoProgress = true
		case strings.HasPrefix(lower, "--wordlist="):
			args.WordlistPath = a[len("--wordlist="):]
		case lower == "--wordlist" && i+1 < len(argv):
			i++
			args.WordlistPath = argv[i]
		case strings.HasPrefix(lower, "--report="):
			args.ReportPath = a[len("--report="):]
		case lower == "--report" && i+1 < len(argv):
			i++
			args.ReportPath = argv[i]
		case strings.HasPrefix(lower, "--json="):
			// Backward-compatible alias. Prefer --report findings.json.
			args.ReportPath = a[len("--json="):]
		case lower == "--json" && i+1 < len(argv):
			// Backward-compatible alias. Prefer --report findings.json.
			i++
			args.ReportPath = argv[i]
		case lower == "--no-json":
			// Backward-compatible no-op unless a JSON report was otherwise requested.
			if strings.EqualFold(filepath.Ext(args.ReportPath), ".json") {
				args.ReportPath = ""
			}
		case strings.HasPrefix(lower, "--max-file-mb="):
			value := a[len("--max-file-mb="):]
			var parsed int64
			_, err := fmt.Sscan(value, &parsed)
			if err == nil && parsed > 0 {
				args.MaxFileMB = parsed
			}
		case lower == "--max-file-mb" && i+1 < len(argv):
			i++
			var parsed int64
			_, err := fmt.Sscan(argv[i], &parsed)
			if err == nil && parsed > 0 {
				args.MaxFileMB = parsed
			}
		case strings.HasPrefix(lower, "--workers="):
			value := a[len("--workers="):]
			var parsed int
			_, err := fmt.Sscan(value, &parsed)
			if err == nil && parsed >= 0 {
				args.Workers = parsed
			}
		case lower == "--workers" && i+1 < len(argv):
			i++
			var parsed int
			_, err := fmt.Sscan(argv[i], &parsed)
			if err == nil && parsed >= 0 {
				args.Workers = parsed
			}
		default:
			args.Paths = append(args.Paths, a)
		}
	}

	if len(args.Paths) == 0 {
		args.Paths = []string{defaultPath()}
	}

	return args
}

func reportOutputPaths(reportPath string) (textReportPath string, jsonReportPath string, reportKind string) {
	reportPath = strings.TrimSpace(reportPath)
	if reportPath == "" {
		return "", "", "none"
	}

	ext := strings.ToLower(filepath.Ext(reportPath))
	switch ext {
	case ".json":
		return "", reportPath, "json"
	case ".txt", ".log", ".md":
		return reportPath, "", "text"
	default:
		// Default to a text report for unknown extensions.
		return reportPath, "", "text"
	}
}

func main() {
	args := parseArgs(os.Args[1:])

	if args.ShowVersion {
		fmt.Println("crypto_hunter_go " + appVersion)
		return
	}

	textReportPath, jsonReportPath, reportKind := reportOutputPaths(args.ReportPath)

	r, err := NewReporter(textReportPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Could not open report file: %v\n", err)
		os.Exit(1)
	}
	defer r.Close()

	r.Emit("=== CRYPTO HUNTER GO %s ===", appVersion)
	r.Emit("[!] Use only on your own machines/drives.")
	r.Emit("[!] Seed phrases and private keys are secrets.")
	r.Emit("[!] Sensitive hits are masked by default. Use --reveal-seeds only offline.")
	r.Emit("[*] Default mode prioritizes private keys, then BTC/ETH addresses. BIP-39 is off by default.")
	r.Emit("[*] Use --scan-seeds to enable strict seed phrase search: only 12/24 words directly next to each other.")
	r.Emit("[*] Worker pool, streaming file reader, and live progress are enabled by default.")
	r.Emit("")

	wordToIndex := map[string]int{}
	if args.ScanSeeds {
		wordToIndex = loadBIP39Wordlist(args.WordlistPath, args.NoNetwork, r)
	} else {
		r.Emit("[*] BIP-39 seed phrase search is disabled. This reduces false positives.")
	}
	maxBytes := args.MaxFileMB * 1024 * 1024

	for _, p := range args.Paths {
		scanPath(p, textReportPath, jsonReportPath, wordToIndex, args.RevealSeeds, args.ScanSeeds, args.IncludeSystem, args.IncludeNoisy, args.BroadMode, args.ShowETH, args.ShowBrowserDB, args.ScanBrowserDB, args.NoProgress, maxBytes, args.Workers, r)
	}

	r.Emit("")
	r.Emit("[+] Scan complete.")
	switch reportKind {
	case "text":
		r.Emit("[+] Text report: %s", textReportPath)
	case "json":
		if err := r.SaveJSON(jsonReportPath, args); err != nil {
			r.Emit("[!] Could not save JSON report: %v", err)
		} else {
			r.Emit("[+] JSON report: %s (%d findings)", jsonReportPath, r.FindingCount())
		}
	default:
		r.Emit("[*] No report file requested. Use --report report.txt or --report report.json to save results.")
	}
}
