# Crypto Hunter (v.0.11)

A   concurrent Digital Forensics and Incident Response (DFIR) tool written in Go. 
This tool is engineered to scan large storage drives and filesystems for lost or forgotten cryptocurrency wallets, raw private keys, and BIP-39 seed phrases, while strictly minimizing false positives.

---

## Key Features

* **Fast Concurrency:** Implements an asynchronous worker pool managed by Go Goroutines, scaling to use available CPU cores for file analysis.
* **Low Memory Streaming:** Utilizes a chunk-based streaming file reader with a 256 KB buffer to process large files without causing system memory spikes.
* **Context-Aware Heuristics:** Analyzes a 120-character window around potential address or key matches to verify crypto-related keywords, filtering out random hexadecimal noise and development hashes.
* **Smart Overlap (Carry-Over):** Employs a 4 KB trailing buffer between streaming chunks to guarantee that keys or seed phrases cut in half by buffer boundaries are never missed.
* **Strict BIP-39 Validation:** Performs checksum verification on 12 and 24-word sequences and applies structural constraints to weed out regular text files or word dumps.
* **Structured JSON Forensic Reports:** Exports detailed JSON logs including execution parameters, finding metadata, and cryptographic hashes (SHA-256) of discovered items for secure verification.

---

## Architecture and How It Works

### The Streaming Pipeline
Instead of loading entire files into memory, the tool streams data in chunks. To prevent missing a private key or seed phrase that happens to fall exactly on the border between two chunks, the system maintains a trailing Carry Over Buffer of the last 4 KB of text, prepending it to the next chunk.

### Concurrency Model
1. **The Walker:** A single thread traverses the filesystem (using filepath.WalkDir), filtering out noisy development folders (like node_modules, .git) and core system paths.
2. **The Job Channel:** Valid text and database files are dispatched into a bounded channel queue.
3. **The Worker Pool:** Multiple parallel Goroutines pull paths from the channel, stream the file contents, run the regex suites, and evaluate context heuristics.

---

## Supported Formats and Chains

| Asset / Chain | Format Detected | Validation Method |
| :--- | :--- | :--- |
| **Bitcoin (BTC)** | Legacy (1/3), SegWit/Taproot (bc1) | Base58Check / Bech32 Checksum |
| **Bitcoin WIF** | Base58 private keys (5, K, L) | Base58Check and Prefix Verification |
| **Ethereum / EVM** | 0x + 40 hex characters | Regex + Mandatory Crypto Context |
| **Solana (SOL)** | Base58 Public and Private Keys | Length Check, CamelCase Filtering and Explicit Context |
| **Monero (XMR)** | 95-character Base58 strings (4/8) | Structural Format + Context |
| **Tron (TRX)** | Base58Check starting with T | Base58Check Prefix 0x41 Validation |
| **Ripple (XRP)** | Base58 starting with r | Ripple-specific Base58Check Alphabet |
| **Bech32 Chains** | Cardano, Cosmos, Celestia, Injective, Osmosis, etc. | Bech32 HRP Classification and Checksum |
| **BIP-39 Seeds** | 12 or 24-word English sequences | Full Checksum Validation and Layout Compactness |

### Advanced Noise Reduction
To avoid drowning the user in false positives, the scanner filters out:
* **CamelCase Identifiers:** Long code variables (e.g., stateCorruptionBeforeRecovery) that match Solana length requirements but are clearly not keys.
* **Browser Extension Code:** Skips localized string trees (_locales) and extension sources where bundled crypto library names trigger false alarms, focusing instead on local application state.

---

## Installation

Ensure you have Go installed (1.18 or higher due to Generics utilization).

Clone the repository and build the optimized native binary:
```bash
git clone [https://github.com/YOUR-USERNAME/crypto_hunter_go.git](https://github.com/YOUR-USERNAME/crypto_hunter_go.git)
cd crypto_hunter_go
build.bat

Usage and Flags
Plaintext
Usage:
  crypto_hunter_go.exe [options] [folders/drives]

Options:
  --report report.json   Generate a structured JSON findings file (Recommended)
  --report report.txt    Generate a human-readable text report file
  --scan-seeds           Enable strict BIP-39 search (checks checksums)
  --reveal-seeds         Show full seed phrases in the console/logs (Use with caution)
  --broad                Show weaker filename/address hits (increases noise)
  --scan-browser-db      Raw-scan browser/SQLite databases as text
  --max-file-mb 25       Maximum file size for content scanning (Default: 25MB)
  --workers 0            Number of concurrent workers (0 = Auto-detect CPU cores)
  --offline              Do not download the BIP-39 wordlist from GitHub if missing
Forensic Scan Example
Scan an old attached hard drive (D:), outputting results to your secure, local C:\ drive while enabling strict seed analysis:

## Bash
crypto_hunter_go.exe --report C:\secure_output\findings.json --scan-seeds D:\
Security and Best Practices
Zero-Knowledge Logs: By default, sensitive private keys and seeds are masked in both the console and the generated report (e.g., 1a2b3c...x7y8z9).

Value Hashing: Discovered keys are stored as SHA-256 hexadecimal hashes in the JSON report. This allows you to cross-reference hits against breach databases or verified addresses without exposing the plain-text private keys in the log file.

Offline Operation: Use the --offline or --no-network flags to ensure the binary performs zero external network requests during sensitive forensic operations.

## License
This project is licensed under the MIT license - see the LICENSE file for details.