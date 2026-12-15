# File-Integrity-Checker
Python tool that computes a file's SHA-256 hash locally and checks it against five free threat intelligence services, so you can verify integrity and spot known malware.
A small Python tool that computes the SHA-256 hash of a file and checks it
against five free threat intelligence services. The file never leaves your
computer. Only the hash is sent.

## What it does
1. Hashes your file locally with SHA-256.
2. Looks the hash up on VirusTotal, MalwareBazaar, Hybrid Analysis,
   MetaDefender and AlienVault OTX.
3. Prints a summary and reminds you to compare the hash with the one
   published by the supplier (this is the integrity check).

## Setup
pip install requests

## API keys (free)
Each service needs a free account and API key. Set them as environment
variables. Never put keys in the code or commit them to GitHub.

| Variable      | Service         |
|---------------|-----------------|
| VT_API_KEY    | VirusTotal      |
| MB_API_KEY    | MalwareBazaar   |
| HA_API_KEY    | Hybrid Analysis |
| MD_API_KEY    | MetaDefender    |
| OTX_API_KEY   | AlienVault OTX  |

Linux or Mac:
export VT_API_KEY="your_key_here"

Windows PowerShell:
$env:VT_API_KEY="your_key_here"

A service whose key is missing is skipped.

## Usage
python file_integrity_checker.py path/to/file

## Reading the result
- Hash found and flagged: treat the file as dangerous.
- No match found: this does NOT prove the file is safe. Brand new malware
  is not in any database yet.
- Integrity: compare the printed SHA-256 with the supplier's official hash.
  If they differ, the file is corrupted or tampered with.

## Limits
Free keys have rate limits, so avoid checking hundreds of files at once.
