# Spider

**A friendly threat-intelligence lookup tool for Windows PowerShell.**

Paste in an IP address, domain, link, file hash, or even a file on your computer, and Spider asks several security services about it and gives you a plain-English verdict: **SAFE**, **SUSPICIOUS**, **DANGEROUS**, or **UNKNOWN**.

```
        /\  /\        /\  /\
       (  \/  )      (  \/  )
     .--\    /--.  .--\    /--.
      ...
        [ threat intel recon tool - VT / AbuseIPDB / IPQS ]
```

---

## Why I made this

I built Spider for my significant other.

She kept ending up on sites she shouldn't have been on, clicking links and opening files that turned out to be risky. It wasn't carelessness so much as not having an easy way to tell the good from the bad. I built this to make her life a little easier: a quick way to check before she clicks.

Checking whether a link, file, or IP address is safe usually means juggling several websites and reading technical reports full of numbers that only make sense to a security analyst. I wanted something that takes the guesswork out of it: paste the thing in, get a straight answer, and get a reason for that answer.

That's why Spider has a **Simple mode** (the default), which shows one clear verdict with a short "why", and an **Advanced mode** for anyone who wants the raw technical detail from every source.

---

## What it does

Spider checks things against three services and combines the results into one verdict.

| You give it | Spider checks | Sources used |
|---|---|---|
| IP address (IPv4 / IPv6) | Malware reports, abuse history, VPN / proxy / Tor usage, fraud score | VirusTotal, AbuseIPDB, IPQualityScore |
| Domain (e.g. `example.com`) | Security vendor detections, reputation, categories, age | VirusTotal |
| URL (e.g. `https://example.com/page`) | Vendor detections, phishing / malware flags, risk score | VirusTotal, IPQualityScore |
| File hash (MD5 / SHA1 / SHA256) | Whether security vendors know this exact file and what they say | VirusTotal |
| A file on your computer | Spider hashes it locally, then checks the SHA256 | VirusTotal |

**About checking local files:** Spider calculates the file's hash (a fingerprint) on your own machine and only sends that fingerprint to VirusTotal. **The file itself is never uploaded.**

---

## What you need

- **Windows** with PowerShell (Windows PowerShell 5.1 or PowerShell 7 on Windows). It uses Windows-only encryption for saved keys, so it won't work as written on macOS or Linux.
- **Free API keys** from the services you want to use. You don't need all three, but you'll get better verdicts with more:
  - VirusTotal: https://www.virustotal.com (free account, API key is in your profile)
  - AbuseIPDB: https://www.abuseipdb.com (free account, only used for IP addresses)
  - IPQualityScore: https://www.ipqualityscore.com (free account, used for IPs and URLs)
- An internet connection.

Free tiers have daily and per-minute limits and the exact numbers change, so check each service's current limits. VirusTotal's free tier is the tightest, which is why bulk mode adds a delay between lookups.

---

## Getting started

### 1. Allow the script to run (one time)

If PowerShell refuses to run the script, open PowerShell and run:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

If you downloaded the file, you may also need to unblock it:

```powershell
Unblock-File .\Spider.ps1
```

### 2. Run it

```powershell
cd path\to\the\folder
.\Spider.ps1
```

### 3. Add your API keys

You have two options.

**Option A: from inside Spider (easiest).** Type `keys` at the prompt, choose the service, paste the key (it's hidden as you type), then choose **[4] Save keys to disk** so you don't have to enter it again.

**Option B: environment variables.** Set these before running:

```powershell
$env:VT_API_KEY        = "your-virustotal-key"
$env:ABUSEIPDB_API_KEY = "your-abuseipdb-key"
$env:IPQS_API_KEY      = "your-ipqs-key"
```

Saved keys are stored in `%USERPROFILE%\.spider\config.json`, encrypted with Windows DPAPI so they only decrypt for your Windows user account. If both a saved key and an environment variable exist, the **saved key wins**.

### 4. Pick a mode and start checking

When Spider starts it asks which mode you want:

- **[1] Simple** (default): plain verdicts, recommended if you're not a security analyst.
- **[2] Advanced**: full technical detail from every source.

Then just **paste something and press Enter**. Spider figures out what it is.

---

## Using Spider

### Quick checks

At the `>` prompt, paste any of these:

| Paste this | Example |
|---|---|
| IP address | `8.8.8.8` |
| Domain | `example.com` |
| URL | `https://example.com/login` |
| File hash | `44d88612fea8a8f36de82e1278abb02f` |
| File path | `C:\Users\You\Downloads\setup.exe` (quotes from "Copy as path" are fine) |

### Commands

| Command | What it does |
|---|---|
| `bulk` | Check a whole list from a text file |
| `keys` | Manage your API keys |
| `mode` | Switch between Simple and Advanced |
| `file` or `hashfile` | Hash a local file and check it |
| `menu` | Quick commands (Simple) or the full numbered menu (Advanced) |
| `clear` / `cls` | Clear the screen |
| `quit` / `exit` / `q` | Leave Spider |

### Bulk analysis

Have a long list? Put one item per line in a text file, type `bulk`, and give Spider the file path. Then:

1. Choose the type of list (IPs, domains, URLs, hashes), or **Auto-detect** for a mixed file.
2. Choose a delay between lookups (default 5 seconds, which helps stay under API rate limits).
3. When it's done you get a summary of how many were dangerous, suspicious, unknown, and safe.
4. Optionally export everything to a **CSV** (default: your Desktop, with a fallback to your temp folder if that fails).

Duplicate lines are removed automatically.

---

## Understanding the verdicts

| Verdict | Meaning |
|---|---|
| **SAFE** (green) | No significant risk indicators across the sources checked. |
| **SUSPICIOUS** (yellow) | Some risk indicators were found. Proceed with caution. Spider lists the reasons. |
| **DANGEROUS** (red) | Multiple sources flag it as high risk. Avoid it. |
| **UNKNOWN** (dim green) | VirusTotal has never seen this item. |

### Please read this part about UNKNOWN

**UNKNOWN does not mean safe.** It means there's no data either way. Brand-new, rare, or custom-made threats look exactly like this, because nobody has submitted them yet. Treat an UNKNOWN result with the same caution you'd give anything unverified.

### How verdicts are decided

Spider uses ratios, not just raw counts, because "3 vendors flagged it" means something very different out of 5 vendors than out of 90.

- It becomes **SUSPICIOUS** when things like these appear: at least 2 vendors (and more than 3% of them) say malicious, an abuse score above 25%, a fraud score above 50, VPN / proxy use, or IPQualityScore marks a URL unsafe.
- It becomes **DANGEROUS** when things like these appear: at least 5 vendors (and more than 8%) say malicious, an abuse score above 75%, a fraud score above 85, a Tor exit node, or a URL flagged as phishing or hosting malware.

Treat the verdict as a **strong hint, not a guarantee**. A VPN flag, for example, is a risk indicator but not proof that something is malicious.

---

## Privacy and security notes

- **Files are never uploaded.** Only the hash is sent.
- **Anything you paste is sent to the services above.** Don't paste private links (password-reset links, private document links) since the URL itself would be sent to third parties.
- **Saved keys are encrypted with Windows DPAPI**, tied to your Windows user account. That protects the file if it's copied elsewhere, but any program running as you could still decrypt it. These are low-stakes free-tier keys, but if one ever leaks, revoke it and generate a new one.
- **IPQualityScore's key is placed in the request URL**, which is how its API works. It's protected in transit by HTTPS but could appear in logs along the way.

---

## Troubleshooting

| Problem | Try this |
|---|---|
| "Running scripts is disabled" | Run the `Set-ExecutionPolicy` command above. |
| "No API key set, skipping" | Type `keys` and add the key, or set the environment variable. |
| "could not decrypt saved key" | The saved config is from a different Windows user or PC. Re-enter your keys and save again. |
| HTTP 401 / 403 | The API key is wrong or expired. Re-enter it with `keys`. |
| HTTP 429 | You hit a rate limit. Wait a bit, or use a longer delay in bulk mode. |
| HTTP 404 | Usually just means the service has never seen that item. Shown as UNKNOWN. |
| Colors look wrong | Some terminals ignore color settings. Windows Terminal or the standard PowerShell window works best. |

---

## Limitations

- Spider reports what these services know. It can't detect something nobody has seen before.
- A clean result is not a guarantee of safety.
- Domains are checked on VirusTotal only, and file hashes on VirusTotal only.
- Windows only, as written.

---

*Made with care for someone I love, so they can check what's safe without needing a security degree.*